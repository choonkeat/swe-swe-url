# swe-swe-url tunnel server — implementation plan

## Goal

One HTTP server (TLS terminated by the hosting platform) where allowlisted
clients connect outbound with an ed25519 key. Any request to
`https://host/<fingerprint>/...` is tunneled to that client, giving a machine
behind NAT a public webhook URL or a whole SPA.

A single Go binary `swe-swe-url` provides `server`, `keygen`, `fingerprint`,
and `connect`.

## Decisions (agreed)

- **Language:** Go (1.24+).
- **TLS:** handled by hosting; the app speaks plain HTTP only.
- **Addressing:** path mode (`/<fp>/...`). Subdomain mode is out of scope, but
  the protocol already carries `mode` and `prefix` so it can be added later.
- **Fingerprint:** lowercase base32 (no padding) of SHA-256(pubkey), cut to
  26 characters (130 bits).
- **Registration:** allowlist of fingerprints only. Read from the
  `ALLOWED_KEYS` env var (comma/newline separated) if set, otherwise from the
  `ALLOWED_KEYS_FILE` file (default `./allowed_keys`, git-committed). The
  server refuses to start if the allowlist is empty.
- **Transport:** WebSocket at `/_tunnel/connect` → handshake as text messages
  → yamux multiplexing over the socket. One yamux stream per HTTP request,
  carrying the request in HTTP/1.1 wire format.
- **Handshake:** the server sends `{nonce, server}`. The client sends
  `{pubkey, sig}`, where the signature covers
  `"swe-swe-url-v1\n" + server + "\n" + nonce`. The server replies
  `{ok, url, mode, prefix}` or `{error}` (error text is generic).
- **Client modes:** `--to localhost:PORT` (reverse proxy), or NDJSON over
  stdio (the default when `--to` is omitted), with an optional `--decode`.
- **No body rewriting.** Only headers are rewritten.
- **Out of scope for now:** subdomain mode, an admin UI, WebSocket passthrough
  to client apps, streaming bodies in stdio mode.

## Layout

```
cmd/swe-swe-url/main.go      subcommand dispatch
internal/config/            env + flags
internal/server/            HTTP routes, homepage, proxy
internal/identity/          keygen, key file, fingerprint
internal/allowlist/         parse + load
internal/handshake/         challenge/response (pure)
internal/registry/          fingerprint -> session
internal/tunnel/            websocket + yamux glue (server + client)
internal/client/            connect, --to mode, stdio mode, reconnect
```

Regression gate at the end of **every** phase: `make test vet` green
(`go test -race ./...`, goleak enabled), with all earlier phases' tests
unchanged and passing.

---

## Phase 1: Skeleton

**Achieves:** a runnable `swe-swe-url server` with config and `/healthz`, plus
the test harness.

Steps:
1. `go mod init`, with the layout above.
2. Config: `LISTEN_ADDR` (default `:8080`), `PUBLIC_BASE_URL`,
   `TRUST_PROXY_HEADERS`.
3. `GET /healthz` returns `200 ok`. Unknown paths return 404.
4. `Makefile`: `test` (`go test -race ./...`), `vet`, `build`.
5. Subcommand dispatch: `server`, plus stubs for `keygen`, `fingerprint` and
   `connect`.

Verify:
1. RED `config_test.go`: defaults and env overrides.
2. RED `server_test.go`: `/healthz` returns 200 and `/nope` returns 404
   (httptest).
3. GREEN until `make test` passes.
4. Smoke test: `go run ./cmd/swe-swe-url server` and
   `curl localhost:8080/healthz`.

## Phase 2: Identity + allowlist + handshake (pure logic)

**Achieves:** fingerprints, the allowlist, and a handshake that can't be
replayed, all as tested functions with no networking.

Steps:
1. `identity`: generate an ed25519 key, save/load it as a `0600` file, and
   compute `Fingerprint(pub)`.
2. `allowlist`: parse `<fp>  # comment` lines, skipping blank lines and
   comments. An invalid line is a hard error. Source order: `ALLOWED_KEYS`
   env, then the file. Refuse to start when the allowlist is empty.
3. `handshake`: message types, `Challenge()`, `Sign()` and `Verify()`, with
   the domain-separated payload. The reply includes `url` (ending in `/`),
   `mode:"path"` and `prefix:"/<fp>"`.
4. A 10s handshake deadline. Error text is generic and never says whether a
   key exists.

Verify:
1. RED: the fingerprint of a fixed key matches a pinned expected string
   (format can't drift silently).
2. RED, allowlist: comments, blank lines, a bad line, env taking priority
   over the file, empty refused.
3. RED, handshake: a valid key is accepted; each of these is rejected: key
   not on the list, wrong signature, nonce replayed from another session,
   wrong server URL, malformed message.
4. RED: a successful reply has a `url` ending in `/`, and `prefix` matches
   the URL path.
5. GREEN, then REFACTOR.

## Phase 3: Tunnel transport

**Achieves:** an allowlisted client keeps one connection open, and the server
opens many parallel streams over it.

Steps:
1. `GET /_tunnel/connect` upgrades to a WebSocket (`github.com/coder/websocket`).
2. Handshake (Phase 2) as text messages on the socket, with the deadline.
3. Switch the socket to a byte stream (`websocket.NetConn`) and start yamux
   (`github.com/hashicorp/yamux`). The server opens a stream per request.
4. `registry`: a map from fingerprint to session, safe for concurrent use. A
   new connection for the same fingerprint replaces the old one (the old one
   is closed). A session removes itself on close only if it is still the
   current one.
5. Keepalive (yamux, interval tuned in Phase 6). Per-session stream cap,
   default 100.
6. Log connect/disconnect with the fingerprint and remote address only.

Verify:
1. RED: a good key connects and appears in the registry.
2. RED: a disallowed key, a bad signature, or a handshake timeout closes the
   socket with no registry entry.
3. RED: the server opens a stream and the client echoes bytes back. 50
   parallel streams all round-trip.
4. RED: reconnecting replaces the old session, and closing the old one
   afterwards doesn't remove the new one.
5. RED: after the client disconnects, its entry is gone within the timeout.
6. goleak catches leaked goroutines, and `-race` stays on.

## Phase 4: Path routing proxy

**Achieves:** `https://host/<fp>/anything` reaches the client. Redirects,
cookies and absolute asset URLs behave sensibly.

Steps:
1. Routes: `/` (homepage, placeholder until Phase 5), `/healthz`,
   `/_tunnel/*` (reserved). `/<fp>` without a trailing slash gets a 301 to
   `/<fp>/`.
2. Resolving the client:
   - Clean `..` segments **before** routing.
   - If the first segment is a fingerprint, strip it. Everything below it is
     forwarded unchanged, with the query and percent-encoding (RawPath)
     preserved.
   - Otherwise, if the `Referer` points at this host's `/<fp>/`, route the
     path unchanged.
   - Otherwise 404.
   - A valid fingerprint that isn't connected gets a 502 "client offline"
     page.
3. Forwarding: one yamux stream per request, with the request written in
   HTTP/1.1 wire format. Add `X-Forwarded-Prefix`, `-For`, `-Proto` and
   `-Host`. Strip hop-by-hop headers.
4. Response rewrites:
   - `Location`: `/x` becomes `/<fp>/x`, and a same-host absolute URL gets the
     prefix too. External URLs are left alone.
   - `Set-Cookie`: `Path` becomes `/<fp>/…`, and the `Domain` attribute is
     dropped.
   - Strip `Service-Worker-Allowed`.
5. Limits:
   - `MAX_BODY_BYTES` (10 MB, returns 413)
   - no response headers within 30s returns 504
   - WebSocket upgrade returns 501
6. Streaming copy with a flush after each write (SSE and large downloads).

Known trade-off: cookie path scoping isolates clients, but apps that use
absolute `fetch('/api')` won't send their session cookie. This is documented
on the homepage (use relative URLs).

Verify:
1. RED, table tests for resolving the client: prefix, `Referer`, foreign
   `Referer`, malformed path, `/id/../other/x`, `%2e%2e` traversal. Neither
   traversal case can reach another client.
2. RED, path table:
   - `/id/foo/bar/hello.txt` → `/foo/bar/hello.txt`
   - `/id/search?q=a&b=2` keeps its query
   - `/id/a%2Fb` stays encoded
   - `/id/` → `/`
   - `/id` → 301
3. RED, table tests for `Location` and `Set-Cookie` rewrites.
4. RED, integration with a fake client and a real local handler:
   - GET and POST bodies round-trip
   - the app sees `X-Forwarded-Prefix` equal to the handshake `prefix`
   - redirects are rewritten
   - the `Referer` fallback serves `/app.js`
5. RED, failure cases:
   - offline client: 502
   - slow handler: 504
   - oversized body: 413
   - SSE chunks arrive one at a time
   - WebSocket upgrade: 501

## Phase 5: CLI + homepage

**Achieves:** one binary that generates a key and connects in either mode,
plus a homepage that teaches clients and admins.

Steps:
1. `keygen [--key ~/.config/swe-swe-url/id_ed25519]` refuses to overwrite and
   prints a ready-to-paste allowlist line `<fp>  # user@hostname`.
   `fingerprint` prints it again.
2. `connect --server URL [--key …]`: `http(s)` becomes `ws(s)`, then the
   handshake, then yamux. The `url` from the reply is printed to stderr.
3. `--to localhost:PORT`: `http.ReadRequest` from the stream, reverse-proxy to
   the target, write the response back.
4. stdio mode (no `--to`), NDJSON:
   - stdout:
     `{"id","method","path","headers","body","body_encoding"?}`
   - stdin: `{"id","status","headers","body","body_encoding"?}`
   - Responses come back in any order, matched by `id`. Writes to stdout are
     serialized.
   - `--decode`: remove gzip/deflate/br compression and drop
     `Content-Encoding`. Text types arrive as strings, anything else as
     base64 with `"body_encoding":"base64"`. Without `--decode`, the body is
     base64 of the raw bytes.
   - `--timeout` (30s) gives 504. Bad stdin lines are logged to stderr and
     skipped. Bodies are capped at 10 MB.
   - Logs go to stderr only.
5. Reconnect: backoff from 1s up to 30s with jitter, keeping the same URL. A
   "not allowed" reply exits with code 2 and prints the fingerprint line plus
   "send this to your admin". Ctrl-C shuts down cleanly.
6. Homepage `/`: static HTML (embedded template, no JS) filled with
   `PUBLIC_BASE_URL`. Sections:
   - **Clients:** install, keygen, send the line to the admin, connect
     (`--to` and stdio).
   - **Admins:** append to `allowed_keys` or `ALLOWED_KEYS`, commit,
     redeploy.
   - **App authors:** use relative URLs, and read `X-Forwarded-Prefix` /
     `X-Forwarded-Host`.
   It never lists connected clients. Commands come from shared Go constants.

Verify:
1. RED, keygen: file mode `0600`, overwrite refused, printed fingerprint
   equals `identity.Fingerprint`.
2. RED, `--to` end to end: server, CLI and a local httptest app run
   in-process. GET and POST through the public URL work.
3. RED, stdio via pipes with a fake responder:
   - a request/response round trip
   - out-of-order replies
   - `--decode` of a gzip body gives plain text
   - a binary body stays base64
   - a timeout gives 504
   - a malformed line is skipped
   - every stdout line is valid JSON
4. RED, resilience: dropping the session makes the client reconnect to the
   same URL. A disallowed key exits with code 2 and the fingerprint message.
5. RED, homepage: returns 200, contains the server URL in the connect
   command, and its commands equal the CLI constants.

## Phase 6: Deploy + hardening

**Achieves:** deploys to any host that terminates TLS and supports
WebSockets, survives idle timeouts, and resists abuse.

Steps:
1. Dockerfile: multi-stage build into distroless, running as non-root. The
   `PORT` env var overrides `LISTEN_ADDR`.
2. Keepalive every 20s. Graceful shutdown on SIGTERM: stop accepting and
   drain in-flight requests (15s cap).
3. Server timeouts: `ReadHeaderTimeout` 10s, idle timeout, max header size.
4. Abuse limits: per-IP rate limit on failed handshakes, `MAX_SESSIONS`
   (default 100), and the per-session stream cap.
5. `slog` structured logs with a request ID. Access logs record fingerprint,
   path, status and duration. Bodies and keys are never logged.
6. Docs and CI:
   - README covering quickstart, config table, the stdio protocol spec,
     path-mode caveats, and hosting requirements (WebSockets, idle timeout
     above 30s).
   - GitHub Actions running `make test vet`.

Verify:
1. RED:
   - a slow-headers connection is cut
   - the 101st session is rejected
   - an IP is throttled after repeated bad handshakes
   - SIGTERM drains in-flight requests
   - `PORT` overrides `LISTEN_ADDR`
2. `make e2e`: build the real binary, start the server, run keygen, write the
   allowlist, run `connect --to` against a local test server, `curl` the
   public URL and expect 200 with the right body. Repeat in stdio mode with a
   `jq` responder script.
3. `docker build` succeeds, and `/healthz` responds inside the container.
4. `make test vet e2e` is all green.
