# swe-swe-url

Give a machine that can't be reached from the internet (laptop, CI runner, dev
container) a public URL for webhooks, or for a whole SPA.

```
browser / webhook ──HTTPS──▶ swe-swe-url server ──WebSocket+yamux──▶ swe-swe-url connect ──▶ your app
                     https://host/<fingerprint>/...      (outbound from client)       --to localhost:3000
                                                                                      or NDJSON over stdio
```

- One Go binary is both the server and the client.
- Clients authenticate with an ed25519 key. The key's **fingerprint is the URL
  path**, so the URL stays the same across reconnects and needs no account.
- Only keys on the allowlist can connect. The allowlist is a git-committed
  file or an env var.
- The server speaks plain HTTP. Your hosting terminates TLS.

## Quickstart

```sh
go install github.com/choonkeat/swe-swe-url/cmd/swe-swe-url@latest

# client: make a key, send the printed line to the server admin
swe-swe-url keygen

# admin: allow it, then restart/redeploy
echo '<line from client>' >> allowed_keys
PUBLIC_BASE_URL=https://tunnel.example.com swe-swe-url server

# client: expose a local app
swe-swe-url connect --server https://tunnel.example.com --to localhost:3000
# → public URL: https://tunnel.example.com/<fingerprint>/
```

The server's homepage (`/`) shows these same steps, filled in with its own URL.

## Client modes

| Mode | Command | Use for |
|---|---|---|
| Reverse proxy | `connect --server URL --to localhost:3000` | an existing local web app or SPA |
| Run a program | `connect --server URL [--decode] -- ./handler args` | webhooks handled by a script in any language |
| Raw stdio | `connect --server URL [--decode]` | wiring up pipes yourself |

The client reconnects on its own (backoff from 1s to 30s) and keeps the same URL.
If the key isn't allowed, it exits with code 2 and prints the line to send to
the admin.

### stdio protocol (NDJSON)

Every request is written as one JSON line to the program's stdin. The program
writes one JSON line per response to stdout, in any order, matched by `id`.
Logs go to stderr only.

```jsonc
// to the program
{"id":"7","method":"POST","path":"/hook?x=1","headers":{"Content-Type":["application/json"]},"body":"{\"a\":1}"}
// from the program
{"id":"7","status":200,"headers":{"Content-Type":["text/plain"]},"body":"ok"}
```

- `body_encoding: "base64"` marks a base64 body, in either direction. If it's
  absent, `body` is plain text.
- Without `--decode`, request bodies are always base64 of the exact bytes
  received.
- With `--decode`, gzip/deflate/br compression is removed (and
  `Content-Encoding` dropped). Text types (`text/*`, JSON, XML, form data)
  arrive as plain strings; anything else stays base64.
- No response within `--timeout` (default 30s) gives a 504. Bodies are capped
  at 10 MiB.

See [`scripts/e2e-handler.sh`](scripts/e2e-handler.sh) for a 4-line `jq` handler.

## Serving under a path: what to know

Each client lives at `/<fingerprint>/`, and the server strips that prefix
before forwarding.

| Public request | App receives |
|---|---|
| `/<fp>/foo/bar.txt?q=1` | `/foo/bar.txt?q=1` |
| `/<fp>` | 301 to `/<fp>/` |
| `/app.js` with `Referer: https://host/<fp>/…` | `/app.js` (Referer fallback) |
| Opening the page `/about` from a link on `https://host/<fp>/…` | 307 to `/<fp>/about`, so reloads and bookmarks work |

The server rewrites **headers only, never bodies**:

- `Location: /login` becomes `/<fp>/login`. Same-host absolute URLs get the
  prefix too.
- Cookie names are namespaced per client: `Set-Cookie: sid=abc; Path=/app`
  is stored as `<fp>.sid=abc; Path=/` (`Domain` dropped; `__Host-`/`__Secure-`
  stay in front). On each request the app receives only its own cookies,
  under their original names (`Cookie: sid=abc`).
- `Service-Worker-Allowed` is stripped, so a service worker can't take over
  other clients' paths.
- The app receives `X-Forwarded-Prefix: /<fp>`, `X-Forwarded-Host`,
  `X-Forwarded-Proto`, `X-Forwarded-For` and `X-Request-Id`.

For app authors: use relative URLs (`./app.js`, `fetch("api/x")`), or a
relative build base (Vite `base: "./"`). An app that calls `fetch("/api")`
works through the Referer fallback, and its cookies are sent with it. Page
JavaScript reading `document.cookie` sees the namespaced names (`<fp>.sid`);
HttpOnly cookies are unaffected.

**Security note: clients are not isolated from each other.** Every client is
served from the same origin (one scheme + host), so the browser treats all of
them as one site. Cookie namespacing prevents accidental collisions; it is
**not** a security boundary. JavaScript on any client's page (from a bug such
as XSS in that app, or a malicious client owner) can:

- request another client's pages with the visitor's cookies for that client,
  and read the responses;
- read other clients' non-HttpOnly cookies via `document.cookie`;
- possibly register a service worker (a background script the browser keeps)
  at `/` through the Referer fallback, which would intercept every page on the
  server, including other clients and the homepage.

Only allowlist keys you trust with each other, e.g. your own machines. Giving
each client its own origin (subdomain mode, `<fp>.tunnel.example.com`) would fix
this; it needs a domain with a wildcard certificate and is not implemented.

Errors produced by the server itself (not your app) are plain, with standard
status text and nothing that mentions clients or tunnels: `502 Bad Gateway`
when the client is offline, `504` when it doesn't answer in time, `413` when the
body is too large. 5xx codes make webhook senders retry later. The server log
records the reason (`kind=offline`, `timeout`, `too-large`, `throttled` and so
on).

## Server configuration

| Env | Default | Meaning |
|---|---|---|
| `PUBLIC_BASE_URL` | (required) | The exact URL clients pass to `--server`. The handshake signs it, so a mismatch denies every client. The server refuses to start without it. |
| `ALLOWED_KEYS` | (unset) | Fingerprints, comma or newline separated. When set, replaces the file. |
| `ALLOWED_KEYS_FILE` | `./allowed_keys` | One fingerprint per line, `# comments` allowed. |
| `LISTEN_ADDR` | `:8080` | Plain-HTTP listen address. |
| `PORT` | (unset) | If set (most hosts inject it), listen on `:$PORT`. |
| `TRUST_PROXY_HEADERS` | `false` | Honour `X-Forwarded-Proto/Host/For` from your hosting proxy. |
| `MAX_BODY_BYTES` | `10485760` | Request body cap (413 above it). |
| `RESPONSE_TIMEOUT` | `30s` | Wait for the client's response headers (504 after it). |
| `MAX_SESSIONS` | `100` | Concurrent clients. New keys get a retryable "server full". |
| `MAX_STREAMS` | `100` | Concurrent requests per client. |

The server refuses to start with an empty allowlist. After 10 failed
handshakes in a minute, an IP gets 429 on the tunnel endpoint. On SIGTERM it
stops accepting, drains in-flight requests (up to 15s) and closes tunnels;
clients reconnect on their own.

## Hosting

Requirements: **one always-on instance** (tunnels are held in memory),
WebSockets allowed, idle timeout above 30s (keepalive runs every 20s), and no
scale-to-zero.

- **Fly.io:** copy [`deploy/fly.toml`](deploy/fly.toml) and
  [`deploy/allowed_keys.example`](deploy/allowed_keys.example) (as `allowed_keys`)
  to the repo root, edit the app name and `PUBLIC_BASE_URL`, then run
  `make deploy` (runs `fly deploy`, stamping the homepage with the last commit
  time). Both root copies are git-ignored, so client fingerprints stay out of
  the repo. To allow or revoke a client: edit `allowed_keys`, `make deploy`.
  Don't also set the `ALLOWED_KEYS` secret: it silently replaces the file.
- **Any VM** (e.g. an always-free tier) + Caddy for automatic HTTPS:
  [`deploy/Caddyfile`](deploy/Caddyfile).
- **Docker:** `make docker`, then
  `docker run -p 8080:8080 -e PUBLIC_BASE_URL=… -e ALLOWED_KEYS=… swe-swe-url`.

Avoid serverless or scale-to-zero platforms (Cloud Run, Lambda, sleeping free
tiers) and multiple replicas.

Clients connect to `wss://<host>/_tunnel/connect`. The CLI builds this from
`--server`.

## Development

```sh
make test   # unit + integration tests (-race, goleak)
make vet    # go vet + gofmt check
make e2e    # builds the binary; runs server + client in both modes (needs curl, jq, python3)
```
