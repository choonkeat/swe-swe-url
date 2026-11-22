package server

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/choonkeat/swe-swe-url/internal/config"
	"github.com/choonkeat/swe-swe-url/internal/identity"
	"github.com/choonkeat/swe-swe-url/internal/tunnel"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

type harness struct {
	ts     *httptest.Server
	srv    *Server
	fp     string
	prefix string
	client *http.Client
}

// newHarness starts the server and connects one allowlisted client whose
// streams are served by app.
func newHarness(t *testing.T, app http.Handler, tweak func(*config.Config)) *harness {
	t.Helper()
	priv, _ := identity.Generate()
	fp := identity.Fingerprint(priv.Public().(ed25519.PublicKey))
	cfg := config.Config{ListenAddr: ":0", MaxBodyBytes: 10 << 20, ResponseTimeout: 5 * time.Second}
	if tweak != nil {
		tweak(&cfg)
	}
	srv := New(Options{
		Config:  cfg,
		Allowed: func(s string) bool { return s == fp },
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	h := &harness{ts: ts, srv: srv, fp: fp, prefix: "/" + fp,
		client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if app == nil {
		return h
	}
	cs, res, err := tunnel.Dial(context.Background(), ts.URL, priv)
	if err != nil {
		t.Fatal(err)
	}
	if res.Prefix != h.prefix {
		t.Fatalf("handshake prefix %q", res.Prefix)
	}
	appSrv := &http.Server{Handler: app}
	go appSrv.Serve(cs)
	t.Cleanup(func() { cs.Close(); appSrv.Close() })
	deadline := time.Now().Add(3 * time.Second)
	for !srv.Connected(fp) {
		if time.Now().After(deadline) {
			t.Fatal("client never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return h
}

func (h *harness) do(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	res, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func (h *harness) get(t *testing.T, path string, hdr ...string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", h.ts.URL+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	return h.do(t, req)
}

func TestHealthzAndHomepage(t *testing.T) {
	h := newHarness(t, nil, nil)
	if res, body := h.get(t, "/healthz"); res.StatusCode != 200 || body != "ok" {
		t.Errorf("healthz %d %q", res.StatusCode, body)
	}
	if res, _ := h.get(t, "/"); res.StatusCode != 200 {
		t.Errorf("homepage %d", res.StatusCode)
	}
	if res, _ := h.get(t, "/_tunnel/other"); res.StatusCode != 404 {
		t.Errorf("reserved path %d", res.StatusCode)
	}
}

func TestGetPostRoundTrip(t *testing.T) {
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Seen-Path", r.URL.RequestURI())
		w.Header().Set("X-Seen-Prefix", r.Header.Get("X-Forwarded-Prefix"))
		w.Header().Set("X-Seen-Host", r.Header.Get("X-Forwarded-Host"))
		fmt.Fprintf(w, "%s %s", r.Method, body)
	}), nil)

	res, body := h.get(t, h.prefix+"/foo/bar/hello.txt?q=1")
	if res.StatusCode != 200 || body != "GET " {
		t.Fatalf("GET %d %q", res.StatusCode, body)
	}
	if got := res.Header.Get("X-Seen-Path"); got != "/foo/bar/hello.txt?q=1" {
		t.Errorf("app saw path %q", got)
	}
	if got := res.Header.Get("X-Seen-Prefix"); got != h.prefix {
		t.Errorf("app saw X-Forwarded-Prefix %q, want handshake prefix %q", got, h.prefix)
	}
	if got := res.Header.Get("X-Seen-Host"); got != strings.TrimPrefix(h.ts.URL, "http://") {
		t.Errorf("app saw X-Forwarded-Host %q", got)
	}

	req, _ := http.NewRequest("POST", h.ts.URL+h.prefix+"/hook", strings.NewReader(`{"a":1}`))
	if res, body := h.do(t, req); res.StatusCode != 200 || body != `POST {"a":1}` {
		t.Errorf("POST %d %q", res.StatusCode, body)
	}
}

func TestTrailingSlashRedirect(t *testing.T) {
	h := newHarness(t, http.NotFoundHandler(), nil)
	res, _ := h.get(t, h.prefix+"?x=1")
	if res.StatusCode != 301 || res.Header.Get("Location") != h.prefix+"/?x=1" {
		t.Errorf("got %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestResponseRewrites(t *testing.T) {
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "sid=1; Path=/; Domain=example.com")
		w.Header().Set("Service-Worker-Allowed", "/")
		http.Redirect(w, r, "/login", http.StatusFound)
	}), nil)
	res, _ := h.get(t, h.prefix+"/private")
	if res.StatusCode != 302 || res.Header.Get("Location") != h.prefix+"/login" {
		t.Errorf("redirect %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if got := res.Header.Get("Set-Cookie"); got != h.prefix[1:]+".sid=1; Path=/" {
		t.Errorf("Set-Cookie %q", got)
	}
	if _, ok := res.Header["Service-Worker-Allowed"]; ok {
		t.Error("Service-Worker-Allowed not stripped")
	}
}

func TestRefererFallback(t *testing.T) {
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "served "+r.URL.Path)
	}), nil)
	res, body := h.get(t, "/app.js", "Referer", h.ts.URL+h.prefix+"/")
	if res.StatusCode != 200 || body != "served /app.js" {
		t.Errorf("got %d %q", res.StatusCode, body)
	}
	if res, _ := h.get(t, "/app.js"); res.StatusCode != 404 {
		t.Errorf("no referer: %d", res.StatusCode)
	}
	h.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, _ = h.get(t, "/about", "Referer", h.ts.URL+h.prefix+"/", "Sec-Fetch-Mode", "navigate")
	if res.StatusCode != 307 || res.Header.Get("Location") != h.prefix+"/about" {
		t.Errorf("navigation: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

// A login cookie set under /<fp>/ must reach the app on a Referer-fallback
// request like fetch("/api/me"); other clients' cookies must not.
func TestCookiesFollowRefererFallback(t *testing.T) {
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			w.Header().Add("Set-Cookie", "sid=s3cret; Path=/; HttpOnly")
			return
		}
		fmt.Fprint(w, r.Header.Get("Cookie"))
	}), nil)
	jar, _ := cookiejar.New(nil)
	h.client.Jar = jar
	u, _ := url.Parse(h.ts.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: other + ".sid", Value: "theirs", Path: "/"}, {Name: "plain", Value: "1", Path: "/"}})
	if _, body := h.get(t, h.prefix+"/before-login"); body != "" {
		t.Errorf("before login: app saw Cookie %q", body)
	}
	h.get(t, h.prefix+"/login")

	if _, body := h.get(t, "/api/me", "Referer", h.ts.URL+h.prefix+"/"); body != "sid=s3cret" {
		t.Errorf("referer fallback: app saw Cookie %q", body)
	}
	if _, body := h.get(t, h.prefix+"/deep/page"); body != "sid=s3cret" {
		t.Errorf("prefixed path: app saw Cookie %q", body)
	}
}

func TestOfflineClient502(t *testing.T) {
	h := newHarness(t, nil, nil)
	if res, _ := h.get(t, h.prefix+"/x"); res.StatusCode != 502 {
		t.Errorf("got %d", res.StatusCode)
	}
}

func TestSlowHandler504(t *testing.T) {
	release := make(chan struct{})
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}), func(c *config.Config) { c.ResponseTimeout = 200 * time.Millisecond })
	defer close(release)
	if res, _ := h.get(t, h.prefix+"/slow"); res.StatusCode != 504 {
		t.Errorf("got %d", res.StatusCode)
	}
}

func TestOversizedBody413(t *testing.T) {
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
	}), func(c *config.Config) { c.MaxBodyBytes = 1024 })

	req, _ := http.NewRequest("POST", h.ts.URL+h.prefix+"/up", strings.NewReader(strings.Repeat("x", 2048)))
	if res, _ := h.do(t, req); res.StatusCode != 413 {
		t.Errorf("known length: got %d", res.StatusCode)
	}
	// unknown length (chunked)
	req, _ = http.NewRequest("POST", h.ts.URL+h.prefix+"/up", io.MultiReader(strings.NewReader(strings.Repeat("x", 4096))))
	if res, _ := h.do(t, req); res.StatusCode != 413 {
		t.Errorf("chunked: got %d", res.StatusCode)
	}
	// within limit still fine
	req, _ = http.NewRequest("POST", h.ts.URL+h.prefix+"/up", strings.NewReader("small"))
	if res, _ := h.do(t, req); res.StatusCode != 200 {
		t.Errorf("small: got %d", res.StatusCode)
	}
}

func TestSSEStreamsIncrementally(t *testing.T) {
	next := make(chan struct{})
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-next:
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, "data: 2\n\n")
	}), nil)
	res, err := h.client.Get(h.ts.URL + h.prefix + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	br := bufio.NewReader(res.Body)
	got := make(chan string, 1)
	go func() { line, _ := br.ReadString('\n'); got <- line }()
	select {
	case line := <-got:
		if line != "data: 1\n" {
			t.Fatalf("first line %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first event was buffered, not streamed")
	}
	close(next)
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "data: 2") {
		t.Errorf("rest %q", rest)
	}
}

func TestWebSocketUpgrade501(t *testing.T) {
	h := newHarness(t, http.NotFoundHandler(), nil)
	res, _ := h.get(t, h.prefix+"/ws", "Connection", "Upgrade", "Upgrade", "websocket")
	if res.StatusCode != 501 {
		t.Errorf("got %d", res.StatusCode)
	}
}
