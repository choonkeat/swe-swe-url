package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/choonkeat/swe-swe-url/internal/config"
	"github.com/choonkeat/swe-swe-url/internal/handshake"
	"github.com/choonkeat/swe-swe-url/internal/identity"
	"github.com/choonkeat/swe-swe-url/internal/server"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func startServer(t *testing.T, allow bool) (*httptest.Server, *server.Server, ed25519.PrivateKey, string) {
	t.Helper()
	priv, _ := identity.Generate()
	fp := identity.Fingerprint(priv.Public().(ed25519.PublicKey))
	srv := server.New(server.Options{
		Config:  config.Config{ListenAddr: ":0"},
		Allowed: func(s string) bool { return allow && s == fp },
		Log:     quiet,
	})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts, srv, priv, fp
}

func runConnect(t *testing.T, opts Options) (connected chan handshake.Result, done chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	connected = make(chan handshake.Result, 10)
	done = make(chan error, 1)
	opts.OnConnect = func(r handshake.Result) { connected <- r }
	opts.Log = quiet
	opts.MinBackoff, opts.MaxBackoff = 10*time.Millisecond, 50*time.Millisecond
	go func() { done <- Connect(ctx, opts) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Connect did not return after cancel")
		}
	})
	return connected, done
}

func waitResult(t *testing.T, ch chan handshake.Result) handshake.Result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for connect")
		return handshake.Result{}
	}
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestToModeEndToEnd(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s prefix=%s host=%s body=%s", r.Method, r.URL.RequestURI(),
			r.Header.Get("X-Forwarded-Prefix"), r.Header.Get("X-Forwarded-Host"), body)
	}))
	defer app.Close()
	ts, _, priv, fp := startServer(t, true)
	to, err := ToHandler(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	connected, _ := runConnect(t, Options{Server: ts.URL, Key: priv, Handler: to})
	res := waitResult(t, connected)
	if res.URL != ts.URL+"/"+fp+"/" {
		t.Fatalf("url %q", res.URL)
	}
	waitConnected(t, ts.URL, fp)

	code, body := get(t, res.URL+"a/b?c=1")
	want := fmt.Sprintf("GET /a/b?c=1 prefix=/%s host=%s body=", fp, ts.Listener.Addr())
	if code != 200 || body != want {
		t.Errorf("got %d %q\nwant %q", code, body, want)
	}
	pr, err := http.Post(res.URL+"hook", "text/plain", stringsReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(pr.Body)
	pr.Body.Close()
	if string(b) != fmt.Sprintf("POST /hook prefix=/%s host=%s body=payload", fp, ts.Listener.Addr()) {
		t.Errorf("POST got %q", b)
	}
}

func TestToModeTargetDown502(t *testing.T) {
	app := httptest.NewServer(http.NotFoundHandler())
	appURL := app.URL
	app.Close()
	ts, _, priv, fp := startServer(t, true)
	to, _ := ToHandler(appURL)
	connected, _ := runConnect(t, Options{Server: ts.URL, Key: priv, Handler: to})
	res := waitResult(t, connected)
	waitConnected(t, ts.URL, fp)
	if code, _ := get(t, res.URL); code != 502 {
		t.Errorf("got %d", code)
	}
}

func TestReconnectKeepsURL(t *testing.T) {
	ts, srv, priv, fp := startServer(t, true)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "alive") })
	connected, _ := runConnect(t, Options{Server: ts.URL, Key: priv, Handler: h})
	first := waitResult(t, connected)
	waitConnected(t, ts.URL, fp)
	srv.Disconnect(fp)
	second := waitResult(t, connected)
	if second.URL != first.URL {
		t.Errorf("URL changed: %q -> %q", first.URL, second.URL)
	}
	waitConnected(t, ts.URL, fp)
	if code, body := get(t, second.URL); code != 200 || body != "alive" {
		t.Errorf("after reconnect: %d %q", code, body)
	}
}

func TestDeniedExitsWithoutRetry(t *testing.T) {
	ts, _, priv, _ := startServer(t, false)
	_, done := runConnect(t, Options{Server: ts.URL, Key: priv, Handler: http.NotFoundHandler()})
	select {
	case err := <-done:
		if !errors.Is(err, ErrDenied) {
			t.Fatalf("got %v", err)
		}
		done <- err // let cleanup observe it
	case <-time.After(3 * time.Second):
		t.Fatal("Connect kept retrying a denied key")
	}
}

func TestServerDownRetries(t *testing.T) {
	ts, _, priv, _ := startServer(t, true)
	url := ts.URL
	ts.Close()
	connected, done := runConnect(t, Options{Server: url, Key: priv, Handler: http.NotFoundHandler()})
	select {
	case <-connected:
		t.Fatal("connected to a closed server?")
	case err := <-done:
		t.Fatalf("gave up instead of retrying: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
}

// waitConnected polls until the server routes to fp (registration is async).
func waitConnected(t *testing.T, base, fp string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		res, err := http.Get(base + "/" + fp + "/__probe")
		if err == nil {
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			// The server's own offline reply is a plain "Bad Gateway"; a 502
			// from the client's reverse proxy has an empty body.
			if res.StatusCode != http.StatusBadGateway || string(b) != "Bad Gateway\n" {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("client never became routable")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func stringsReader(s string) io.Reader { return &sr{s: s} }

type sr struct{ s string }

func (r *sr) Read(p []byte) (int, error) {
	if r.s == "" {
		return 0, io.EOF
	}
	n := copy(p, r.s)
	r.s = r.s[n:]
	return n, nil
}
