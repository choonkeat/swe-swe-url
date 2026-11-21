package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/choonkeat/swe-swe-url/internal/config"
	"github.com/choonkeat/swe-swe-url/internal/handshake"
	"github.com/choonkeat/swe-swe-url/internal/identity"
	"github.com/choonkeat/swe-swe-url/internal/tunnel"
)

func genKey(t *testing.T) (ed25519.PrivateKey, string) {
	priv, _ := identity.Generate()
	return priv, identity.Fingerprint(priv.Public().(ed25519.PublicKey))
}

func TestSlowHeadersCut(t *testing.T) {
	srv := New(Options{Config: config.Config{}, Allowed: func(string) bool { return false }, Log: quiet()})
	hs := NewHTTPServer(srv, 200*time.Millisecond)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go hs.Serve(ln)
	defer hs.Close()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n") // never finish headers
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	io.ReadAll(c)
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("slow-headers connection not cut (%v)", el)
	}
}

func TestMaxSessions(t *testing.T) {
	privA, fpA := genKey(t)
	privB, fpB := genKey(t)
	srv := New(Options{
		Config:  config.Config{MaxSessions: 1},
		Allowed: func(s string) bool { return s == fpA || s == fpB },
		Log:     quiet(),
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	a, _, err := tunnel.Dial(context.Background(), ts.URL, privA)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	waitUntil(t, func() bool { return srv.Connected(fpA) })

	_, res, err := tunnel.Dial(context.Background(), ts.URL, privB)
	if err == nil || errors.Is(err, handshake.ErrDenied) {
		t.Fatalf("second client: want retryable 'server full' error, got %v", err)
	}
	if !strings.Contains(res.Error, "full") {
		t.Errorf("result %+v", res)
	}
	// the same key may still reconnect (replace) when full
	a2, _, err := tunnel.Dial(context.Background(), ts.URL, privA)
	if err != nil {
		t.Fatalf("reconnect of existing key refused: %v", err)
	}
	a2.Close()
}

func TestFailedHandshakeThrottle(t *testing.T) {
	stranger, _ := genKey(t)
	srv := New(Options{Config: config.Config{}, Allowed: func(string) bool { return false }, Log: quiet()})
	srv.throttle.limit = 3
	ts := httptest.NewServer(srv)
	defer ts.Close()

	for i := 0; i < 3; i++ {
		if _, _, err := tunnel.Dial(context.Background(), ts.URL, stranger); !errors.Is(err, handshake.ErrDenied) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	res, err := http.Get(ts.URL + tunnel.Path)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests {
		t.Errorf("after 3 failures: got %d, want 429", res.StatusCode)
	}
	// ordinary traffic is not throttled
	res, err = http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Errorf("healthz throttled: %d", res.StatusCode)
	}
	http.DefaultClient.CloseIdleConnections()
}

func TestGracefulShutdownDrains(t *testing.T) {
	started := make(chan struct{})
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		io.WriteString(w, "finished")
	}), nil)
	// Serve the same Server on a fresh listener we control via Run.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- Run(ctx, ln, h.srv, quiet(), 5*time.Second) }()

	var body string
	var code int
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		res, err := http.Get("http://" + ln.Addr().String() + h.prefix + "/slow")
		if err != nil {
			t.Error(err)
			return
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		code, body = res.StatusCode, string(b)
	}()
	<-started
	cancel() // SIGTERM equivalent
	wg.Wait()
	if code != 200 || body != "finished" {
		t.Errorf("in-flight request: %d %q", code, body)
	}
	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after drain")
	}
	if h.srv.Connected(h.fp) {
		t.Error("tunnels not closed on shutdown")
	}
}

func TestAccessLog(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(418)
	}), func(c *config.Config) {})
	h.srv.log = log
	h.srv.access = log
	req, _ := http.NewRequest("POST", h.ts.URL+h.prefix+"/tea", strings.NewReader("secret-body"))
	h.do(t, req)
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	for _, want := range []string{"fp=" + h.fp, "path=" + h.prefix + "/tea", "status=418", "duration=", "request_id="} {
		if !strings.Contains(out, want) {
			t.Errorf("access log missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "secret-body") {
		t.Error("access log contains request body")
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
