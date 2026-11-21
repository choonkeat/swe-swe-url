package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"go.uber.org/goleak"

	"github.com/choonkeat/swe-swe-url/internal/handshake"
	"github.com/choonkeat/swe-swe-url/internal/identity"
	"github.com/choonkeat/swe-swe-url/internal/registry"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

type env struct {
	ts      *httptest.Server
	reg     *registry.Registry[*Session]
	handler *Handler
	allowed map[string]bool
}

func newEnv(t *testing.T, tweak func(*Handler)) *env {
	t.Helper()
	e := &env{reg: registry.New[*Session](), allowed: map[string]bool{}}
	e.handler = &Handler{
		Registry:         e.reg,
		Allowed:          func(fp string) bool { return e.allowed[fp] },
		HandshakeTimeout: 2 * time.Second,
		MaxStreams:       100,
		KeepAlive:        time.Second,
		Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if tweak != nil {
		tweak(e.handler)
	}
	e.ts = httptest.NewServer(e.handler)
	e.handler.BaseURL = func(*http.Request) string { return e.ts.URL }
	t.Cleanup(e.ts.Close)
	return e
}

func (e *env) key(t *testing.T, allow bool) (ed25519.PrivateKey, string) {
	t.Helper()
	priv, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	fp := identity.Fingerprint(priv.Public().(ed25519.PublicKey))
	e.allowed[fp] = allow
	return priv, fp
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// echo serves every stream the server opens by echoing bytes back.
func echo(cs *ClientSession) {
	for {
		c, err := cs.Accept()
		if err != nil {
			return
		}
		go func() { io.Copy(c, c); c.Close() }()
	}
}

func TestGoodKeyConnects(t *testing.T) {
	e := newEnv(t, nil)
	priv, fp := e.key(t, true)
	cs, res, err := Dial(context.Background(), e.ts.URL, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	if !res.OK || res.URL != e.ts.URL+"/"+fp+"/" || res.Prefix != "/"+fp || res.Mode != handshake.ModePath {
		t.Errorf("result = %+v", res)
	}
	waitFor(t, "registration", func() bool { _, ok := e.reg.Get(fp); return ok })
}

func TestDisallowedKey(t *testing.T) {
	e := newEnv(t, nil)
	priv, _ := e.key(t, false)
	_, _, err := Dial(context.Background(), e.ts.URL, priv)
	if !errors.Is(err, handshake.ErrDenied) {
		t.Fatalf("want ErrDenied, got %v", err)
	}
	if e.reg.Len() != 0 {
		t.Error("registry not empty")
	}
}

func wsURL(httpURL string) string { return "ws" + strings.TrimPrefix(httpURL, "http") + Path }

func TestBadSignatureClosesSocket(t *testing.T) {
	e := newEnv(t, nil)
	priv, _ := e.key(t, true)
	ctx := context.Background()
	c, _, err := websocket.Dial(ctx, wsURL(e.ts.URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	var ch handshake.Challenge
	if err := wsjson.Read(ctx, c, &ch); err != nil {
		t.Fatal(err)
	}
	resp, _ := handshake.Sign(priv, ch, ch.Server)
	resp.Sig[0] ^= 0xff
	wsjson.Write(ctx, c, resp)
	var res handshake.Result
	wsjson.Read(ctx, c, &res)
	if res.OK || res.Error != handshake.ErrDenied.Error() {
		t.Errorf("result = %+v", res)
	}
	if _, _, err := c.Read(ctx); err == nil {
		t.Error("socket still open after denial")
	}
	if e.reg.Len() != 0 {
		t.Error("registry not empty")
	}
}

func TestHandshakeTimeout(t *testing.T) {
	e := newEnv(t, func(h *Handler) { h.HandshakeTimeout = 200 * time.Millisecond })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, wsURL(e.ts.URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	start := time.Now()
	for { // read challenge, then keep reading until server hangs up
		if _, _, err := c.Read(ctx); err != nil {
			break
		}
	}
	if ctx.Err() != nil || time.Since(start) > 2*time.Second {
		t.Fatalf("server did not enforce handshake timeout (%v)", time.Since(start))
	}
}

func connect(t *testing.T, e *env) (*ClientSession, string) {
	t.Helper()
	priv, fp := e.key(t, true)
	cs, _, err := Dial(context.Background(), e.ts.URL, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	waitFor(t, "registration", func() bool { _, ok := e.reg.Get(fp); return ok })
	return cs, fp
}

func roundTrip(t *testing.T, s *Session, payload []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := s.OpenStream(ctx)
	if err != nil {
		t.Error(err)
		return
	}
	defer c.Close()
	go func() { c.Write(payload); c.(interface{ CloseWrite() error }).CloseWrite() }()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, payload) {
		t.Errorf("echo mismatch: len got=%d want=%d err=%v", len(got), len(payload), err)
	}
}

func TestEchoAndParallelStreams(t *testing.T) {
	e := newEnv(t, nil)
	cs, fp := connect(t, e)
	go echo(cs)
	s, _ := e.reg.Get(fp)

	big := make([]byte, 1<<20) // larger than default websocket read limit
	rand.Read(big)
	roundTrip(t, s, big)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			roundTrip(t, s, bytes.Repeat([]byte{byte(i)}, 1000+i))
		}(i)
	}
	wg.Wait()
}

func TestReconnectReplaces(t *testing.T) {
	e := newEnv(t, nil)
	priv, fp := e.key(t, true)
	old, _, err := Dial(context.Background(), e.ts.URL, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	waitFor(t, "first registration", func() bool { _, ok := e.reg.Get(fp); return ok })
	first, _ := e.reg.Get(fp)

	cur, _, err := Dial(context.Background(), e.ts.URL, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer cur.Close()
	waitFor(t, "replacement", func() bool { s, _ := e.reg.Get(fp); return s != first })
	waitFor(t, "old client closed", func() bool {
		select {
		case <-old.Done():
			return true
		default:
			return false
		}
	})
	time.Sleep(100 * time.Millisecond) // let old handler run its release
	s, ok := e.reg.Get(fp)
	if !ok || s == first {
		t.Fatal("old session's teardown removed the replacement")
	}
	go echo(cur)
	roundTrip(t, s, []byte("still works"))
}

func TestDisconnectUnregisters(t *testing.T) {
	e := newEnv(t, nil)
	cs, fp := connect(t, e)
	cs.Close()
	waitFor(t, "unregistration", func() bool { _, ok := e.reg.Get(fp); return !ok })
}

func TestStreamCap(t *testing.T) {
	e := newEnv(t, func(h *Handler) { h.MaxStreams = 2 })
	cs, fp := connect(t, e)
	go echo(cs)
	s, _ := e.reg.Get(fp)
	ctx := context.Background()
	a, err := s.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := s.OpenStream(short); err == nil {
		t.Fatal("third stream opened past cap")
	}
	a.Close()
	a.Close() // double close must not release twice
	c, err := s.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	short2, cancel2 := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel2()
	if _, err := s.OpenStream(short2); err == nil {
		t.Fatal("double Close released the semaphore twice")
	}
}

var _ net.Conn = (*stream)(nil)
