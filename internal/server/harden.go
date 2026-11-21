package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// NewHTTPServer wraps h with conservative timeouts. There is deliberately no
// WriteTimeout: proxied responses (SSE, downloads) and tunnels are long-lived.
func NewHTTPServer(h http.Handler, readHeaderTimeout time.Duration) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
}

// Run serves s on ln until ctx is done, then stops accepting, lets in-flight
// requests finish (up to drain), and closes all tunnels so clients reconnect
// to the next instance.
func Run(ctx context.Context, ln net.Listener, s *Server, log *slog.Logger, drain time.Duration) error {
	hs := NewHTTPServer(s, 10*time.Second)
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down; draining in-flight requests", "max", drain)
	sctx, cancel := context.WithTimeout(context.Background(), drain)
	defer cancel()
	err := hs.Shutdown(sctx) // tunnels are hijacked, so they stay up while requests drain
	s.CloseAll()
	if errors.Is(err, context.DeadlineExceeded) {
		hs.Close()
		log.Warn("drain timed out; forced close")
		return nil
	}
	if e := <-errc; !errors.Is(e, http.ErrServerClosed) {
		return e
	}
	return err
}

// throttle counts failed handshakes per IP within a window.
type throttle struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	m      map[string]*strike
}

type strike struct {
	n     int
	start time.Time
}

func newThrottle(limit int, window time.Duration) *throttle {
	return &throttle{limit: limit, window: window, m: map[string]*strike{}}
}

func (t *throttle) blocked(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[ip]
	if !ok {
		return false
	}
	if time.Since(s.start) > t.window {
		delete(t.m, ip)
		return false
	}
	return s.n >= t.limit
}

func (t *throttle) fail(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.m) > 10000 { // bound memory under a spray of addresses
		t.m = map[string]*strike{}
	}
	s, ok := t.m[ip]
	if !ok || time.Since(s.start) > t.window {
		s = &strike{start: time.Now()}
		t.m[ip] = s
	}
	s.n++
}

// clientIP is the address of the original client: the right-most
// X-Forwarded-For entry (added by the trusted hosting proxy) when trusted.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxyHeaders {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// statusWriter records what was sent, for the access log. Unwrap lets
// http.ResponseController (flush, hijack) reach the real writer.
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
	fp     string
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func newRequestID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}
