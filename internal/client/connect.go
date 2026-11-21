// Package client runs the tunnel client: connect, reconnect, and serve each
// tunneled request with an http.Handler (reverse proxy or stdio bridge).
package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/choonkeat/swe-swe-url/internal/handshake"
	"github.com/choonkeat/swe-swe-url/internal/tunnel"
)

// ErrDenied means the server rejected the key; retrying will not help.
var ErrDenied = handshake.ErrDenied

// Options configures Connect.
type Options struct {
	Server    string
	Key       ed25519.PrivateKey
	Handler   http.Handler
	Log       *slog.Logger
	OnConnect func(handshake.Result)
	// Backoff bounds between reconnect attempts (defaults 1s and 30s).
	MinBackoff, MaxBackoff time.Duration
}

// Connect keeps a tunnel up until ctx is done or the key is denied. Each
// request from the server is served by opts.Handler.
func Connect(ctx context.Context, opts Options) error {
	if opts.MinBackoff <= 0 {
		opts.MinBackoff = time.Second
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = 30 * time.Second
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	backoff := opts.MinBackoff
	for {
		cs, res, err := tunnel.Dial(ctx, opts.Server, opts.Key)
		switch {
		case errors.Is(err, handshake.ErrDenied):
			return ErrDenied
		case ctx.Err() != nil:
			if cs != nil {
				cs.Close()
			}
			return nil
		case err != nil:
			wait := backoff/2 + rand.N(backoff/2+1)
			opts.Log.Warn("connect failed; retrying", "err", err, "in", wait.Round(time.Millisecond))
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil
			}
			backoff = min(backoff*2, opts.MaxBackoff)
			continue
		}
		backoff = opts.MinBackoff
		if opts.OnConnect != nil {
			opts.OnConnect(res)
		}
		serve(ctx, cs, opts.Handler)
		if ctx.Err() != nil {
			return nil
		}
		opts.Log.Warn("tunnel dropped; reconnecting")
	}
}

// serve handles streams until the session ends or ctx is done.
func serve(ctx context.Context, cs *tunnel.ClientSession, h http.Handler) {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 30 * time.Second}
	stop := context.AfterFunc(ctx, func() { cs.Close() })
	defer stop()
	srv.Serve(cs) // returns when cs.Accept fails, i.e. the session closed
	srv.Close()
	cs.Close()
}

// ToHandler reverse-proxies to target ("localhost:3000" or "http://host:port").
// X-Forwarded-* headers set by the server are passed through to the app.
func ToHandler(target string) (http.Handler, error) {
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return nil, errors.New("--to: want host:port or http://host:port")
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			// Rewrite strips these from Out; restore the server's values.
			for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v := pr.In.Header.Get(k); v != "" {
					pr.Out.Header.Set(k, v)
				}
			}
		},
		FlushInterval: -1, // stream (SSE etc.)
		ErrorLog:      slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
	}, nil
}
