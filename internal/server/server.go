// Package server implements the swe-swe-url HTTP server: homepage, health,
// the tunnel endpoint and the path-routing proxy.
package server

import (
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/choonkeat/swe-swe-url/internal/config"
	"github.com/choonkeat/swe-swe-url/internal/handshake"
	"github.com/choonkeat/swe-swe-url/internal/registry"
	"github.com/choonkeat/swe-swe-url/internal/tunnel"
)

// Options configures a Server.
type Options struct {
	Config  config.Config
	Allowed func(fp string) bool
	Log     *slog.Logger
}

// Server is the root http.Handler.
type Server struct {
	cfg    config.Config
	log    *slog.Logger
	reg    *registry.Registry[*tunnel.Session]
	tunnel *tunnel.Handler
}

// New builds a Server.
func New(o Options) *Server {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Config.MaxBodyBytes == 0 {
		o.Config.MaxBodyBytes = 10 << 20
	}
	if o.Config.ResponseTimeout == 0 {
		o.Config.ResponseTimeout = 30 * time.Second
	}
	s := &Server{cfg: o.Config, log: o.Log, reg: registry.New[*tunnel.Session]()}
	s.tunnel = &tunnel.Handler{
		Registry:         s.reg,
		Allowed:          o.Allowed,
		BaseURL:          s.baseURL,
		HandshakeTimeout: handshake.Timeout,
		MaxStreams:       100,
		KeepAlive:        tunnel.DefaultKeepAlive,
		Log:              o.Log,
	}
	return s
}

// Disconnect drops fp's session, if any. The client will reconnect.
func (s *Server) Disconnect(fp string) {
	if sess, ok := s.reg.Get(fp); ok {
		sess.Close()
	}
}

// Connected reports whether a client with fp is currently connected.
func (s *Server) Connected(fp string) bool { _, ok := s.reg.Get(fp); return ok }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch p := r.URL.Path; {
	case p == "/healthz":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok"))
		return
	case p == tunnel.Path:
		s.tunnel.ServeHTTP(w, r)
		return
	case strings.HasPrefix(p, "/_tunnel/"):
		http.NotFound(w, r)
		return
	case p == "/" && r.Header.Get("Referer") == "":
		s.homepage(w, r)
		return
	}
	rt, redirect, ok := resolve(r)
	if redirect != "" {
		http.Redirect(w, r, redirect, http.StatusMovedPermanently)
		return
	}
	if !ok {
		if r.URL.Path == "/" {
			s.homepage(w, r)
			return
		}
		http.NotFound(w, r)
		return
	}
	s.proxy(w, r, rt)
}

// scheme is the public scheme of r.
func (s *Server) scheme(r *http.Request) string {
	if s.cfg.TrustProxyHeaders {
		if p := r.Header.Get("X-Forwarded-Proto"); p == "http" || p == "https" {
			return p
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// publicHost is the host clients' pages are served on.
func (s *Server) publicHost(r *http.Request) string {
	if s.cfg.PublicBaseURL != "" {
		if u, err := url.Parse(s.cfg.PublicBaseURL); err == nil {
			return u.Host
		}
	}
	if s.cfg.TrustProxyHeaders {
		if h := r.Header.Get("X-Forwarded-Host"); h != "" {
			return h
		}
	}
	return r.Host
}

// baseURL is the public base URL without trailing slash.
func (s *Server) baseURL(r *http.Request) string {
	if s.cfg.PublicBaseURL != "" {
		return s.cfg.PublicBaseURL
	}
	return s.scheme(r) + "://" + s.publicHost(r)
}

// clientIP is the original client address, honouring X-Forwarded-For only
// when the hosting proxy is trusted.
func (s *Server) forwardedFor(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if prior := r.Header.Get("X-Forwarded-For"); s.cfg.TrustProxyHeaders && prior != "" {
		return prior + ", " + ip
	}
	return ip
}
