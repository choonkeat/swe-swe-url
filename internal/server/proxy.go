package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// hopHeaders must not be forwarded by a proxy (RFC 9110 §7.6.1).
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func removeHopHeaders(h http.Header) {
	for _, f := range h.Values("Connection") {
		for _, k := range strings.Split(f, ",") {
			h.Del(strings.TrimSpace(k))
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func (s *Server) proxy(w http.ResponseWriter, r *http.Request, rt route) {
	log := s.log.With("fp", rt.fp, "method", r.Method, "path", rt.path)
	if isWebSocketUpgrade(r) {
		http.Error(w, "websocket passthrough is not supported", http.StatusNotImplemented)
		return
	}
	sess, ok := s.reg.Get(rt.fp)
	if !ok {
		http.Error(w, "client offline", http.StatusBadGateway)
		return
	}
	if r.ContentLength > s.cfg.MaxBodyBytes {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	prefix := "/" + rt.fp
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Path, out.URL.RawPath = rt.path, rt.rawPath
	body := &limitedBody{ReadCloser: http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)}
	out.Body = body
	removeHopHeaders(out.Header)
	out.Header.Set("X-Forwarded-Prefix", prefix)
	out.Header.Set("X-Forwarded-Host", s.publicHost(r))
	out.Header.Set("X-Forwarded-Proto", s.scheme(r))
	out.Header.Set("X-Forwarded-For", s.forwardedFor(r))

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.ResponseTimeout)
	defer cancel()
	stream, err := sess.OpenStream(ctx)
	if err != nil {
		log.Info("proxy: open stream failed", "err", err)
		http.Error(w, "client unavailable", http.StatusBadGateway)
		return
	}
	defer stream.Close()

	go func() {
		if err := out.Write(stream); err != nil {
			stream.Close() // unblock the response read
		}
	}()

	stream.SetReadDeadline(time.Now().Add(s.cfg.ResponseTimeout))
	res, err := http.ReadResponse(bufio.NewReader(stream), out)
	if body.tooLarge.Load() {
		if err == nil {
			res.Body.Close()
		}
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
			http.Error(w, "client did not respond in time", http.StatusGatewayTimeout)
			return
		}
		log.Info("proxy: bad response from client", "err", err)
		http.Error(w, "bad response from client", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	stream.SetReadDeadline(time.Time{})

	h := w.Header()
	for k, vs := range res.Header {
		h[k] = vs
	}
	removeHopHeaders(h)
	h.Del("Service-Worker-Allowed")
	if loc := h.Get("Location"); loc != "" {
		h.Set("Location", rewriteLocation(loc, prefix, s.publicHost(r)))
	}
	if cookies := h.Values("Set-Cookie"); len(cookies) > 0 {
		h.Del("Set-Cookie")
		for _, c := range cookies {
			h.Add("Set-Cookie", rewriteSetCookie(c, prefix))
		}
	}
	w.WriteHeader(res.StatusCode)

	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := res.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			rc.Flush()
		}
		if rerr != nil {
			return
		}
	}
}

// limitedBody records whether the body cap was hit. (Request.Write wraps body
// errors in an unexported type without Unwrap, so errors.As cannot see it.)
type limitedBody struct {
	io.ReadCloser
	tooLarge atomic.Bool
}

func (b *limitedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		b.tooLarge.Store(true)
	}
	return n, err
}
