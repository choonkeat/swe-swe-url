// Package tunnel carries HTTP streams between the server and clients over a
// WebSocket multiplexed with yamux.
package tunnel

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/hashicorp/yamux"

	"github.com/choonkeat/swe-swe-url/internal/handshake"
	"github.com/choonkeat/swe-swe-url/internal/registry"
)

// Path is where clients connect.
const Path = "/_tunnel/connect"

// Handler accepts tunnel clients at Path.
type Handler struct {
	Registry         *registry.Registry[*Session]
	Allowed          func(fp string) bool
	BaseURL          func(r *http.Request) string // public base, no trailing slash
	HandshakeTimeout time.Duration
	MaxStreams       int
	KeepAlive        time.Duration
	Log              *slog.Logger
	// Admit, if set, is consulted after a key is verified; a non-nil error
	// refuses the session with that (retryable) message, e.g. "server full".
	Admit func(fp string) error
	// OnDenied, if set, is called when a handshake fails authentication.
	OnDenied func(r *http.Request)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log := h.Log.With("remote", r.RemoteAddr)
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		log.Info("tunnel: websocket accept failed", "err", err)
		return
	}
	defer c.CloseNow()

	fp, reason := h.handshake(r.Context(), c, h.BaseURL(r), r)
	if reason != "" {
		log.Info("tunnel: handshake rejected", "reason", reason, "fp", fp)
		c.Close(websocket.StatusPolicyViolation, reason)
		return
	}
	log = log.With("fp", fp)

	nc := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
	mux, err := yamux.Server(nc, yamuxConfig(h.KeepAlive))
	if err != nil {
		log.Error("tunnel: yamux", "err", err)
		return
	}
	sess := newSession(fp, mux, h.MaxStreams)
	release := h.Registry.Register(fp, sess)
	log.Info("tunnel: connected")

	select {
	case <-mux.CloseChan():
	case <-r.Context().Done():
	}
	release()
	mux.Close()
	log.Info("tunnel: disconnected")
}

// handshake returns the verified fingerprint, or a non-empty rejection reason.
func (h *Handler) handshake(ctx context.Context, c *websocket.Conn, base string, r *http.Request) (fp, reason string) {
	denied := handshake.ErrDenied.Error()
	// Count the failure before telling the client, so a client that retries
	// the moment it sees "denied" is already throttled.
	deny := func() {
		if h.OnDenied != nil {
			h.OnDenied(r)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, h.HandshakeTimeout)
	defer cancel()
	ch, err := handshake.NewChallenge(base)
	if err != nil {
		return "", "internal error"
	}
	if err := wsjson.Write(ctx, c, ch); err != nil {
		return "", "write challenge: " + err.Error()
	}
	var resp handshake.Response
	if err := wsjson.Read(ctx, c, &resp); err != nil {
		deny()
		return "", denied // timeouts and garbage count as failed authentication
	}
	fp, err = handshake.Verify(ch, resp, h.Allowed)
	if err != nil {
		deny()
		wsjson.Write(ctx, c, handshake.Deny())
		return "", denied
	}
	if h.Admit != nil {
		if err := h.Admit(fp); err != nil {
			wsjson.Write(ctx, c, handshake.Result{Error: err.Error()})
			return fp, err.Error()
		}
	}
	if err := wsjson.Write(ctx, c, handshake.Accept(base, fp)); err != nil {
		return fp, "write result: " + err.Error()
	}
	return fp, ""
}
