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
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log := h.Log.With("remote", r.RemoteAddr)
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		log.Info("tunnel: websocket accept failed", "err", err)
		return
	}
	defer c.CloseNow()

	fp, ok := h.handshake(r.Context(), c, h.BaseURL(r))
	if !ok {
		log.Info("tunnel: handshake rejected")
		c.Close(websocket.StatusPolicyViolation, handshake.ErrDenied.Error())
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

func (h *Handler) handshake(ctx context.Context, c *websocket.Conn, base string) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, h.HandshakeTimeout)
	defer cancel()
	ch, err := handshake.NewChallenge(base)
	if err != nil {
		return "", false
	}
	if err := wsjson.Write(ctx, c, ch); err != nil {
		return "", false
	}
	var resp handshake.Response
	if err := wsjson.Read(ctx, c, &resp); err != nil {
		return "", false
	}
	fp, err := handshake.Verify(ch, resp, h.Allowed)
	if err != nil {
		wsjson.Write(ctx, c, handshake.Deny())
		return "", false
	}
	if err := wsjson.Write(ctx, c, handshake.Accept(base, fp)); err != nil {
		return "", false
	}
	return fp, true
}
