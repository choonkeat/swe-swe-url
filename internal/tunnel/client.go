package tunnel

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/hashicorp/yamux"

	"github.com/choonkeat/swe-swe-url/internal/handshake"
)

// DefaultKeepAlive is the yamux keepalive interval used by clients.
const DefaultKeepAlive = 20 * time.Second

// ClientSession is the client's end of a tunnel. Each accepted stream is one
// HTTP request from the server.
type ClientSession struct{ mux *yamux.Session }

// Accept waits for the next stream from the server.
func (c *ClientSession) Accept() (net.Conn, error) { return c.mux.Accept() }

// Close ends the session.
func (c *ClientSession) Close() error { return c.mux.Close() }

// Addr makes ClientSession a net.Listener, so http.Serve(cs, handler) works.
func (c *ClientSession) Addr() net.Addr { return c.mux.Addr() }

// Done is closed when the session ends.
func (c *ClientSession) Done() <-chan struct{} { return c.mux.CloseChan() }

// Dial connects to serverURL (http(s)://host[/]), authenticates with priv and
// starts the multiplexed session. On denial it returns handshake.ErrDenied.
func Dial(ctx context.Context, serverURL string, priv ed25519.PrivateKey) (*ClientSession, handshake.Result, error) {
	var res handshake.Result
	base := strings.TrimRight(serverURL, "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, res, fmt.Errorf("server URL must be http(s)://host, got %q", serverURL)
	}
	u.Scheme = map[string]string{"http": "ws", "https": "wss"}[u.Scheme]
	u.Path = strings.TrimRight(u.Path, "/") + Path

	hctx, cancel := context.WithTimeout(ctx, handshake.Timeout)
	defer cancel()
	c, _, err := websocket.Dial(hctx, u.String(), nil)
	if err != nil {
		return nil, res, err
	}
	var ch handshake.Challenge
	if err := wsjson.Read(hctx, c, &ch); err != nil {
		c.CloseNow()
		return nil, res, fmt.Errorf("reading challenge: %w", err)
	}
	resp, err := handshake.Sign(priv, ch, base)
	if err != nil {
		c.CloseNow()
		return nil, res, err
	}
	if err := wsjson.Write(hctx, c, resp); err != nil {
		c.CloseNow()
		return nil, res, err
	}
	if err := wsjson.Read(hctx, c, &res); err != nil {
		c.CloseNow()
		return nil, res, fmt.Errorf("reading result: %w", err)
	}
	if !res.OK {
		c.CloseNow()
		if res.Error == handshake.ErrDenied.Error() {
			return nil, res, handshake.ErrDenied
		}
		return nil, res, fmt.Errorf("server refused: %s", res.Error)
	}
	nc := websocket.NetConn(context.Background(), c, websocket.MessageBinary)
	mux, err := yamux.Client(nc, yamuxConfig(DefaultKeepAlive))
	if err != nil {
		c.CloseNow()
		return nil, res, err
	}
	return &ClientSession{mux: mux}, res, nil
}
