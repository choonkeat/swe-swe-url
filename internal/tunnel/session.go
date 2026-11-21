package tunnel

import (
	"context"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

// Session is the server's handle on one connected client.
type Session struct {
	FP  string
	mux *yamux.Session
	sem chan struct{}
}

func newSession(fp string, mux *yamux.Session, maxStreams int) *Session {
	if maxStreams <= 0 {
		maxStreams = 100
	}
	return &Session{FP: fp, mux: mux, sem: make(chan struct{}, maxStreams)}
}

// OpenStream opens a stream to the client, waiting for a free slot under the
// per-session cap until ctx is done.
func (s *Session) OpenStream(ctx context.Context) (net.Conn, error) {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.mux.CloseChan():
		return nil, io.ErrClosedPipe
	}
	st, err := s.mux.OpenStream()
	if err != nil {
		<-s.sem
		return nil, err
	}
	return &stream{Stream: st, release: func() { <-s.sem }}, nil
}

// Close tears down the session.
func (s *Session) Close() error { return s.mux.Close() }

// Done is closed when the session ends.
func (s *Session) Done() <-chan struct{} { return s.mux.CloseChan() }

// stream wraps a yamux stream: CloseWrite sends FIN (yamux's Close is a
// half-close); Close does that and frees the session slot exactly once.
type stream struct {
	*yamux.Stream
	finOnce, relOnce sync.Once
	release          func()
}

func (c *stream) CloseWrite() error {
	var err error
	c.finOnce.Do(func() { err = c.Stream.Close() })
	return err
}

func (c *stream) Close() error {
	err := c.CloseWrite()
	c.relOnce.Do(c.release)
	return err
}

func yamuxConfig(keepAlive time.Duration) *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = keepAlive > 0
	if keepAlive > 0 {
		cfg.KeepAliveInterval = keepAlive
		cfg.ConnectionWriteTimeout = keepAlive
	}
	cfg.StreamCloseTimeout = time.Minute
	cfg.LogOutput = nil
	cfg.Logger = log.New(io.Discard, "", 0)
	return cfg
}
