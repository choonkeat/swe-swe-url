package client

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
)

// Message is one NDJSON line. Requests (written to the program's stdin) use
// ID, Method, Path, Headers, Body; responses (read from its stdout) use ID,
// Status, Headers, Body. BodyEncoding is "base64" or empty (plain text).
type Message struct {
	ID           string      `json:"id"`
	Method       string      `json:"method,omitempty"`
	Path         string      `json:"path,omitempty"`
	Status       int         `json:"status,omitempty"`
	Headers      http.Header `json:"headers,omitempty"`
	Body         string      `json:"body,omitempty"`
	BodyEncoding string      `json:"body_encoding,omitempty"`
}

// StdioOptions configures a StdioHandler.
type StdioOptions struct {
	// Decode removes Content-Encoding (gzip, deflate, br) and sends textual
	// bodies as plain strings. Without it, bodies are base64 of the raw bytes.
	Decode  bool
	Timeout time.Duration // wait for a response (default 30s) before 504
	MaxBody int64         // request body cap (default 10 MiB) before 413
	Log     *slog.Logger
}

// StdioHandler bridges HTTP requests to a program speaking NDJSON.
type StdioHandler struct {
	opts    StdioOptions
	out     io.Writer
	outMu   sync.Mutex
	nextID  atomic.Uint64
	mu      sync.Mutex
	pending map[string]chan Message
	done    chan struct{}
}

// NewStdioHandler writes requests to out and reads responses from in.
func NewStdioHandler(in io.Reader, out io.Writer, opts StdioOptions) *StdioHandler {
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	if opts.MaxBody <= 0 {
		opts.MaxBody = 10 << 20
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	h := &StdioHandler{opts: opts, out: out, pending: map[string]chan Message{}, done: make(chan struct{})}
	go h.readLoop(in)
	return h
}

// Done is closed when the program's output (our input) reaches EOF.
func (h *StdioHandler) Done() <-chan struct{} { return h.done }

func (h *StdioHandler) readLoop(in io.Reader) {
	defer close(h.done)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), int(h.opts.MaxBody)*2+64<<10)
	for sc.Scan() {
		var m Message
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil || m.ID == "" {
			h.opts.Log.Warn("stdio: skipping malformed line", "err", err, "line", truncate(sc.Text(), 200))
			continue
		}
		h.mu.Lock()
		ch, ok := h.pending[m.ID]
		delete(h.pending, m.ID)
		h.mu.Unlock()
		if !ok {
			h.opts.Log.Warn("stdio: response for unknown or expired id", "id", m.ID)
			continue
		}
		ch <- m
	}
	if err := sc.Err(); err != nil {
		h.opts.Log.Error("stdio: reading responses", "err", err)
	}
}

func (h *StdioHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.opts.MaxBody))
	if err != nil {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	hdr := r.Header.Clone()
	if r.Host != "" {
		hdr.Set("Host", r.Host)
	}
	if h.opts.Decode {
		if dec, ok := decodeBody(raw, hdr.Get("Content-Encoding"), h.opts.MaxBody); ok {
			raw = dec
			hdr.Del("Content-Encoding")
			hdr.Set("Content-Length", strconv.Itoa(len(raw)))
		}
	}
	req := Message{ID: strconv.FormatUint(h.nextID.Add(1), 10), Method: r.Method, Path: r.URL.RequestURI(), Headers: hdr}
	if len(raw) > 0 {
		if h.opts.Decode && isText(hdr.Get("Content-Type")) && utf8.Valid(raw) {
			req.Body = string(raw)
		} else {
			req.Body, req.BodyEncoding = base64.StdEncoding.EncodeToString(raw), "base64"
		}
	} else if !h.opts.Decode {
		req.BodyEncoding = "base64"
	}

	ch := make(chan Message, 1)
	h.mu.Lock()
	h.pending[req.ID] = ch
	h.mu.Unlock()
	defer func() { h.mu.Lock(); delete(h.pending, req.ID); h.mu.Unlock() }()

	line, _ := json.Marshal(req)
	h.outMu.Lock()
	_, err = h.out.Write(append(line, '\n'))
	h.outMu.Unlock()
	if err != nil {
		http.Error(w, "handler program is not accepting input", http.StatusBadGateway)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.opts.Timeout)
	defer cancel()
	var res Message
	select {
	case res = <-ch:
	case <-h.done:
		http.Error(w, "handler program exited", http.StatusBadGateway)
		return
	case <-ctx.Done():
		http.Error(w, "handler program did not respond in time", http.StatusGatewayTimeout)
		return
	}

	body := []byte(res.Body)
	if res.BodyEncoding == "base64" {
		if body, err = base64.StdEncoding.DecodeString(res.Body); err != nil {
			http.Error(w, "handler program sent invalid base64 body", http.StatusBadGateway)
			return
		}
	}
	for k, vs := range res.Headers {
		if strings.EqualFold(k, "Content-Length") {
			continue // recomputed from the actual body
		}
		w.Header()[http.CanonicalHeaderKey(k)] = vs
	}
	if res.Status == 0 {
		res.Status = http.StatusOK
	}
	w.WriteHeader(res.Status)
	w.Write(body)
}

func decodeBody(b []byte, encoding string, limit int64) ([]byte, bool) {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, false
		}
		r = zr
	case "deflate":
		r = flate.NewReader(bytes.NewReader(b))
	case "br":
		r = brotli.NewReader(bytes.NewReader(b))
	default:
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(out)) > limit {
		return nil, false
	}
	return out, true
}

func isText(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	switch {
	case strings.HasPrefix(mt, "text/"),
		mt == "application/json", strings.HasSuffix(mt, "+json"),
		mt == "application/xml", strings.HasSuffix(mt, "+xml"),
		mt == "application/x-www-form-urlencoded",
		mt == "application/javascript", mt == "application/graphql":
		return true
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
