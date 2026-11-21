package client

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type stdioRig struct {
	ts      *httptest.Server
	h       *StdioHandler
	reqs    chan Message // what the program sees on its stdin
	rawOut  *bytes.Buffer
	respond func(Message)
	mu      sync.Mutex
}

// newStdioRig wires a StdioHandler to an in-test "program" via pipes.
func newStdioRig(t *testing.T, decode bool, timeout time.Duration) *stdioRig {
	t.Helper()
	progIn, handlerOut := io.Pipe() // handler writes requests, program reads
	handlerIn, progOut := io.Pipe() // program writes responses, handler reads
	h := NewStdioHandler(handlerIn, handlerOut, StdioOptions{
		Decode: decode, Timeout: timeout, MaxBody: 1 << 20,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	r := &stdioRig{h: h, reqs: make(chan Message, 100), rawOut: &bytes.Buffer{}}
	go func() {
		sc := bufio.NewScanner(progIn)
		sc.Buffer(nil, 4<<20)
		for sc.Scan() {
			line := sc.Bytes()
			r.mu.Lock()
			r.rawOut.Write(line)
			r.rawOut.WriteByte('\n')
			r.mu.Unlock()
			var m Message
			if err := json.Unmarshal(line, &m); err != nil {
				t.Errorf("stdout line is not JSON: %q", line)
				continue
			}
			r.reqs <- m
		}
	}()
	var wmu sync.Mutex
	r.respond = func(m Message) {
		b, _ := json.Marshal(m)
		wmu.Lock()
		progOut.Write(append(b, '\n'))
		wmu.Unlock()
	}
	r.ts = httptest.NewServer(h)
	t.Cleanup(func() { r.ts.Close(); progOut.Close(); handlerOut.Close() })
	return r
}

func TestStdioRoundTrip(t *testing.T) {
	r := newStdioRig(t, false, 2*time.Second)
	go func() {
		m := <-r.reqs
		if m.Method != "POST" || m.Path != "/hook?x=1" || m.BodyEncoding != "base64" {
			t.Errorf("request %+v", m)
		}
		if body, _ := base64.StdEncoding.DecodeString(m.Body); string(body) != "hello" {
			t.Errorf("body %q", body)
		}
		if m.Headers["X-Test"][0] != "1" {
			t.Errorf("headers %v", m.Headers)
		}
		r.respond(Message{ID: m.ID, Status: 201, Headers: http.Header{"X-Reply": {"yes"}}, Body: "done"})
	}()
	req, _ := http.NewRequest("POST", r.ts.URL+"/hook?x=1", strings.NewReader("hello"))
	req.Header.Set("X-Test", "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 201 || string(body) != "done" || res.Header.Get("X-Reply") != "yes" {
		t.Errorf("got %d %q %v", res.StatusCode, body, res.Header)
	}
}

func TestStdioOutOfOrder(t *testing.T) {
	r := newStdioRig(t, true, 2*time.Second)
	go func() {
		a, b := <-r.reqs, <-r.reqs
		r.respond(Message{ID: b.ID, Status: 200, Body: "for " + b.Path})
		r.respond(Message{ID: a.ID, Status: 200, Body: "for " + a.Path})
	}()
	var wg sync.WaitGroup
	for _, p := range []string{"/one", "/two"} {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			res, err := http.Get(r.ts.URL + p)
			if err != nil {
				t.Error(err)
				return
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if string(body) != "for "+p {
				t.Errorf("%s got %q", p, body)
			}
		}(p)
	}
	wg.Wait()
}

func TestStdioDecodeGzip(t *testing.T) {
	r := newStdioRig(t, true, 2*time.Second)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`{"event":"push"}`))
	zw.Close()
	go func() {
		m := <-r.reqs
		if m.Body != `{"event":"push"}` || m.BodyEncoding != "" {
			t.Errorf("decoded body %q enc %q", m.Body, m.BodyEncoding)
		}
		if _, ok := m.Headers["Content-Encoding"]; ok {
			t.Error("Content-Encoding not removed after decode")
		}
		r.respond(Message{ID: m.ID, Status: 204})
	}()
	req, _ := http.NewRequest("POST", r.ts.URL+"/hook", bytes.NewReader(gz.Bytes()))
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		t.Errorf("status %d", res.StatusCode)
	}
}

func TestStdioDecodeBinaryStaysBase64(t *testing.T) {
	r := newStdioRig(t, true, 2*time.Second)
	bin := []byte{0, 1, 2, 0xff, 0xfe}
	go func() {
		m := <-r.reqs
		got, _ := base64.StdEncoding.DecodeString(m.Body)
		if m.BodyEncoding != "base64" || !bytes.Equal(got, bin) {
			t.Errorf("enc %q body %v", m.BodyEncoding, got)
		}
		r.respond(Message{ID: m.ID, Status: 200, BodyEncoding: "base64", Body: base64.StdEncoding.EncodeToString(bin)})
	}()
	req, _ := http.NewRequest("POST", r.ts.URL+"/bin", bytes.NewReader(bin))
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !bytes.Equal(body, bin) {
		t.Errorf("response body %v", body)
	}
}

func TestStdioTimeout504(t *testing.T) {
	r := newStdioRig(t, false, 150*time.Millisecond)
	go func() { <-r.reqs }() // never answer
	res, err := http.Get(r.ts.URL + "/slow")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 504 {
		t.Errorf("status %d", res.StatusCode)
	}
}

func TestStdioMalformedLineSkipped(t *testing.T) {
	progIn, handlerOut := io.Pipe()
	handlerIn, progOut := io.Pipe()
	h := NewStdioHandler(handlerIn, handlerOut, StdioOptions{Timeout: 2 * time.Second, MaxBody: 1 << 20,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ts := httptest.NewServer(h)
	defer ts.Close()
	defer progOut.Close()
	defer handlerOut.Close()
	go func() {
		sc := bufio.NewScanner(progIn)
		for sc.Scan() {
			var m Message
			json.Unmarshal(sc.Bytes(), &m)
			io.WriteString(progOut, "this is not json\n")
			io.WriteString(progOut, `{"id":"no-such-id","status":200}`+"\n")
			b, _ := json.Marshal(Message{ID: m.ID, Status: 200, Body: "ok"})
			progOut.Write(append(b, '\n'))
		}
	}()
	res, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != "ok" {
		t.Errorf("got %d %q", res.StatusCode, body)
	}
}

func TestStdioStdinClosedSignalsDone(t *testing.T) {
	handlerIn, progOut := io.Pipe()
	h := NewStdioHandler(handlerIn, io.Discard, StdioOptions{Timeout: time.Second, MaxBody: 1024,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	progOut.Close()
	select {
	case <-h.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Done not closed after stdin EOF")
	}
}
