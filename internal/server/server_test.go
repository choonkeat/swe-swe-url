package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/choonkeat/swe-swe-url/internal/config"
)

func newTestServer(t *testing.T) *httptest.Server {
	ts := httptest.NewServer(New(Options{
		Config:  config.Config{ListenAddr: ":0"},
		Allowed: func(string) bool { return false },
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestHealthz(t *testing.T) {
	ts := newTestServer(t)
	res, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(body) != "ok" {
		t.Errorf("got %d %q, want 200 \"ok\"", res.StatusCode, body)
	}
}

func TestUnknownPath404(t *testing.T) {
	ts := newTestServer(t)
	res, err := http.Get(ts.URL + "/nope")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Errorf("got %d, want 404", res.StatusCode)
	}
}
