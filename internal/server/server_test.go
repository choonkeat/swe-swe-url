package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/choonkeat/swe-swe-url/internal/config"
)

func TestHealthz(t *testing.T) {
	ts := httptest.NewServer(New(config.Config{ListenAddr: ":0"}))
	defer ts.Close()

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
	ts := httptest.NewServer(New(config.Config{ListenAddr: ":0"}))
	defer ts.Close()

	res, err := http.Get(ts.URL + "/nope")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Errorf("got %d, want 404", res.StatusCode)
	}
}
