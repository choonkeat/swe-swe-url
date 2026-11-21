// Package server implements the swe-swe-url HTTP server.
package server

import (
	"net/http"

	"github.com/choonkeat/swe-swe-url/internal/config"
)

// New returns the root HTTP handler.
func New(cfg config.Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok"))
	})
	return mux
}
