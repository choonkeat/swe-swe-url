package server

import (
	_ "embed"
	"html/template"
	"net/http"

	"github.com/choonkeat/swe-swe-url/internal/usage"
)

//go:embed assets/home.html
var homeHTML string

var homeTmpl = template.Must(template.New("home").Parse(homeHTML))

func (s *Server) homepage(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	homeTmpl.Execute(w, map[string]string{
		"Base":          base,
		"Repo":          usage.Repo,
		"Install":       usage.Install,
		"Keygen":        usage.Keygen,
		"Fingerprint":   usage.Fingerprint,
		"ConnectTo":     usage.ConnectTo(base),
		"ConnectExec":   usage.ConnectExec(base),
		"AllowlistFile": usage.AllowlistFile,
	})
}
