package server

import (
	_ "embed"
	"html/template"
	"net/http"
	"time"

	"github.com/choonkeat/swe-swe-url/internal/usage"
	"github.com/choonkeat/swe-swe-url/internal/version"
)

//go:embed assets/home.html
var homeHTML string

var homeTmpl = template.Must(template.New("home").Parse(homeHTML))

func (s *Server) homepage(w http.ResponseWriter, r *http.Request) {
	base := s.baseURL(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	updated, updatedISO := "", ""
	if t := version.LastCommit(); !t.IsZero() {
		updated, updatedISO = t.Format("2006-01-02 15:04 UTC"), t.Format(time.RFC3339)
	}
	homeTmpl.Execute(w, map[string]string{
		"Updated":       updated,
		"UpdatedISO":    updatedISO,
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
