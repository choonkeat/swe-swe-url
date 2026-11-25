package server

import (
	"strings"
	"testing"

	"github.com/choonkeat/swe-swe-url/internal/usage"
	"github.com/choonkeat/swe-swe-url/internal/version"
)

func TestHomepageInstructions(t *testing.T) {
	h := newHarness(t, nil, nil)
	res, body := h.get(t, "/")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("got %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if !strings.Contains(body, `href="`+usage.Repo+`"`) {
		t.Error("homepage missing link to the source code")
	}
	for _, want := range []string{
		usage.Install,
		usage.Keygen,
		usage.ConnectTo(h.ts.URL),
		usage.ConnectExec(h.ts.URL),
		usage.AllowlistFile,
		"ALLOWED_KEYS",
		"X-Forwarded-Prefix",
	} {
		if !strings.Contains(body, htmlEscape(want)) {
			t.Errorf("homepage missing %q", want)
		}
	}
	if strings.Contains(body, h.fp) {
		t.Error("homepage must not list connected clients")
	}
}

func TestHomepageLastCommit(t *testing.T) {
	old := version.CommitTime
	defer func() { version.CommitTime = old }()
	h := newHarness(t, nil, nil)

	version.CommitTime = "2026-11-25T18:04:05+08:00"
	if _, body := h.get(t, "/"); !strings.Contains(body, "Last commit: <time datetime=\"2026-11-25T10:04:05Z\">2026-11-25 10:04 UTC</time>") {
		t.Error("homepage missing last commit time")
	}

	version.CommitTime = ""
	if _, body := h.get(t, "/"); strings.Contains(body, "Last commit") {
		t.Error("homepage shows a last commit line with no known time")
	}
}

// Errors the tunnel produces itself look like any server's: standard status
// text, no extra headers, nothing about clients or tunnels.
func TestOfflineIsPlain502(t *testing.T) {
	h := newHarness(t, nil, nil)
	res, body := h.get(t, h.prefix+"/x")
	if res.StatusCode != 502 || body != "Bad Gateway\n" {
		t.Errorf("got %d %q", res.StatusCode, body)
	}
	if _, ok := res.Header["X-Swe-Swe-Url-Error"]; ok {
		t.Error("tunnel errors must not carry a marker header")
	}
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(s)
}
