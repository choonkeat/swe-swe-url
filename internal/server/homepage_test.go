package server

import (
	"strings"
	"testing"

	"github.com/choonkeat/swe-swe-url/internal/usage"
)

func TestHomepageInstructions(t *testing.T) {
	h := newHarness(t, nil, nil)
	res, body := h.get(t, "/")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("got %d %q", res.StatusCode, res.Header.Get("Content-Type"))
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

func TestOfflineHeaderMarksServerErrors(t *testing.T) {
	h := newHarness(t, nil, nil)
	res, _ := h.get(t, h.prefix+"/x")
	if res.StatusCode != 502 || res.Header.Get("X-Swe-Swe-Url-Error") != "offline" {
		t.Errorf("got %d %q", res.StatusCode, res.Header.Get("X-Swe-Swe-Url-Error"))
	}
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(s)
}
