package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	type want struct {
		fp, path, raw, redirect string
		code                    int
		ok                      bool
	}
	cases := []struct {
		name, target, referer string
		want                  want
	}{
		{"deep subpath", "/" + fp + "/foo/bar/hello.txt", "", want{fp, "/foo/bar/hello.txt", "", "", 0, true}},
		{"query kept", "/" + fp + "/search?q=a&b=2", "", want{fp, "/search", "", "", 0, true}},
		{"encoding kept", "/" + fp + "/a%2Fb", "", want{fp, "/a/b", "/a%2Fb", "", 0, true}},
		{"root", "/" + fp + "/", "", want{fp, "/", "", "", 0, true}},
		{"no trailing slash", "/" + fp, "", want{"", "", "", "/" + fp + "/", 301, false}},
		{"no trailing slash keeps query", "/" + fp + "?x=1", "", want{"", "", "", "/" + fp + "/?x=1", 301, false}},
		{"trailing slash in subpath kept", "/" + fp + "/dir/", "", want{fp, "/dir/", "", "", 0, true}},
		{"dotdot cannot stay on id", "/" + fp + "/../" + other + "/x", "", want{other, "/x", "", "", 0, true}},
		{"encoded dotdot escapes to nothing", "/" + fp + "/%2e%2e/%2e%2e/etc/passwd", "", want{"", "", "", "", 0, false}},
		{"dotdot inside subpath", "/" + fp + "/a/../b", "", want{fp, "/b", "", "", 0, true}},
		{"referer fallback", "/app.js", "http://tunnel.example.com/" + fp + "/", want{fp, "/app.js", "", "", 0, true}},
		{"referer fallback deep", "/api/x?y=1", "http://tunnel.example.com/" + fp + "/page/sub", want{fp, "/api/x", "", "", 0, true}},
		{"foreign referer", "/app.js", "http://evil.com/" + fp + "/", want{"", "", "", "", 0, false}},
		{"referer without fp", "/app.js", "http://tunnel.example.com/nope/", want{"", "", "", "", 0, false}},
		{"navigation via referer redirects", "/about?x=1", "http://tunnel.example.com/" + fp + "/page", want{"", "", "", "/" + fp + "/about?x=1", 307, false}},
		{"navigation to root redirects", "/", "http://tunnel.example.com/" + fp + "/page", want{"", "", "", "/" + fp + "/", 307, false}},
		{"navigation keeps encoding", "/a%2Fb", "http://tunnel.example.com/" + fp + "/", want{"", "", "", "/" + fp + "/a%2Fb", 307, false}},
		{"navigation without referer fp", "/about", "http://tunnel.example.com/nope", want{"", "", "", "", 0, false}},
		{"no referer", "/app.js", "", want{"", "", "", "", 0, false}},
		{"malformed fp", "/" + fp[:25] + "/x", "", want{"", "", "", "", 0, false}},
		{"uppercase fp", "/COPDSQHGJNKJC4RARDM2BV2BMK/x", "", want{"", "", "", "", 0, false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://tunnel.example.com"+c.target, nil)
			if c.referer != "" {
				r.Header.Set("Referer", c.referer)
			}
			if strings.HasPrefix(c.name, "navigation") {
				r.Header.Set("Sec-Fetch-Mode", "navigate")
			}
			rt, redirect, code, ok := resolve(r)
			got := want{rt.fp, rt.path, rt.rawPath, redirect, code, ok}
			if got != c.want {
				t.Errorf("resolve(%q)\n got  %+v\n want %+v", c.target, got, c.want)
			}
		})
	}
}
