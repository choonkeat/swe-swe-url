package server

import (
	"net/http/httptest"
	"testing"
)

func TestResolve(t *testing.T) {
	type want struct {
		fp, path, raw, redirect string
		ok                      bool
	}
	cases := []struct {
		name, target, referer string
		want                  want
	}{
		{"deep subpath", "/" + fp + "/foo/bar/hello.txt", "", want{fp, "/foo/bar/hello.txt", "", "", true}},
		{"query kept", "/" + fp + "/search?q=a&b=2", "", want{fp, "/search", "", "", true}},
		{"encoding kept", "/" + fp + "/a%2Fb", "", want{fp, "/a/b", "/a%2Fb", "", true}},
		{"root", "/" + fp + "/", "", want{fp, "/", "", "", true}},
		{"no trailing slash", "/" + fp, "", want{"", "", "", "/" + fp + "/", false}},
		{"no trailing slash keeps query", "/" + fp + "?x=1", "", want{"", "", "", "/" + fp + "/?x=1", false}},
		{"trailing slash in subpath kept", "/" + fp + "/dir/", "", want{fp, "/dir/", "", "", true}},
		{"dotdot cannot stay on id", "/" + fp + "/../" + other + "/x", "", want{other, "/x", "", "", true}},
		{"encoded dotdot escapes to nothing", "/" + fp + "/%2e%2e/%2e%2e/etc/passwd", "", want{"", "", "", "", false}},
		{"dotdot inside subpath", "/" + fp + "/a/../b", "", want{fp, "/b", "", "", true}},
		{"referer fallback", "/app.js", "http://tunnel.example.com/" + fp + "/", want{fp, "/app.js", "", "", true}},
		{"referer fallback deep", "/api/x?y=1", "http://tunnel.example.com/" + fp + "/page/sub", want{fp, "/api/x", "", "", true}},
		{"foreign referer", "/app.js", "http://evil.com/" + fp + "/", want{"", "", "", "", false}},
		{"referer without fp", "/app.js", "http://tunnel.example.com/nope/", want{"", "", "", "", false}},
		{"no referer", "/app.js", "", want{"", "", "", "", false}},
		{"malformed fp", "/" + fp[:25] + "/x", "", want{"", "", "", "", false}},
		{"uppercase fp", "/COPDSQHGJNKJC4RARDM2BV2BMK/x", "", want{"", "", "", "", false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "http://tunnel.example.com"+c.target, nil)
			if c.referer != "" {
				r.Header.Set("Referer", c.referer)
			}
			rt, redirect, ok := resolve(r)
			got := want{rt.fp, rt.path, rt.rawPath, redirect, ok}
			if got != c.want {
				t.Errorf("resolve(%q)\n got  %+v\n want %+v", c.target, got, c.want)
			}
		})
	}
}
