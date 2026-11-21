package server

import "testing"

const fp = "copdsqhgjnkjc4rardm2bv2bmk"
const other = "aaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestRewriteLocation(t *testing.T) {
	p := "/" + fp
	for in, want := range map[string]string{
		"/login":                         p + "/login",
		"/":                              p + "/",
		"/login?next=/a":                 p + "/login?next=/a",
		p + "/already":                   p + "/already", // prefix-aware app
		p:                                p,
		"relative/path":                  "relative/path",
		"//evil.com/x":                   "//evil.com/x",
		"https://other.com/x":            "https://other.com/x",
		"https://tunnel.example.com/x":   "https://tunnel.example.com" + p + "/x",
		"http://tunnel.example.com/x?y":  "http://tunnel.example.com" + p + "/x?y",
		"https://tunnel.example.com" + p: "https://tunnel.example.com" + p,
		"":                               "",
	} {
		if got := rewriteLocation(in, p, "tunnel.example.com"); got != want {
			t.Errorf("rewriteLocation(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRewriteSetCookie(t *testing.T) {
	p := "/" + fp
	for in, want := range map[string]string{
		"sid=abc":                                     "sid=abc; Path=" + p + "/",
		"sid=abc; Path=/":                             "sid=abc; Path=" + p + "/",
		"sid=abc; Path=/app; HttpOnly":                "sid=abc; Path=" + p + "/app; HttpOnly",
		"sid=abc; path=/app":                          "sid=abc; Path=" + p + "/app",
		"sid=abc; Domain=example.com; Secure":         "sid=abc; Secure; Path=" + p + "/",
		"sid=abc; Path=" + p + "/x":                   "sid=abc; Path=" + p + "/x",
		"sid=a=b; Max-Age=60; SameSite=Lax; Path=/z ": "sid=a=b; Max-Age=60; SameSite=Lax; Path=" + p + "/z",
	} {
		if got := rewriteSetCookie(in, p); got != want {
			t.Errorf("rewriteSetCookie(%q)\n got  %q\n want %q", in, got, want)
		}
	}
}
