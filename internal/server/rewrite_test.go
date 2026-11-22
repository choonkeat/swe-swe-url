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
	n := fp + "."
	for in, want := range map[string]string{
		"sid=abc":                                     n + "sid=abc; Path=/",
		"sid=abc; Path=/":                             n + "sid=abc; Path=/",
		"sid=abc; Path=/app; HttpOnly":                n + "sid=abc; Path=/; HttpOnly",
		"sid=abc; path=/app":                          n + "sid=abc; Path=/",
		"sid=abc; Domain=example.com; Secure":         n + "sid=abc; Secure; Path=/",
		"sid=a=b; Max-Age=60; SameSite=Lax; Path=/z ": n + "sid=a=b; Max-Age=60; SameSite=Lax; Path=/",
		" sid = abc ":                                 n + "sid=abc; Path=/",
		"__Host-sid=abc; Secure; Path=/":              "__Host-" + n + "sid=abc; Secure; Path=/",
		"__Secure-sid=abc; Secure":                    "__Secure-" + n + "sid=abc; Secure; Path=/",
	} {
		if got := rewriteSetCookie(in, fp); got != want {
			t.Errorf("rewriteSetCookie(%q)\n got  %q\n want %q", in, got, want)
		}
	}
}

func TestFilterCookies(t *testing.T) {
	n, o := fp+".", other+"."
	for in, want := range map[string]string{
		"":                                   "",
		n + "sid=abc":                        "sid=abc",
		n + "sid=abc; " + o + "sid=theirs":   "sid=abc",
		"plain=1; " + n + "a=1;" + n + "b=2": "a=1; b=2",
		o + "sid=theirs; plain=1":            "",
		"__Host-" + n + "sid=x; __Host-" + o + "sid=y": "__Host-sid=x",
		"__Secure-" + n + "t=1":                        "__Secure-t=1",
		n + "v=a=b":                                    "v=a=b",
		fp + "sid=nodot":                               "",
	} {
		if got := filterCookies(in, fp); got != want {
			t.Errorf("filterCookies(%q) = %q, want %q", in, got, want)
		}
	}
}
