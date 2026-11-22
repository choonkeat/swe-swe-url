package server

import (
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/choonkeat/swe-swe-url/internal/identity"
)

type route struct {
	fp      string // client fingerprint
	path    string // decoded path to forward
	rawPath string // escaped path to forward, if it differs from path's default encoding
}

// splitFP returns the fingerprint in the first segment of p (already cleaned)
// and the remainder.
func splitFP(p string) (fp, rest string, ok bool) {
	seg, rest, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !identity.IsFingerprint(seg) {
		return "", "", false
	}
	return seg, "/" + rest, true
}

// cleanPath resolves . and .. segments, keeping a trailing slash.
func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	c := path.Clean(p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return c
}

// resolve decides which client a request is for. Dot segments are resolved
// before routing, so the chosen client and forwarded path always agree.
// A non-empty redirect means "send status code with Location: redirect".
func resolve(r *http.Request) (rt route, redirect string, code int, ok bool) {
	clean := cleanPath(r.URL.Path)
	if fp, rest, found := splitFP(clean); found {
		if clean == "/"+fp {
			redirect = "/" + fp + "/"
			if r.URL.RawQuery != "" {
				redirect += "?" + r.URL.RawQuery
			}
			return route{}, redirect, http.StatusMovedPermanently, false
		}
		rt = route{fp: fp, path: rest}
		if clean == r.URL.Path && r.URL.RawPath != "" {
			raw := strings.TrimPrefix(r.URL.RawPath, "/"+fp)
			if (&url.URL{Path: rest}).EscapedPath() != raw {
				rt.rawPath = raw
			}
		}
		return rt, "", 0, true
	}
	// Fallback: absolute asset URLs from a page under /<fp>/.
	ref, err := url.Parse(r.Header.Get("Referer"))
	if err != nil || ref.Host != r.Host {
		return route{}, "", 0, false
	}
	fp, _, found := splitFP(cleanPath(ref.Path))
	if !found {
		return route{}, "", 0, false
	}
	rt = route{fp: fp, path: clean}
	if clean == r.URL.Path && r.URL.RawPath != "" {
		rt.rawPath = r.URL.RawPath
	}
	// A page opened through an absolute link (<a href="/about">) would leave
	// the browser at /about, which breaks on reload. Send it to /<fp>/about.
	// Temporary (307), so browsers don't remember it and the same path from
	// elsewhere (e.g. "/", the homepage) is unaffected.
	if r.Header.Get("Sec-Fetch-Mode") == "navigate" {
		redirect = "/" + fp + (&url.URL{Path: rt.path, RawPath: rt.rawPath}).EscapedPath()
		if r.URL.RawQuery != "" {
			redirect += "?" + r.URL.RawQuery
		}
		return route{}, redirect, http.StatusTemporaryRedirect, false
	}
	return rt, "", 0, true
}
