package server

import (
	"net/url"
	"strings"
)

// hasPrefixPath reports whether p is prefix itself or beneath it.
func hasPrefixPath(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// rewriteLocation maps an app redirect onto the public prefix. Absolute paths
// and same-host absolute URLs gain the prefix (unless already present);
// relative, scheme-relative and foreign URLs are left alone.
func rewriteLocation(loc, prefix, publicHost string) string {
	if strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") {
		if hasPrefixPath(strings.SplitN(loc, "?", 2)[0], prefix) {
			return loc
		}
		return prefix + loc
	}
	u, err := url.Parse(loc)
	if err != nil || u.Host != publicHost || (u.Scheme != "http" && u.Scheme != "https") {
		return loc
	}
	if !hasPrefixPath(u.Path, prefix) {
		u.Path = prefix + u.Path
		if u.RawPath != "" {
			u.RawPath = prefix + u.RawPath
		}
	}
	return u.String()
}

// Cookies: every client shares one origin, so a cookie name like "sid" would
// collide between clients (and leak one client's session to another). The
// server namespaces names per client instead of scoping paths, so a cookie set
// under /<fp>/ is still sent on Referer-fallback requests like fetch("/api"):
//
//	app sets   sid=abc; Path=/app  ->  browser stores <fp>.sid=abc; Path=/
//	browser    <fp>.sid=abc; <other>.x=1; y=2  ->  app receives sid=abc
//
// Browser name prefixes (__Host-, __Secure-) stay in front. Page scripts
// reading document.cookie see the namespaced names; HttpOnly cookies are
// unaffected. This prevents accidental collisions; it is not a security
// boundary against scripts on the same origin.

var cookieNamePrefixes = []string{"__Host-", "__Secure-"}

func splitCookieNamePrefix(name string) (prefix, rest string) {
	for _, p := range cookieNamePrefixes {
		if strings.HasPrefix(name, p) {
			return p, name[len(p):]
		}
	}
	return "", name
}

// rewriteSetCookie namespaces the cookie name to fp, sets Path=/ and drops
// Domain.
func rewriteSetCookie(sc, fp string) string {
	parts := strings.Split(sc, ";")
	name, value, _ := strings.Cut(parts[0], "=")
	bp, name := splitCookieNamePrefix(strings.TrimSpace(name))
	out := []string{bp + fp + "." + name + "=" + strings.TrimSpace(value)}
	pathAt := -1
	for _, a := range parts[1:] {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		k, _, _ := strings.Cut(a, "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "domain":
			continue
		case "path":
			if pathAt < 0 {
				pathAt = len(out)
				out = append(out, "Path=/") // keeps original position
			}
			continue
		}
		out = append(out, a)
	}
	if pathAt < 0 {
		out = append(out, "Path=/")
	}
	return strings.Join(out, "; ")
}

// filterCookies keeps only fp's namespaced cookies from a Cookie header and
// restores their original names.
func filterCookies(header, fp string) string {
	ns := fp + "."
	var out []string
	for _, c := range strings.Split(header, ";") {
		c = strings.TrimSpace(c)
		bp, rest := splitCookieNamePrefix(c)
		if strings.HasPrefix(rest, ns) {
			out = append(out, bp+rest[len(ns):])
		}
	}
	return strings.Join(out, "; ")
}
