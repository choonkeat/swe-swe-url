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

// rewriteSetCookie scopes a cookie to the client's prefix and drops Domain.
// Note: Path scoping avoids collisions between clients; it is not a security
// boundary against scripts on the same origin.
func rewriteSetCookie(sc, prefix string) string {
	parts := strings.Split(sc, ";")
	out := []string{strings.TrimSpace(parts[0])}
	cookiePath, pathAt := "/", -1
	for _, a := range parts[1:] {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		k, v, _ := strings.Cut(a, "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "domain":
			continue
		case "path":
			if v = strings.TrimSpace(v); strings.HasPrefix(v, "/") {
				cookiePath = v
			}
			if pathAt < 0 {
				pathAt = len(out)
				out = append(out, "") // placeholder keeps original position
			}
			continue
		}
		out = append(out, a)
	}
	if !hasPrefixPath(cookiePath, prefix) {
		cookiePath = prefix + cookiePath
	}
	if pathAt < 0 {
		pathAt = len(out)
		out = append(out, "")
	}
	out[pathAt] = "Path=" + cookiePath
	return strings.Join(out, "; ")
}
