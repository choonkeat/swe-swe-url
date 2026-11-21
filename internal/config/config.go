// Package config loads server configuration from the environment.
package config

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Config is the server configuration.
type Config struct {
	// ListenAddr is the plain-HTTP address to listen on. TLS is terminated by hosting.
	ListenAddr string
	// PublicBaseURL is the externally visible base URL (e.g. https://host), without trailing slash.
	PublicBaseURL string
	// TrustProxyHeaders honours X-Forwarded-Proto/For/Host set by the hosting proxy.
	TrustProxyHeaders bool
}

// FromEnv builds a Config using getenv (usually os.Getenv).
func FromEnv(getenv func(string) string) (Config, error) {
	c := Config{ListenAddr: ":8080"}
	if v := getenv("LISTEN_ADDR"); v != "" {
		c.ListenAddr = v
	}
	if v := getenv("PUBLIC_BASE_URL"); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return c, fmt.Errorf("PUBLIC_BASE_URL: want http(s)://host, got %q", v)
		}
		c.PublicBaseURL = strings.TrimRight(v, "/")
	}
	if v := getenv("TRUST_PROXY_HEADERS"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("TRUST_PROXY_HEADERS: %w", err)
		}
		c.TrustProxyHeaders = b
	}
	return c, nil
}
