// Package config loads server configuration from the environment.
package config

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Config is the server configuration.
type Config struct {
	// ListenAddr is the plain-HTTP address to listen on. TLS is terminated by hosting.
	ListenAddr string
	// PublicBaseURL is the externally visible base URL (e.g. https://host), without trailing slash.
	PublicBaseURL string
	// TrustProxyHeaders honours X-Forwarded-Proto/For/Host set by the hosting proxy.
	TrustProxyHeaders bool
	// MaxBodyBytes caps proxied request bodies (MAX_BODY_BYTES, default 10 MiB).
	MaxBodyBytes int64
	// ResponseTimeout bounds the wait for a client's response headers (RESPONSE_TIMEOUT, default 30s).
	ResponseTimeout time.Duration
	// MaxSessions caps concurrently connected clients (MAX_SESSIONS, default 100).
	MaxSessions int
	// MaxStreams caps concurrent requests per client (MAX_STREAMS, default 100).
	MaxStreams int
}

// FromEnv builds a Config using getenv (usually os.Getenv).
func FromEnv(getenv func(string) string) (Config, error) {
	c := Config{ListenAddr: ":8080", MaxBodyBytes: 10 << 20, ResponseTimeout: 30 * time.Second, MaxSessions: 100, MaxStreams: 100}
	if v := getenv("LISTEN_ADDR"); v != "" {
		c.ListenAddr = v
	}
	if v := getenv("PORT"); v != "" { // injected by most hosting platforms
		if _, err := strconv.ParseUint(v, 10, 16); err != nil {
			return c, fmt.Errorf("PORT: want a port number, got %q", v)
		}
		c.ListenAddr = ":" + v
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
	if v := getenv("MAX_BODY_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return c, fmt.Errorf("MAX_BODY_BYTES: want positive integer, got %q", v)
		}
		c.MaxBodyBytes = n
	}
	if v := getenv("RESPONSE_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return c, fmt.Errorf("RESPONSE_TIMEOUT: want duration like 30s, got %q", v)
		}
		c.ResponseTimeout = d
	}
	for name, dst := range map[string]*int{"MAX_SESSIONS": &c.MaxSessions, "MAX_STREAMS": &c.MaxStreams} {
		if v := getenv(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return c, fmt.Errorf("%s: want positive integer, got %q", name, v)
			}
			*dst = n
		}
	}
	return c, nil
}
