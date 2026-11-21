package config

import "testing"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDefaults(t *testing.T) {
	c, err := FromEnv(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want :8080", c.ListenAddr)
	}
	if c.PublicBaseURL != "" {
		t.Errorf("PublicBaseURL = %q, want empty", c.PublicBaseURL)
	}
	if c.TrustProxyHeaders {
		t.Errorf("TrustProxyHeaders = true, want false")
	}
}

func TestEnvOverrides(t *testing.T) {
	c, err := FromEnv(env(map[string]string{
		"LISTEN_ADDR":         "127.0.0.1:9000",
		"PUBLIC_BASE_URL":     "https://example.com/",
		"TRUST_PROXY_HEADERS": "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != "127.0.0.1:9000" {
		t.Errorf("ListenAddr = %q", c.ListenAddr)
	}
	if c.PublicBaseURL != "https://example.com" {
		t.Errorf("PublicBaseURL = %q, want trailing slash trimmed", c.PublicBaseURL)
	}
	if !c.TrustProxyHeaders {
		t.Errorf("TrustProxyHeaders = false")
	}
}

func TestInvalidValues(t *testing.T) {
	for name, m := range map[string]map[string]string{
		"bad bool": {"TRUST_PROXY_HEADERS": "maybe"},
		"bad url":  {"PUBLIC_BASE_URL": "not a url"},
		"no host":  {"PUBLIC_BASE_URL": "https://"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := FromEnv(env(m)); err == nil {
				t.Errorf("expected error for %v", m)
			}
		})
	}
}
