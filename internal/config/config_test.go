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

func TestProxyLimits(t *testing.T) {
	c, _ := FromEnv(env(nil))
	if c.MaxBodyBytes != 10<<20 || c.ResponseTimeout.String() != "30s" {
		t.Errorf("defaults: body=%d timeout=%v", c.MaxBodyBytes, c.ResponseTimeout)
	}
	c, err := FromEnv(env(map[string]string{"MAX_BODY_BYTES": "1024", "RESPONSE_TIMEOUT": "5s"}))
	if err != nil || c.MaxBodyBytes != 1024 || c.ResponseTimeout.String() != "5s" {
		t.Errorf("overrides: %+v %v", c, err)
	}
	for _, m := range []map[string]string{{"MAX_BODY_BYTES": "-1"}, {"MAX_BODY_BYTES": "x"}, {"RESPONSE_TIMEOUT": "soon"}} {
		if _, err := FromEnv(env(m)); err == nil {
			t.Errorf("expected error for %v", m)
		}
	}
}

func TestPortOverridesListenAddr(t *testing.T) {
	c, err := FromEnv(env(map[string]string{"LISTEN_ADDR": "127.0.0.1:9000", "PORT": "7777"}))
	if err != nil || c.ListenAddr != ":7777" {
		t.Errorf("ListenAddr = %q err=%v", c.ListenAddr, err)
	}
	if _, err := FromEnv(env(map[string]string{"PORT": "http"})); err == nil {
		t.Error("expected error for non-numeric PORT")
	}
}

func TestSessionLimits(t *testing.T) {
	c, _ := FromEnv(env(nil))
	if c.MaxSessions != 100 || c.MaxStreams != 100 {
		t.Errorf("defaults sessions=%d streams=%d", c.MaxSessions, c.MaxStreams)
	}
	c, err := FromEnv(env(map[string]string{"MAX_SESSIONS": "5", "MAX_STREAMS": "7"}))
	if err != nil || c.MaxSessions != 5 || c.MaxStreams != 7 {
		t.Errorf("overrides %+v %v", c, err)
	}
	if _, err := FromEnv(env(map[string]string{"MAX_SESSIONS": "0"})); err == nil {
		t.Error("expected error for MAX_SESSIONS=0")
	}
}
