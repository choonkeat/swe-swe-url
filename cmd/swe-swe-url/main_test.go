package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/choonkeat/swe-swe-url/internal/identity"
)

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestKeygenAndFingerprint(t *testing.T) {
	key := filepath.Join(t.TempDir(), "id_ed25519")
	code, out, errOut := runCLI("keygen", "--key", key)
	if code != 0 {
		t.Fatalf("keygen exit %d: %s", code, errOut)
	}
	st, err := os.Stat(key)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", err, st)
	}
	priv, _ := identity.Load(key)
	fp := identity.Fingerprint(priv.Public().(ed25519.PublicKey))
	line := strings.TrimSpace(out)
	if !strings.HasPrefix(line, fp+"  # ") {
		t.Errorf("stdout %q should start with %q", line, fp+"  # ")
	}
	if !strings.Contains(errOut, "admin") {
		t.Errorf("stderr should tell user to send the line to the admin: %q", errOut)
	}

	code, out2, _ := runCLI("fingerprint", "--key", key)
	if code != 0 || strings.TrimSpace(out2) != line {
		t.Errorf("fingerprint exit %d %q, want %q", code, out2, line)
	}

	code, _, errOut = runCLI("keygen", "--key", key)
	if code == 0 || !strings.Contains(errOut, "exists") {
		t.Errorf("second keygen exit %d %q", code, errOut)
	}
	if again, _ := identity.Load(key); !again.Equal(priv) {
		t.Error("key was overwritten")
	}
}

func TestServerRequiresPublicBaseURL(t *testing.T) {
	t.Setenv("PUBLIC_BASE_URL", "")
	t.Setenv("ALLOWED_KEYS", "copdsqhgjnkjc4rardm2bv2bmk")
	if code, _, errOut := runCLI("server", "-listen", "127.0.0.1:0"); code != 2 || !strings.Contains(errOut, "PUBLIC_BASE_URL is required") {
		t.Errorf("exit %d %q", code, errOut)
	}
}

func TestConnectRequiresServer(t *testing.T) {
	if code, _, errOut := runCLI("connect"); code != 2 || !strings.Contains(errOut, "--server") {
		t.Errorf("exit %d %q", code, errOut)
	}
}

func TestConnectMissingKey(t *testing.T) {
	code, _, errOut := runCLI("connect", "--server", "http://127.0.0.1:1", "--key", filepath.Join(t.TempDir(), "nope"), "--to", "localhost:1")
	if code != 2 || !strings.Contains(errOut, "keygen") {
		t.Errorf("exit %d %q", code, errOut)
	}
}
