package identity

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

// zeroKey is deterministic: ed25519 key from an all-zero seed.
func zeroKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(make([]byte, 32)) }

func TestFingerprintPinned(t *testing.T) {
	// Computed independently: sha256(pubkey) | base32 | lowercase | first 26 chars.
	const want = "copdsqhgjnkjc4rardm2bv2bmk"
	got := Fingerprint(zeroKey().Public().(ed25519.PublicKey))
	if got != want {
		t.Fatalf("Fingerprint = %q, want %q", got, want)
	}
	if !IsFingerprint(got) {
		t.Errorf("IsFingerprint(%q) = false", got)
	}
}

func TestIsFingerprint(t *testing.T) {
	for s, want := range map[string]bool{
		"copdsqhgjnkjc4rardm2bv2bmk":  true,
		"COPDSQHGJNKJC4RARDM2BV2BMK":  false, // lowercase only
		"copdsqhgjnkjc4rardm2bv2bm":   false, // 25
		"copdsqhgjnkjc4rardm2bv2bmkk": false, // 27
		"copdsqhgjnkjc4rardm2bv2bm1":  false, // '1' not base32
		"_tunnel":                     false,
		"":                            false,
	} {
		if got := IsFingerprint(s); got != want {
			t.Errorf("IsFingerprint(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "id_ed25519")
	priv, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(path, priv); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600", st.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !priv.Equal(got) {
		t.Error("loaded key differs from saved key")
	}
}

func TestSaveRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id")
	priv, _ := Generate()
	if err := Save(path, priv); err != nil {
		t.Fatal(err)
	}
	other, _ := Generate()
	if err := Save(path, other); err == nil {
		t.Fatal("expected error on overwrite")
	}
	got, _ := Load(path)
	if !priv.Equal(got) {
		t.Error("original key was modified")
	}
}

func TestLoadGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id")
	os.WriteFile(path, []byte("not a key"), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error")
	}
}
