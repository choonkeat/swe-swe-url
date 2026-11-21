package handshake

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/choonkeat/swe-swe-url/internal/identity"
)

const server = "https://tunnel.example.com"

func setup(t *testing.T) (ed25519.PrivateKey, func(string) bool) {
	t.Helper()
	priv, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	fp := identity.Fingerprint(priv.Public().(ed25519.PublicKey))
	return priv, func(s string) bool { return s == fp }
}

func TestValidKeyAccepted(t *testing.T) {
	priv, allowed := setup(t)
	ch, err := NewChallenge(server)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := Sign(priv, ch, server)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := Verify(ch, resp, allowed)
	if err != nil {
		t.Fatal(err)
	}
	if want := identity.Fingerprint(priv.Public().(ed25519.PublicKey)); fp != want {
		t.Errorf("fp = %q, want %q", fp, want)
	}
}

func TestNoncesAreRandom(t *testing.T) {
	a, _ := NewChallenge(server)
	b, _ := NewChallenge(server)
	if len(a.Nonce) != NonceSize || string(a.Nonce) == string(b.Nonce) {
		t.Fatalf("nonce len=%d, equal=%v", len(a.Nonce), string(a.Nonce) == string(b.Nonce))
	}
}

func TestRejections(t *testing.T) {
	priv, allowed := setup(t)
	stranger, _ := identity.Generate()

	cases := map[string]func() (Challenge, Response){
		"key not on allowlist": func() (Challenge, Response) {
			ch, _ := NewChallenge(server)
			r, _ := Sign(stranger, ch, server)
			return ch, r
		},
		"wrong signature": func() (Challenge, Response) {
			ch, _ := NewChallenge(server)
			r, _ := Sign(priv, ch, server)
			r.Sig[0] ^= 0xff
			return ch, r
		},
		"replayed nonce from another session": func() (Challenge, Response) {
			old, _ := NewChallenge(server)
			r, _ := Sign(priv, old, server)
			fresh, _ := NewChallenge(server)
			return fresh, r
		},
		"signed for a different server": func() (Challenge, Response) {
			other := Challenge{Nonce: nil, Server: "https://evil.example.com"}
			ch, _ := NewChallenge(server)
			other.Nonce = ch.Nonce
			r, _ := Sign(priv, other, other.Server)
			return ch, r
		},
		"pubkey wrong length": func() (Challenge, Response) {
			ch, _ := NewChallenge(server)
			r, _ := Sign(priv, ch, server)
			r.PubKey = r.PubKey[:10]
			return ch, r
		},
		"empty response": func() (Challenge, Response) {
			ch, _ := NewChallenge(server)
			return ch, Response{}
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			ch, r := mk()
			fp, err := Verify(ch, r, allowed)
			if !errors.Is(err, ErrDenied) {
				t.Fatalf("want ErrDenied, got fp=%q err=%v", fp, err)
			}
			if err.Error() != ErrDenied.Error() {
				t.Errorf("error text leaks detail: %q", err)
			}
		})
	}
}

func TestClientRefusesUnexpectedServer(t *testing.T) {
	priv, _ := setup(t)
	ch, _ := NewChallenge("https://evil.example.com")
	if _, err := Sign(priv, ch, server); err == nil {
		t.Fatal("client signed a challenge for a server it did not dial")
	}
}

func TestMalformedJSON(t *testing.T) {
	var r Response
	for _, s := range []string{`{`, `{"pubkey":"!!!"}`, `[]`, `{"pubkey":"AAAA","sig":"AAAA"}`, `{}`} {
		if err := json.Unmarshal([]byte(s), &r); err == nil {
			if _, err := Verify(Challenge{Nonce: make([]byte, NonceSize), Server: server}, r, func(string) bool { return true }); !errors.Is(err, ErrDenied) {
				t.Errorf("%s: want ErrDenied, got %v", s, err)
			}
		}
	}
}

func TestJSONRoundTrip(t *testing.T) {
	priv, allowed := setup(t)
	ch, _ := NewChallenge(server)
	var ch2 Challenge
	roundTrip(t, ch, &ch2)
	r, _ := Sign(priv, ch2, server)
	var r2 Response
	roundTrip(t, r, &r2)
	if _, err := Verify(ch, r2, allowed); err != nil {
		t.Fatal(err)
	}
}

func roundTrip(t *testing.T, in, out any) {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
}

func TestAcceptResult(t *testing.T) {
	fp := "copdsqhgjnkjc4rardm2bv2bmk"
	r := Accept(server, fp)
	if !r.OK || r.Mode != ModePath || r.Error != "" {
		t.Fatalf("got %+v", r)
	}
	if r.URL != server+"/"+fp+"/" || !strings.HasSuffix(r.URL, "/") {
		t.Errorf("URL = %q", r.URL)
	}
	if r.Prefix != "/"+fp || !strings.HasSuffix(r.URL, r.Prefix+"/") {
		t.Errorf("Prefix = %q does not match URL %q", r.Prefix, r.URL)
	}
}

func TestDenyResult(t *testing.T) {
	r := Deny()
	if r.OK || r.Error != ErrDenied.Error() || r.URL != "" {
		t.Fatalf("got %+v", r)
	}
}
