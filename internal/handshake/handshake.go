// Package handshake implements the challenge/response that authenticates a
// tunnel client. It is pure logic; transport lives elsewhere.
//
//	server -> client  Challenge{nonce, server}
//	client -> server  Response{pubkey, sig}   sig = ed25519(payload(server, nonce))
//	server -> client  Result{ok, url, mode, prefix} | Result{error}
package handshake

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/choonkeat/swe-swe-url/internal/identity"
)

const (
	// Version is the domain-separation tag included in every signed payload.
	Version = "swe-swe-url-v1"
	// NonceSize is the number of random bytes in a challenge.
	NonceSize = 32
	// Timeout bounds the whole handshake.
	Timeout = 10 * time.Second
	// ModePath means the client is served at <base>/<fingerprint>/.
	ModePath = "path"
)

// ErrDenied is the only error clients ever see; it never says why.
var ErrDenied = errors.New("access denied")

// Challenge is sent by the server.
type Challenge struct {
	Nonce  []byte `json:"nonce"`
	Server string `json:"server"`
}

// Response is sent by the client.
type Response struct {
	PubKey []byte `json:"pubkey"`
	Sig    []byte `json:"sig"`
}

// Result is the server's verdict.
type Result struct {
	OK     bool   `json:"ok"`
	URL    string `json:"url,omitempty"`
	Mode   string `json:"mode,omitempty"`
	Prefix string `json:"prefix,omitempty"`
	Error  string `json:"error,omitempty"`
}

// NewChallenge creates a challenge with a fresh random nonce.
func NewChallenge(server string) (Challenge, error) {
	n := make([]byte, NonceSize)
	if _, err := rand.Read(n); err != nil {
		return Challenge{}, err
	}
	return Challenge{Nonce: n, Server: server}, nil
}

func payload(server string, nonce []byte) []byte {
	p := make([]byte, 0, len(Version)+len(server)+len(nonce)+2)
	p = append(p, Version+"\n"+server+"\n"...)
	return append(p, nonce...)
}

// Sign answers ch. It refuses if ch.Server is not the server the client
// intended to reach, so a malicious server cannot relay another's challenge.
func Sign(priv ed25519.PrivateKey, ch Challenge, expectedServer string) (Response, error) {
	if ch.Server != expectedServer {
		return Response{}, fmt.Errorf("server identifies as %q, expected %q", ch.Server, expectedServer)
	}
	if len(ch.Nonce) != NonceSize {
		return Response{}, fmt.Errorf("bad nonce length %d", len(ch.Nonce))
	}
	return Response{
		PubKey: priv.Public().(ed25519.PublicKey),
		Sig:    ed25519.Sign(priv, payload(ch.Server, ch.Nonce)),
	}, nil
}

// Verify checks resp against the challenge this session issued and the
// allowlist. On success it returns the client's fingerprint.
func Verify(ch Challenge, resp Response, allowed func(fp string) bool) (string, error) {
	if len(resp.PubKey) != ed25519.PublicKeySize || len(resp.Sig) != ed25519.SignatureSize || len(ch.Nonce) != NonceSize {
		return "", ErrDenied
	}
	pub := ed25519.PublicKey(resp.PubKey)
	if !ed25519.Verify(pub, payload(ch.Server, ch.Nonce), resp.Sig) {
		return "", ErrDenied
	}
	fp := identity.Fingerprint(pub)
	if !allowed(fp) {
		return "", ErrDenied
	}
	return fp, nil
}

// Accept builds the success result for fp under base (no trailing slash).
func Accept(base, fp string) Result {
	return Result{OK: true, URL: base + "/" + fp + "/", Mode: ModePath, Prefix: "/" + fp}
}

// Deny builds the generic failure result.
func Deny() Result { return Result{Error: ErrDenied.Error()} }
