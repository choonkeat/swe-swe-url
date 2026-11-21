// Package allowlist holds the fingerprints permitted to register a tunnel.
package allowlist

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/choonkeat/swe-swe-url/internal/identity"
)

// ErrEmpty means no fingerprints were configured; the server must not run open.
var ErrEmpty = errors.New("allowlist is empty: set ALLOWED_KEYS or populate ALLOWED_KEYS_FILE (default ./allowed_keys)")

// DefaultFile is used when ALLOWED_KEYS_FILE is unset.
const DefaultFile = "./allowed_keys"

// List is an immutable set of fingerprints.
type List struct{ fps map[string]struct{} }

// Contains reports whether fp is allowed.
func (l *List) Contains(fp string) bool { _, ok := l.fps[fp]; return ok }

// Len is the number of fingerprints.
func (l *List) Len() int { return len(l.fps) }

// Parse reads lines of "<fingerprint>  # optional comment". Blank lines and
// full-line comments are skipped; any other malformed line is an error.
func Parse(r io.Reader) (*List, error) {
	l := &List{fps: map[string]struct{}{}}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !identity.IsFingerprint(line) {
			return nil, fmt.Errorf("line %d: %q is not a fingerprint", n, line)
		}
		l.fps[line] = struct{}{}
	}
	return l, sc.Err()
}

// Load reads ALLOWED_KEYS (comma/newline separated) if set, else the file named
// by ALLOWED_KEYS_FILE (default ./allowed_keys). It returns the list and a
// human-readable description of its source. An empty result is ErrEmpty.
func Load(getenv func(string) string, readFile func(string) ([]byte, error)) (*List, string, error) {
	var (
		l   *List
		src string
		err error
	)
	if v := getenv("ALLOWED_KEYS"); v != "" {
		src = "env ALLOWED_KEYS"
		l, err = Parse(strings.NewReader(strings.ReplaceAll(v, ",", "\n")))
	} else {
		path := getenv("ALLOWED_KEYS_FILE")
		if path == "" {
			path = DefaultFile
		}
		src = "file " + path
		b, rerr := readFile(path)
		if rerr != nil {
			return nil, src, fmt.Errorf("%w (%v)", ErrEmpty, rerr)
		}
		l, err = Parse(strings.NewReader(string(b)))
	}
	if err != nil {
		return nil, src, fmt.Errorf("%s: %w", src, err)
	}
	if l.Len() == 0 {
		return nil, src, ErrEmpty
	}
	return l, src, nil
}
