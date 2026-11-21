package allowlist

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
)

const (
	fpA = "copdsqhgjnkjc4rardm2bv2bmk"
	fpB = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestParse(t *testing.T) {
	l, err := Parse(strings.NewReader(`
# team laptops
` + fpA + `   # laptop

	` + fpB + `
`))
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != 2 || !l.Contains(fpA) || !l.Contains(fpB) {
		t.Errorf("got len=%d A=%v B=%v", l.Len(), l.Contains(fpA), l.Contains(fpB))
	}
	if l.Contains("bbbbbbbbbbbbbbbbbbbbbbbbbb") {
		t.Error("contains unlisted fingerprint")
	}
}

func TestParseBadLine(t *testing.T) {
	_, err := Parse(strings.NewReader(fpA + "\nnot-a-fingerprint\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("want error mentioning line 2, got %v", err)
	}
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func files(m map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if s, ok := m[p]; ok {
			return []byte(s), nil
		}
		return nil, fs.ErrNotExist
	}
}

func TestLoadEnvWinsOverFile(t *testing.T) {
	l, src, err := Load(env(map[string]string{"ALLOWED_KEYS": fpA + "," + fpB}),
		files(map[string]string{"./allowed_keys": "cccccccccccccccccccccccccc\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if src != "env ALLOWED_KEYS" || l.Len() != 2 || !l.Contains(fpA) {
		t.Errorf("src=%q len=%d", src, l.Len())
	}
}

func TestLoadEnvNewlines(t *testing.T) {
	l, _, err := Load(env(map[string]string{"ALLOWED_KEYS": fpA + "  # a\n" + fpB}), files(nil))
	if err != nil || l.Len() != 2 {
		t.Fatalf("len=%v err=%v", l, err)
	}
}

func TestLoadFile(t *testing.T) {
	l, src, err := Load(env(map[string]string{"ALLOWED_KEYS_FILE": "/etc/keys"}),
		files(map[string]string{"/etc/keys": fpA + "\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if src != "file /etc/keys" || !l.Contains(fpA) {
		t.Errorf("src=%q", src)
	}
}

func TestLoadDefaultFile(t *testing.T) {
	l, _, err := Load(env(nil), files(map[string]string{"./allowed_keys": fpA}))
	if err != nil || !l.Contains(fpA) {
		t.Fatalf("err=%v", err)
	}
}

func TestLoadRefusesEmpty(t *testing.T) {
	cases := map[string][2]map[string]string{
		"nothing configured": {nil, nil},
		"empty file":         {nil, {"./allowed_keys": "# nobody\n"}},
		"blank env":          {{"ALLOWED_KEYS": " , "}, nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := Load(env(c[0]), files(c[1]))
			if !errors.Is(err, ErrEmpty) {
				t.Fatalf("want ErrEmpty, got %v", err)
			}
		})
	}
}

func TestLoadBadEnvEntry(t *testing.T) {
	_, _, err := Load(env(map[string]string{"ALLOWED_KEYS": fpA + ",nope"}), files(nil))
	if err == nil || errors.Is(err, ErrEmpty) {
		t.Fatalf("want parse error, got %v", err)
	}
}
