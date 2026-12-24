package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWrap(t *testing.T) {
	v, err := New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := New(bytes.Repeat([]byte{2}, 32))
	token, key := NewToken("at_"), NewKey()
	w := v.Wrap(token, key, "grant1")
	if got, err := v.Unwrap(token, w, "grant1"); err != nil || !bytes.Equal(got, key) {
		t.Fatal("round trip failed", err)
	}
	for name, open := range map[string]func() ([]byte, error){
		"another token":      func() ([]byte, error) { return v.Unwrap(NewToken("at_"), w, "grant1") },
		"the token's hash":   func() ([]byte, error) { return v.Unwrap(string(Hash(token)), w, "grant1") },
		"another server key": func() ([]byte, error) { return other.Unwrap(token, w, "grant1") },
		"another grant":      func() ([]byte, error) { return v.Unwrap(token, w, "grant2") },
		"changed data":       func() ([]byte, error) { c := bytes.Clone(w); c[len(c)-1] ^= 1; return v.Unwrap(token, c, "grant1") },
		"empty data":         func() ([]byte, error) { return v.Unwrap(token, nil, "grant1") },
	} {
		if _, err := open(); err == nil {
			t.Errorf("opened with %s", name)
		}
	}
	if bytes.Equal(v.Subkey("a"), v.Subkey("b")) {
		t.Error("subkeys are not separate")
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	a, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(dir)
	if err != nil || !bytes.Equal(a.key, b.key) {
		t.Fatal("key was not kept", err)
	}
	p := filepath.Join(dir, "server.key")
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	_ = os.Chmod(p, 0o644)
	if _, err := Load(dir); err == nil {
		t.Error("a key readable by everyone was accepted")
	}
}
