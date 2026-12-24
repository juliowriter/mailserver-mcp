// Package vault encrypts mailbox passwords so that the database, even
// together with the server key, can't reveal them. Every password has its own
// random key, and that key is stored only wrapped with a token that the
// client holds and the server doesn't.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const keySize = 32

// ErrOpen means the data was changed or the key is wrong.
var ErrOpen = errors.New("vault: can't decrypt")

// Vault holds the server key.
type Vault struct{ key []byte }

// New returns a vault for a 32-byte server key.
func New(key []byte) (*Vault, error) {
	if len(key) != keySize {
		return nil, errors.New("vault: the server key must be 32 bytes")
	}
	return &Vault{key: key}, nil
}

// Load reads the server key in dir, creating it on first start.
func Load(dir string) (*Vault, error) {
	p := filepath.Join(dir, "server.key")
	key, err := os.ReadFile(p) //nolint:gosec // the admin chooses data_dir
	if errors.Is(err, fs.ErrNotExist) {
		key = make([]byte, keySize)
		_, _ = rand.Read(key)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // same
		if err != nil {
			return nil, fmt.Errorf("create server key: %w", err)
		}
		if _, err = f.Write(key); err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return nil, fmt.Errorf("write server key: %w", err)
		}
		return New(key)
	}
	if err != nil {
		return nil, fmt.Errorf("read server key: %w", err)
	}
	if st, err := os.Stat(p); err == nil && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by other users; run chmod 600 on it", p)
	}
	return New(key)
}

func (v *Vault) derive(secret []byte, purpose string) []byte {
	k, err := hkdf.Key(sha256.New, secret, v.key, "mailserver-mcp/v1/"+purpose, keySize)
	if err != nil {
		panic(err) // only for invalid lengths
	}
	return k
}

// Subkey derives a key for another purpose from the server key alone.
func (v *Vault) Subkey(purpose string) []byte { return v.derive(v.key, "subkey/"+purpose) }

// NewKey returns a random key for one password.
func NewKey() []byte {
	k := make([]byte, keySize)
	_, _ = rand.Read(k)
	return k
}

// Seal encrypts data. The same context is needed to open it.
func Seal(key, data []byte, context string) []byte {
	g := gcm(key)
	nonce := make([]byte, g.NonceSize(), g.NonceSize()+len(data)+g.Overhead())
	_, _ = rand.Read(nonce)
	return g.Seal(nonce, nonce, data, []byte(context))
}

// Open decrypts data sealed with the same key and context.
func Open(key, sealed []byte, context string) ([]byte, error) {
	if len(key) != keySize {
		return nil, ErrOpen
	}
	g := gcm(key)
	if len(sealed) < g.NonceSize() {
		return nil, ErrOpen
	}
	out, err := g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], []byte(context))
	if err != nil {
		return nil, ErrOpen
	}
	return out, nil
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // key size is fixed
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

// Wrap encrypts a password key under a client's token and the server key.
func (v *Vault) Wrap(token string, key []byte, context string) []byte {
	return Seal(v.derive([]byte(token), "wrap"), key, context)
}

// Unwrap needs the token that Wrap was given.
func (v *Vault) Unwrap(token string, wrapped []byte, context string) ([]byte, error) {
	return Open(v.derive([]byte(token), "wrap"), wrapped, context)
}

// NewToken returns a random token with 256 bits of entropy.
func NewToken(prefix string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Hash is what the database keeps instead of a token. Tokens are random, so a
// plain hash is enough.
func Hash(token string) []byte {
	h := sha256.Sum256([]byte("mailserver-mcp token\x00" + token))
	return h[:]
}
