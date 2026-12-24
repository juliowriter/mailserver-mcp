package mail

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"unicode/utf8"
)

const (
	idVersion = 1
	idMACSize = 10
	maxIDLen  = 2048
)

// IDs converts message references to opaque strings and back. Each string is
// signed for one mailbox, so an ID from another mailbox never resolves.
type IDs struct{ key []byte }

// NewIDs returns a codec for a mailbox. secret must be at least 16 bytes.
func NewIDs(secret []byte, mailbox string) IDs {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("message-id\x00" + strings.ToLower(mailbox)))
	return IDs{key: m.Sum(nil)}
}

func (c IDs) mac(payload []byte) []byte {
	m := hmac.New(sha256.New, c.key)
	m.Write(payload)
	return m.Sum(nil)[:idMACSize]
}

// Encode returns the opaque form of ref.
func (c IDs) Encode(ref Ref) string {
	b := make([]byte, 9, 9+len(ref.Folder)+idMACSize)
	b[0] = idVersion
	binary.BigEndian.PutUint32(b[1:], ref.UIDValidity)
	binary.BigEndian.PutUint32(b[5:], ref.UID)
	b = append(b, ref.Folder...)
	return base64.RawURLEncoding.EncodeToString(append(b, c.mac(b)...))
}

// Decode checks the signature and returns the reference.
func (c IDs) Decode(s string) (Ref, error) {
	if len(s) > maxIDLen {
		return Ref{}, ErrInvalidID
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) < 10+idMACSize || b[0] != idVersion {
		return Ref{}, ErrInvalidID
	}
	payload, mac := b[:len(b)-idMACSize], b[len(b)-idMACSize:]
	if !hmac.Equal(mac, c.mac(payload)) {
		return Ref{}, ErrInvalidID
	}
	ref := Ref{
		UIDValidity: binary.BigEndian.Uint32(payload[1:]),
		UID:         binary.BigEndian.Uint32(payload[5:]),
		Folder:      string(payload[9:]),
	}
	if ref.UID == 0 || !utf8.ValidString(ref.Folder) {
		return Ref{}, ErrInvalidID
	}
	return ref, nil
}
