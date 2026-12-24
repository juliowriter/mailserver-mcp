package mail

import (
	"errors"
	"testing"
)

var secret = []byte("0123456789abcdef0123456789abcdef")

func TestIDRoundTrip(t *testing.T) {
	c := NewIDs(secret, "a@example.com")
	want := Ref{Folder: "Projetos/Ação", UIDValidity: 1700000000, UID: 42}
	got, err := c.Decode(c.Encode(want))
	if err != nil || got != want {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestIDFromAnotherMailbox(t *testing.T) {
	id := NewIDs(secret, "b@example.com").Encode(Ref{"INBOX", 1, 1})
	if _, err := NewIDs(secret, "a@example.com").Decode(id); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("another user's ID was accepted: %v", err)
	}
	if _, err := NewIDs(secret, "B@Example.com").Decode(id); err != nil {
		t.Fatalf("address case changed the ID: %v", err)
	}
}

func FuzzIDDecode(f *testing.F) {
	c := NewIDs(secret, "a@example.com")
	f.Add(c.Encode(Ref{"INBOX", 1, 1}))
	f.Add("")
	f.Add("AQAAAAEAAAABSU5CT1g")
	f.Fuzz(func(t *testing.T, s string) {
		ref, err := c.Decode(s)
		if err == nil && c.Encode(ref) != s {
			t.Fatalf("%q decoded but does not re-encode", s)
		}
	})
}
