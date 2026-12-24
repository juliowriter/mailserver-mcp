// Package plain cleans untrusted text for display. It has no dependencies, so
// pages that must not touch mail can use it.
package plain

import (
	"strings"
	"unicode"
)

// Visible drops characters a person can't see but a model can read.
func Visible(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\r':
			return '\n'
		case r == '\u200D' || r >= '\uFE00' && r <= '\uFE0F': // joins and styles emoji
			return r
		case r == '\u00A0':
			return ' '
		case unicode.Is(unicode.Cf, r), unicode.IsControl(r), r == '\u034F', r == '\u3164', r == '\u115F', r == '\u1160',
			r >= 0xE0000 && r <= 0xE0FFF, unicode.Is(unicode.Co, r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
}

// Line returns s as one visible line.
func Line(s string) string { return strings.Join(strings.Fields(Visible(s)), " ") }
