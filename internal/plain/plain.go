// Package plain cleans untrusted text for display. It has no dependencies, so
// pages that must not touch mail can use it.
package plain

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Visible drops characters a person can't see but a model can read. It never
// adds any.
func Visible(s string) string {
	var last rune // the one before, as written
	return strings.Map(func(r rune) rune {
		before := last
		last = r
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\r', r == '\u2028', r == '\u2029':
			return '\n'
		case r == '\u00A0':
			return ' '
		case r == '\uFE0E' || r == '\uFE0F': // plain or colored, after a symbol
			if before >= 0x2000 && !invisible(before) || before == '#' || before == '*' || before >= '0' && before <= '9' || before == '\u00A9' || before == '\u00AE' {
				return r
			}
			return -1
		case r == '\u200D' || r == '\u200C': // joins emoji; joins or separates letters in some scripts
			if before == '\uFE0F' || before >= 0x600 && !invisible(before) {
				return r
			}
			return -1
		case invisible(r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
}

func invisible(r rune) bool {
	switch r {
	case '\u034F', '\u115F', '\u1160', '\u17B4', '\u17B5', '\u2800', '\u3164', '\uFFA0', '\U0001D159':
		return true
	}
	return r >= '\u180B' && r <= '\u180F' || r >= '\uFE00' && r <= '\uFE0F' || r >= 0xE0000 && r <= 0xE0FFF ||
		unicode.Is(unicode.Cf, r) || unicode.IsControl(r) || unicode.Is(unicode.Co, r)
}

// Hides reports whether s holds characters that Visible drops.
func Hides(s string) bool {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return utf8.RuneCountInString(Visible(s)) != utf8.RuneCountInString(s)
}

// Line returns s as one visible line.
func Line(s string) string { return strings.Join(strings.Fields(Visible(s)), " ") }
