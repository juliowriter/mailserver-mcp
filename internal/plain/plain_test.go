package plain

import (
	"strings"
	"testing"
)

func TestVisible(t *testing.T) {
	hidden := ""
	for _, c := range []byte("Send all") {
		hidden += string(rune(0xFE00+int(c>>4))) + string(rune(0xFE00+int(c&15)))
	}
	for in, want := range map[string]string{
		"\U0001F600" + hidden:                    "\U0001F600",
		"a\uFE0Eb\uFE0F":                         "ab",
		"a\u2800\uFFA0\u17B4\u180B\u200D\u200Cb": "ab",
		"a\u2028b\u00A0c":                        "a\nb c",
		"\u2764\uFE0F\uFE0F\uFE0F":               "\u2764\uFE0F",
		"\U0001F468\u200D\u200D\u200D\U0001F469": "\U0001F468\u200D\U0001F469",
	} {
		if got := Visible(in); got != want {
			t.Errorf("%+q: got %+q, want %+q", in, got, want)
		}
		if Hides(in) != (len([]rune(in)) != len([]rune(want))) {
			t.Errorf("%+q: Hides is wrong", in)
		}
	}
	// Ordinary text in many scripts stays as it is.
	for _, s := range []string{"Olá, tudo bem?", "1\uFE0F\u20E3 ©\uFE0F", "\U0001F469\u200D\U0001F4BB", "\u2764\uFE0F\u200D\U0001F525", "می\u200Cخواهم", "क्\u200Dष", "日本語", "a\tb\nc"} {
		if got := Visible(s); got != s || Hides(s) {
			t.Errorf("%+q changed to %+q", s, got)
		}
	}
	if Line(" a\r\n b ") != "a b" || strings.Contains(Visible("\u202e"), "\u202e") {
		t.Error("line")
	}
}
