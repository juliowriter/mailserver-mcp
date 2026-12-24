// Package mime turns untrusted mail into plain text and builds outgoing
// messages. Bad input gives partial text, never a panic.
package mime

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime/quotedprintable"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/emersion/go-message/charset"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// DecodeTransfer undoes a content transfer encoding, keeping whatever was
// readable before an error.
func DecodeTransfer(raw []byte, encoding string) []byte {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		clean := bytes.Map(func(c rune) rune {
			if c < 128 && (c == '+' || c == '/' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				return c
			}
			return -1
		}, raw)
		r = base64.NewDecoder(base64.RawStdEncoding, bytes.NewReader(clean))
	case "quoted-printable":
		r = quotedprintable.NewReader(bytes.NewReader(raw))
	default:
		return raw
	}
	out, _ := io.ReadAll(r)
	return out
}

// DecodeCharset converts text to UTF-8. Unknown charsets fall back to the
// readable part of the input.
func DecodeCharset(b []byte, name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name != "" && name != "utf-8" && name != "us-ascii" {
		if r, err := charset.Reader(name, bytes.NewReader(b)); err == nil {
			if out, _ := io.ReadAll(r); len(out) > 0 {
				b = out
			}
		}
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// CleanText removes characters a person can't see but a model can read, and
// normalizes line breaks.
func CleanText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.Map(func(r rune) rune {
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
	}, s)
	return strings.TrimSpace(blankLines.ReplaceAllString(trailing.ReplaceAllString(s, "\n"), "\n\n"))
}

var (
	blankLines = regexp.MustCompile(`\n{3,}`)
	trailing   = regexp.MustCompile(`[ \t]+\n`)
	spaces     = regexp.MustCompile(`[ \t\r\n\f]+`)
	cssComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssRule    = regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
	cssSimple  = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9]*)?([.#][-_a-zA-Z0-9]+)?$`)
	cssZero    = regexp.MustCompile(`^[+-]?0*(\.0+)?(px|pt|em|rem|%|vh|vw|ex|ch)?$`)
	cssTiny    = regexp.MustCompile(`^(0*(\.\d+)?|0*[1-2](\.\d+)?)(px|pt)$`)
	cssFar     = regexp.MustCompile(`^-\d{3,}`)
)

// hides reports whether a CSS declaration block makes its element invisible.
func hides(css string) bool {
	props := map[string]string{}
	for _, d := range strings.Split(cssComment.ReplaceAllString(css, ""), ";") {
		k, v, ok := strings.Cut(d, ":")
		if ok {
			v = strings.ToLower(strings.TrimSpace(v))
			props[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(strings.TrimSuffix(v, "!important"))
		}
	}
	zero := func(k string) bool { v, ok := props[k]; return ok && v != "" && cssZero.MatchString(v) }
	color, bg := props["color"], props["background-color"]
	if bg == "" {
		bg = props["background"]
	}
	return props["display"] == "none" ||
		props["visibility"] == "hidden" || props["visibility"] == "collapse" ||
		props["mso-hide"] == "all" ||
		zero("opacity") || zero("font-size") || cssTiny.MatchString(props["font-size"]) ||
		(zero("max-height") || zero("height") || zero("max-width") || zero("width")) && props["overflow"] == "hidden" ||
		cssFar.MatchString(props["text-indent"]) || cssFar.MatchString(props["left"]) || cssFar.MatchString(props["top"]) ||
		color == "transparent" || color != "" && color == bg
}

// hiddenSelectors collects simple selectors that a style sheet hides. Rules
// inside media queries are ignored: they often hide things on phones only.
func hiddenSelectors(css string, into map[string]bool) {
	css = cssComment.ReplaceAllString(css, "")
	if i := strings.Index(css, "@media"); i >= 0 {
		css = dropAtBlocks(css)
	}
	for _, m := range cssRule.FindAllStringSubmatch(css, 2000) {
		if !hides(m[2]) {
			continue
		}
		for _, sel := range strings.Split(m[1], ",") {
			if sel = strings.TrimSpace(sel); sel != "" && cssSimple.MatchString(sel) {
				into[sel] = true
			}
		}
	}
}

func dropAtBlocks(css string) string {
	var b strings.Builder
	for {
		i := strings.Index(css, "@media")
		if i < 0 {
			b.WriteString(css)
			return b.String()
		}
		b.WriteString(css[:i])
		depth, end := 0, len(css)
		for j := i; j < len(css); j++ {
			if css[j] == '{' {
				depth++
			} else if css[j] == '}' {
				if depth--; depth <= 0 {
					end = j + 1
					break
				}
			}
		}
		css = css[end:]
	}
}

var dropped = map[atom.Atom]bool{
	atom.Script: true, atom.Style: true, atom.Head: true, atom.Title: true, atom.Template: true, atom.Noscript: true,
	atom.Iframe: true, atom.Object: true, atom.Embed: true, atom.Svg: true, atom.Math: true, atom.Img: true,
	atom.Video: true, atom.Audio: true, atom.Canvas: true, atom.Input: true, atom.Select: true, atom.Textarea: true,
}

var blocks = map[atom.Atom]int{
	atom.P: 2, atom.H1: 2, atom.H2: 2, atom.H3: 2, atom.H4: 2, atom.H5: 2, atom.H6: 2, atom.Blockquote: 2, atom.Ul: 2, atom.Ol: 2, atom.Table: 2, atom.Pre: 2,
	atom.Div: 1, atom.Li: 1, atom.Tr: 1, atom.Section: 1, atom.Article: 1, atom.Header: 1, atom.Footer: 1, atom.Dt: 1, atom.Dd: 1, atom.Address: 1, atom.Center: 1,
}

const maxDepth = 400

// HTMLToText returns the visible text of an HTML message. Scripts, images and
// elements hidden from a person are dropped. Nothing is fetched.
func HTMLToText(src string) string {
	doc, err := html.ParseWithOptions(strings.NewReader(src), html.ParseOptionEnableScripting(false))
	if err != nil {
		return ""
	}
	w := &textWriter{hidden: map[string]bool{}}
	w.styles(doc, 0)
	w.node(doc, 0)
	return CleanText(w.b.String())
}

type textWriter struct {
	b      strings.Builder
	hidden map[string]bool
	breaks int
	space  bool
	pre    int
}

func (w *textWriter) styles(n *html.Node, depth int) {
	if depth > maxDepth {
		return
	}
	if n.Type == html.ElementNode && n.DataAtom == atom.Style {
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			hiddenSelectors(c.Data, w.hidden)
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		w.styles(c, depth+1)
	}
}

func attr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val, true
		}
	}
	return "", false
}

func (w *textWriter) invisible(n *html.Node) bool {
	if dropped[n.DataAtom] {
		return true
	}
	if _, ok := attr(n, "hidden"); ok {
		return true
	}
	if s, ok := attr(n, "style"); ok && hides(s) {
		return true
	}
	if n.DataAtom == atom.Font {
		if c, _ := attr(n, "color"); strings.EqualFold(c, "#ffffff") || strings.EqualFold(c, "white") || strings.EqualFold(c, "#fff") {
			return true
		}
	}
	if len(w.hidden) == 0 {
		return false
	}
	if w.hidden[n.Data] {
		return true
	}
	if id, _ := attr(n, "id"); id != "" && (w.hidden["#"+id] || w.hidden[n.Data+"#"+id]) {
		return true
	}
	class, _ := attr(n, "class")
	for _, c := range strings.Fields(class) {
		if w.hidden["."+c] || w.hidden[n.Data+"."+c] {
			return true
		}
	}
	return false
}

func (w *textWriter) lineBreak(n int) {
	w.breaks = max(w.breaks, n)
	w.space = false
}

func (w *textWriter) text(s string) {
	if w.pre == 0 {
		lead := s != "" && strings.ContainsRune(" \t\r\n\f", rune(s[0]))
		trail := s != "" && strings.ContainsRune(" \t\r\n\f", rune(s[len(s)-1]))
		s = strings.Trim(spaces.ReplaceAllString(s, " "), " ")
		if lead {
			w.space = true
		}
		if s == "" {
			return
		}
		defer func() { w.space = trail }()
	}
	if w.b.Len() > 0 {
		if w.breaks > 0 {
			w.b.WriteString(strings.Repeat("\n", w.breaks))
		} else if w.space {
			w.b.WriteByte(' ')
		}
	}
	w.breaks, w.space = 0, false
	w.b.WriteString(s)
}

func (w *textWriter) node(n *html.Node, depth int) {
	if depth > maxDepth {
		return
	}
	switch n.Type {
	case html.TextNode:
		w.text(n.Data)
		return
	case html.CommentNode, html.DoctypeNode:
		return
	case html.ElementNode:
		if w.invisible(n) {
			return
		}
	}
	gap := blocks[n.DataAtom]
	if gap > 0 {
		w.lineBreak(gap)
	}
	switch n.DataAtom {
	case atom.Br:
		w.breaks++
		w.space = false
	case atom.Hr:
		w.lineBreak(1)
		w.text("---")
		w.lineBreak(1)
	case atom.Li:
		w.text("- ")
	case atom.Td, atom.Th:
		w.space = true
	case atom.Pre:
		w.pre++
		defer func() { w.pre-- }()
	}
	start := w.b.Len()
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		w.node(c, depth+1)
	}
	if n.DataAtom == atom.A {
		w.link(n, start)
	}
	if gap > 0 {
		w.lineBreak(gap)
	}
}

// link adds the real target, so text that names one site and links to another
// is visible as such.
func (w *textWriter) link(n *html.Node, start int) {
	href, _ := attr(n, "href")
	href = strings.TrimSpace(href)
	low := strings.ToLower(href)
	if w.b.Len() == start || !(strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")) || len(href) > 500 {
		return
	}
	if shown := strings.TrimSpace(w.b.String()[start:]); shown != href {
		w.b.WriteString(" (" + href + ")")
	}
}

// Slice returns up to limit characters of s starting at offset, and the total.
func Slice(s string, offset, limit int) (part string, total int) {
	total = utf8.RuneCountInString(s)
	if offset < 0 || offset >= total {
		if offset == 0 {
			return "", total
		}
		return "", total
	}
	if offset == 0 && total <= limit {
		return s, total
	}
	r := []rune(s)
	return string(r[offset:min(total, offset+limit)]), total
}
