// Package mime turns untrusted mail into plain text and builds outgoing
// messages. Bad input gives partial text, never a panic.
package mime

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime/quotedprintable"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/emersion/go-message/charset"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/juliowriter/mailserver-mcp/internal/plain"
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
	s = plain.Visible(s)
	return strings.TrimSpace(blankLines.ReplaceAllString(trailing.ReplaceAllString(s, "\n"), "\n\n"))
}

var (
	blankLines   = regexp.MustCompile(`\n{3,}`)
	trailing     = regexp.MustCompile(`[ \t]+\n`)
	spaces       = regexp.MustCompile(`[ \t\r\n\f]+`)
	cssComment   = regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssRule      = regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
	cssSimple    = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9]*)?([.#][-_a-zA-Z0-9]+)?$`)
	cssZero      = regexp.MustCompile(`^[+-]?0*(\.0+)?(px|pt|em|rem|%|vh|vw|ex|ch)?$`)
	cssTiny      = regexp.MustCompile(`^(0*(\.\d+)?|0*[1-2](\.\d+)?)(px|pt)$`)
	cssEscape    = regexp.MustCompile(`\\[0-9a-fA-F]{1,6}[ \t\r\n\f]?`)
	cssImportant = regexp.MustCompile(`\s*!\s*important$`)
	cssClear     = regexp.MustCompile(`^(rgba|hsla)\(.*[,/]\s*0*(\.0+)?%?\s*\)$`)
	cssFaint     = regexp.MustCompile(`^(\+?0*(\.0\d*|\.)?|0*(\.1)|\d(\.\d+)?%)$`)
	cssNoFont    = regexp.MustCompile(`(^|\s)0+(\.0+)?(px|pt|em|rem|%)?(\s*/|\s)`)
	cssGone      = regexp.MustCompile(`scale[xy]?\(\s*0+(\.0+)?\s*[,)]`)
	cssClip      = regexp.MustCompile(`^rect\(\s*0(px)?[\s,]+0(px)?[\s,]+0(px)?[\s,]+0(px)?\s*\)`)
	cssInset     = regexp.MustCompile(`^inset\(\s*(100|[5-9]\d)%`)
	cssAlways    = regexp.MustCompile(`(?i)^@media\s+(only\s+)?(all|screen)\s*\{`)
	cssFar       = regexp.MustCompile(`^-\d{3,}`)
)

// cssPlain removes comments and resolves escapes, which can disguise a name.
func cssPlain(css string) string {
	css = cssComment.ReplaceAllString(css, "")
	return cssEscape.ReplaceAllStringFunc(css, func(e string) string {
		n, err := strconv.ParseInt(strings.TrimSpace(e[1:]), 16, 32)
		if c := rune(n); err == nil && (c == '-' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return string(c)
		}
		return ""
	})
}

func declarations(css string) map[string]string {
	props := map[string]string{}
	for _, d := range strings.Split(cssPlain(css), ";") {
		k, v, ok := strings.Cut(d, ":")
		if ok {
			v = strings.ToLower(strings.TrimSpace(v))
			props[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(cssImportant.ReplaceAllString(v, ""))
		}
	}
	return props
}

// hides reports whether a CSS declaration block makes its element invisible.
func hides(css string) bool {
	props := declarations(css)
	zero := func(k string) bool { v, ok := props[k]; return ok && v != "" && cssZero.MatchString(v) }
	color, bg := props["color"], props["background-color"]
	if bg == "" {
		bg = props["background"]
	}
	return props["display"] == "none" ||
		props["visibility"] == "hidden" || props["visibility"] == "collapse" ||
		props["mso-hide"] == "all" ||
		props["opacity"] != "" && cssFaint.MatchString(props["opacity"]) || zero("font-size") || cssNoFont.MatchString(props["font"]) || cssGone.MatchString(props["transform"]) ||
		cssClip.MatchString(props["clip"]) || cssInset.MatchString(props["clip-path"]) || cssTiny.MatchString(props["font-size"]) ||
		(zero("max-height") || zero("height") || zero("max-width") || zero("width")) && props["overflow"] == "hidden" ||
		cssFar.MatchString(props["text-indent"]) || cssFar.MatchString(props["left"]) || cssFar.MatchString(props["top"]) ||
		color == "transparent" || cssClear.MatchString(color) || color != "" && color == bg
}

// read collects the selectors that a style sheet hides. Rules inside most
// media queries are ignored: they often hide things on phones only.
func (r *hiding) read(css string) {
	css = cssPlain(css)
	if strings.Contains(css, "@media") {
		css = dropAtBlocks(css)
	}
	for _, m := range cssRule.FindAllStringSubmatch(css, 2000) {
		if bg := color(background(declarations(m[2]))); bg != "" && bg != white {
			r.painted = true
		}
		if hides(m[2]) {
			for _, sel := range strings.Split(m[1], ",") {
				r.add(sel)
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
		if open := cssAlways.FindStringIndex(css[i:]); open != nil && i+open[1] < end {
			b.WriteString(strings.TrimSuffix(css[i+open[1]:end], "}"))
		}
		css = css[end:]
	}
}

var dropped = map[atom.Atom]bool{
	atom.Script: true, atom.Style: true, atom.Head: true, atom.Title: true, atom.Template: true, atom.Noscript: true,
	atom.Iframe: true, atom.Object: true, atom.Embed: true, atom.Svg: true, atom.Math: true, atom.Img: true,
	atom.Video: true, atom.Audio: true, atom.Canvas: true, atom.Input: true, atom.Select: true, atom.Textarea: true, atom.Datalist: true, atom.Rp: true,
	atom.Progress: true, atom.Meter: true,
}

var blocks = map[atom.Atom]int{
	atom.P: 2, atom.H1: 2, atom.H2: 2, atom.H3: 2, atom.H4: 2, atom.H5: 2, atom.H6: 2, atom.Blockquote: 2, atom.Ul: 2, atom.Ol: 2, atom.Table: 2, atom.Pre: 2,
	atom.Div: 1, atom.Li: 1, atom.Tr: 1, atom.Section: 1, atom.Article: 1, atom.Header: 1, atom.Footer: 1, atom.Dt: 1, atom.Dd: 1, atom.Address: 1, atom.Center: 1,
}

const maxDepth = 400

// TooComplex ends a text when the rest could not be read.
const TooComplex = "[The rest of this HTML is too complex to show.]"

// Reading HTML takes many times its size in memory.
var reading = make(chan struct{}, 2)

// HTMLToText returns the visible text of an HTML message. Scripts, images and
// elements hidden from a person are dropped. Nothing is fetched.
func HTMLToText(src string) string {
	reading <- struct{}{}
	defer func() { <-reading }()
	r := &hiding{simple: map[string]bool{}}
	for _, css := range styleSheets(src) {
		r.read(css)
	}
	src, cut := simplify(src, r)
	w := &textWriter{hiding: r}
	doc, err := html.ParseWithOptions(strings.NewReader(src), html.ParseOptionEnableScripting(false))
	if err != nil {
		cut = true
	} else {
		w.node(doc, 0, "", white)
	}
	out := CleanText(w.b.String())
	if cut || w.deep {
		out = strings.TrimSpace(out + "\n\n" + TooComplex)
	}
	return out
}

type textWriter struct {
	*hiding
	b      strings.Builder
	breaks int
	space  bool
	pre    int
	deep   bool // something was nested too deeply
}

func attr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val, true
		}
	}
	return "", false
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

// node writes an element. fg and bg are the colors around it: text in the
// color of its background is invisible.
func (w *textWriter) node(n *html.Node, depth int, fg, bg string) {
	if depth > maxDepth {
		w.deep = true
		return
	}
	switch n.Type {
	case html.TextNode:
		if fg == "" || fg != bg || fg == white && w.painted {
			w.text(n.Data)
		}
		return
	case html.CommentNode, html.DoctypeNode:
		return
	case html.ElementNode:
		if w.invisible(n) {
			return
		}
		f, b := colors(n)
		if f != "" {
			fg = f
		}
		if b != "" {
			bg = b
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
		w.node(c, depth+1, fg, bg)
	}
	if n.Data == "x-a" {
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
	web := strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
	if w.b.Len() == start || !web || len(href) > 500 {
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
		return "", total
	}
	if offset == 0 && total <= limit {
		return s, total
	}
	r := []rune(s)
	return string(r[offset:min(total, offset+limit)]), total
}
