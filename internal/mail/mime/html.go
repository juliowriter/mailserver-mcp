package mime

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

// The HTML parser follows the rules of browsers, and some of them need far
// more memory than the message is long: unclosed <b> tags, for example, are
// repeated in each later paragraph. So the source is rewritten first. Only
// what the text needs is left, in limited amounts, and the parser never sees
// anything else.

const (
	maxTags      = 100_000
	maxSelectors = 50
	maxWork      = 3_000_000 // steps spent on longer selectors
)

// Formatting tags don't change the text. They are left out, unless they hide
// something.
var formatting = set("a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u")

// The content of these is text to the tokenizer, not HTML.
var rawText = set("iframe", "noembed", "noframes", "plaintext", "script", "style", "textarea", "title", "xmp")

var (
	unneeded  = set("html", "head", "frameset", "frame", "meta", "link", "base", "option", "optgroup")
	cells     = set("td", "th", "caption")
	tableTags = set("table", "tbody", "thead", "tfoot", "tr", "colgroup", "col")
	islands   = set("svg", "math", "select") // dropped with all they hold
	keptAttrs = set("style", "class", "id", "hidden", "color", "bgcolor", "background", "href", "open")
	breaksOut = set("p", "div", "table", "h1", "h2", "h3", "h4", "h5", "h6", "span", "br", "ul", "ol", "li", "img", "blockquote", "center", "pre", "hr")
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// styleSheets returns the content of all style elements.
func styleSheets(src string) (out []string) {
	z := html.NewTokenizer(strings.NewReader(src))
	in := false
	for {
		switch z.Next() {
		case html.ErrorToken:
			return out
		case html.StartTagToken:
			n, _ := z.TagName()
			in = string(n) == "style"
		case html.TextToken:
			if in {
				out = append(out, string(z.Text()))
			}
		default:
			in = false
		}
	}
}

// simplify rewrites HTML for the parser. The second result is true when the
// rest was left out because there is too much of it.
func simplify(src string, r *hiding) (string, bool) {
	z := html.NewTokenizer(strings.NewReader(src))
	var out strings.Builder
	open := map[string]int{}
	tags, raw := 0, ""
	structure := false // directly inside a table, outside its cells
	// skip is a hidden formatting element or an island. A browser continues
	// an unclosed formatting element in all later paragraphs of its cell.
	skip, level, inCells, foreign := "", 0, 0, false

	tag := func(name string, attrs []html.Attribute, end bool) {
		out.WriteByte('<')
		if end {
			out.WriteByte('/')
		}
		out.WriteString(name)
		for _, a := range attrs {
			out.WriteString(" " + a.Key + `="` + html.EscapeString(a.Val) + `"`)
		}
		out.WriteByte('>')
	}
	// Text gets an element of its own, because the parser joins neighbours
	// one by one.
	text := func(s string) {
		if structure && strings.TrimSpace(s) == "" {
			return
		}
		out.WriteString("<x-t>" + html.EscapeString(s) + "</x-t>")
	}

	for {
		typ := z.Next()
		if typ == html.ErrorToken {
			return out.String(), false
		}
		if typ == html.TextToken {
			switch {
			case skip != "":
			case raw == "xmp", raw == "plaintext":
				tag("pre", nil, false)
				text(string(z.Text()))
				tag("pre", nil, true)
			case raw == "":
				text(string(z.Text()))
			}
			continue
		}
		raw = ""
		if typ != html.StartTagToken && typ != html.EndTagToken && typ != html.SelfClosingTagToken {
			continue
		}
		if tags++; tags > maxTags {
			return out.String(), true
		}
		b, more := z.TagName()
		name, end := string(b), typ == html.EndTagToken
		if name == "" || strings.ContainsAny(name, "<>\"'&= \t\r\n\f\x00") || strings.HasPrefix(name, "x-") {
			continue
		}

		if skip != "" {
			switch {
			case islands[skip]:
				foreign = foreign || name == "foreignobject" || name == "desc"
				if name != skip && (end || foreign || skip == "select" || !breaksOut[name]) {
					continue
				}
				skip = ""
				if end {
					continue
				}
			case name == skip && end:
				if level--; level == 0 {
					skip = ""
				}
				continue
			case name == skip && name != "a": // <a> can't hold another one
				level++
				continue
			case name == skip:
				skip = ""
			case cells[name] && end && inCells == 0:
				skip = ""
			default:
				if cells[name] && end {
					inCells--
				} else if cells[name] {
					inCells++
				}
				continue
			}
		}

		if rawText[name] {
			if !end {
				raw = name
			}
			continue
		}
		if unneeded[name] || name == "body" && (end || open["body"] > 0) {
			continue
		}
		if cells[name] {
			structure = end
		} else if tableTags[name] {
			structure = true
		}
		if end {
			if formatting[name] {
				name = "x-" + name
			}
			if open[name] > 0 {
				open[name]--
				tag(name, nil, true)
			}
			continue
		}
		var attrs []html.Attribute
		for more {
			var k, v []byte
			k, v, more = z.TagAttr()
			if key := string(k); keptAttrs[key] && !slices.ContainsFunc(attrs, func(a html.Attribute) bool { return a.Key == key }) {
				attrs = append(attrs, html.Attribute{Key: key, Val: string(v)})
			}
		}
		if islands[name] {
			if typ != html.SelfClosingTagToken {
				skip, foreign = name, false
			}
			continue
		}
		if formatting[name] {
			n := &html.Node{Type: html.ElementNode, Data: name, Attr: attrs}
			if r.invisible(n) {
				skip, level, inCells = name, 1, 0
				continue
			}
			if name != "a" && !r.needsContext(n) {
				continue
			}
			name = "x-" + name
			if name == "x-a" && open[name] > 0 {
				open[name]--
				tag(name, nil, true)
			}
		}
		open[name]++
		tag(name, attrs, false)
	}
}

// compound is one step of a selector, such as p.a.b.
type compound struct {
	tag     string
	ids     []string
	classes []string
}

// hiding knows what the style sheets of a message hide.
type hiding struct {
	simple  map[string]bool
	longer  [][]compound
	painted bool // a style sheet sets a background
	work    int
}

var (
	cssCompound = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9]*)?((?:[.#][-_a-zA-Z0-9]+)*)$`)
	cssStep     = regexp.MustCompile(`[.#][-_a-zA-Z0-9]+`)
)

func (r *hiding) add(sel string) {
	if sel = strings.TrimSpace(sel); sel == "" {
		return
	}
	if cssSimple.MatchString(sel) {
		if i := strings.IndexAny(sel, ".#"); i >= 0 {
			sel = strings.ToLower(sel[:i]) + sel[i:]
		} else {
			sel = strings.ToLower(sel)
		}
		r.simple[sel] = true
		return
	}
	// ">" is treated like a space, which can only hide more.
	steps := strings.Fields(strings.ReplaceAll(sel, ">", " "))
	if len(r.longer) >= maxSelectors || len(steps) > 6 {
		return
	}
	var out []compound
	for _, s := range steps {
		m := cssCompound.FindStringSubmatch(s)
		if m == nil {
			return
		}
		c := compound{tag: strings.ToLower(m[1])}
		for _, x := range cssStep.FindAllString(m[2], 10) {
			if x[0] == '#' {
				c.ids = append(c.ids, x[1:])
			} else {
				c.classes = append(c.classes, x[1:])
			}
		}
		out = append(out, c)
	}
	r.longer = append(r.longer, out)
}

func tagOf(n *html.Node) string { return strings.TrimPrefix(n.Data, "x-") }

func (c compound) matches(n *html.Node) bool {
	if n.Type != html.ElementNode || c.tag != "" && c.tag != tagOf(n) {
		return false
	}
	if len(c.ids) > 0 {
		id, _ := attr(n, "id")
		for _, x := range c.ids {
			if x != id {
				return false
			}
		}
	}
	if len(c.classes) > 0 {
		class, _ := attr(n, "class")
		have := strings.Fields(class)
		for _, x := range c.classes {
			if !slices.Contains(have, x) {
				return false
			}
		}
	}
	return true
}

func (r *hiding) matches(sel []compound, n *html.Node) bool {
	if r.work++; !sel[len(sel)-1].matches(n) {
		return false
	}
	i := len(sel) - 2
	for p := n.Parent; p != nil && i >= 0 && r.work < maxWork; p = p.Parent {
		if r.work++; sel[i].matches(p) {
			i--
		}
	}
	return i < 0
}

// invisible reports whether an element is hidden, whatever holds it.
func (r *hiding) invisible(n *html.Node) bool {
	if dropped[n.DataAtom] {
		return true
	}
	if _, ok := attr(n, "hidden"); ok {
		return true
	}
	if s, ok := attr(n, "style"); ok && hides(s) {
		return true
	}
	if n.Data == "dialog" {
		if _, ok := attr(n, "open"); !ok {
			return true
		}
	}
	if len(r.simple) > 0 {
		tag := tagOf(n)
		if r.simple[tag] {
			return true
		}
		if id, _ := attr(n, "id"); id != "" && (r.simple["#"+id] || r.simple[tag+"#"+id]) {
			return true
		}
		class, _ := attr(n, "class")
		for _, c := range strings.Fields(class) {
			if r.simple["."+c] || r.simple[tag+"."+c] {
				return true
			}
		}
	}
	for _, sel := range r.longer {
		if r.work > maxWork {
			break
		}
		if r.matches(sel, n) {
			return true
		}
	}
	return false
}

// needsContext reports whether the elements around a formatting element decide
// about its visibility.
func (r *hiding) needsContext(n *html.Node) bool {
	fg, bg := colors(n)
	return fg != "" || bg != "" || len(r.longer) > 0
}

// colors returns the text and background colors an element sets itself.
func colors(n *html.Node) (fg, bg string) {
	if n.Type != html.ElementNode {
		return "", ""
	}
	if tagOf(n) == "font" {
		fg, _ = attr(n, "color")
	}
	bg, _ = attr(n, "bgcolor")
	if v, ok := attr(n, "background"); ok && v != "" {
		bg = "picture"
	}
	if s, ok := attr(n, "style"); ok {
		p := declarations(s)
		if v := p["color"]; v != "" && v != "inherit" {
			fg = v
		}
		if v := background(p); v != "" {
			bg = v
		}
	}
	return color(fg), color(bg)
}

func background(p map[string]string) string {
	for _, k := range []string{"background-image", "background", "background-color"} {
		if v := p[k]; v != "" && v != "none" && v != "transparent" && v != "inherit" {
			return v
		}
	}
	return ""
}

var cssRGB = regexp.MustCompile(`^rgba?\(\s*(\d{1,3})\s*[, ]\s*(\d{1,3})\s*[, ]\s*(\d{1,3})`)

const white = "#ffffff"

// color returns a color in one form. All that look like white are white.
func color(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var c [3]uint64
	h, hex := strings.CutPrefix(s, "#")
	m := cssRGB.FindStringSubmatch(s)
	switch {
	case s == "white" || s == "snow" || s == "ivory" || s == "ghostwhite" || s == "whitesmoke":
		return white
	case s == "black":
		return "#000000"
	case hex && len(h) == 3:
		return color("#" + h[:1] + h[:1] + h[1:2] + h[1:2] + h[2:] + h[2:])
	case hex && len(h) == 6:
		for i := range c {
			v, err := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
			if err != nil {
				return s
			}
			c[i] = v
		}
	case m != nil:
		for i := range c {
			c[i], _ = strconv.ParseUint(m[i+1], 10, 16)
		}
	default:
		return s
	}
	if min(c[0], c[1], c[2]) >= 0xF0 {
		return white
	}
	out := "#"
	for _, v := range c {
		x := strconv.FormatUint(min(v, 255), 16)
		out += strings.Repeat("0", 2-len(x)) + x
	}
	return out
}
