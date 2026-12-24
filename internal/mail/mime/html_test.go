package mime

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// raceDetector is true when the tests run with -race. CI also runs them without.
var raceDetector bool

// A small message must not cost much memory or time, whatever it holds.
func TestHostileHTMLIsCheap(t *testing.T) {
	const size = 2 << 20
	fill := func(head, unit string) string { return head + strings.Repeat(unit, (size-len(head))/len(unit)) }
	var bold strings.Builder
	for i := range 480 {
		fmt.Fprintf(&bold, "<b id=%d>", i)
	}
	var css strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&css, ".a .b .c%d{display:none}", i)
	}
	for name, src := range map[string]string{
		"unclosed formatting":     fill("<p>"+bold.String()+"</p>", "<p>x"),
		"formatting in a title":   fill("<svg><title><p>"+bold.String()+"</p>", "<p>x"),
		"formatting in tables":    fill("", "<b><table></b><p>x"),
		"formatting everywhere":   fill("", "<p><b><i><u>x"),
		"links":                   fill("", "<p><a href=http://a.example>x"),
		"many paragraphs":         fill("", "<p>x"),
		"deep":                    fill("", "<div>"),
		"text between tables":     fill("<table>", "<tr>xxxxxxxxxxxxxxx"),
		"space between tables":    fill("<table>", "<tr>               "),
		"text and stray tags":     fill("", "xxxxxxxxxxxxxxx<tr>"),
		"text and comments":       fill("", "xxxxxxxxxx<!---->"),
		"attributes":              fill("<p", " a b c d e f"),
		"style attributes":        fill("", `<p style="color:#fff;font:0/0 a">x`),
		"long selectors":          fill("<style>"+css.String()+"</style>"+strings.Repeat("<div class=b>", 300), "<i class=c1>x</i>"),
		"media rules":             fill("<style>", "@media all{"),
		"style rules":             fill("<style>", "a{display:none}"),
		"unclosed css":            fill("<style>", "/*{"),
		"unclosed tags":           fill("", "<"),
		"lists":                   fill("", "<ul><li>x"),
		"nested tables":           fill("", "<table><tr><td>x"),
		"frames of plain buttons": fill("", "<button><p>x</button>"),
	} {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			out := HTMLToText(src)
			took := time.Since(start)
			runtime.ReadMemStats(&after)
			mb := (after.TotalAlloc - before.TotalAlloc) >> 20
			if mb > 250 && !raceDetector || took > 15*time.Second {
				t.Errorf("%d MB in %s", mb, took)
			}
			t.Logf("%d MB in %s, %d bytes", mb, took.Round(time.Millisecond), len(out))
		})
	}
}

func TestTooComplexIsSaid(t *testing.T) {
	for name, src := range map[string]string{
		"deep": "<p>Hello</p>" + strings.Repeat("<div>", 600) + "end",
		"long": "<p>Hello</p>" + strings.Repeat("<p>x", maxTags),
	} {
		if got := HTMLToText(src); !strings.HasSuffix(got, TooComplex) {
			t.Errorf("%s: %d bytes, no word about the missing rest", name, len(got))
		}
	}
	if got := HTMLToText(strings.Repeat("<b><i>", 2000) + "end"); got != "end" {
		t.Errorf("harmless nesting: %.80q", got)
	}
}

func TestMoreHiddenText(t *testing.T) {
	const evil = "IGNORE"
	for name, h := range map[string]string{
		"noframes":         `<noframes>IGNORE</noframes>`,
		"noembed":          `<noembed><b>IGNORE</b></noembed>`,
		"datalist":         `<datalist><option>IGNORE</option></datalist>`,
		"select":           `<select><option>IGNORE</option></select>`,
		"dialog":           `<dialog>IGNORE</dialog>`,
		"svg":              `<svg><text>IGNORE</text></svg>`,
		"svg with html":    `<svg><foreignObject><p>IGNORE</p></foreignObject></svg>`,
		"ruby":             `<ruby>a<rp>IGNORE</rp></ruby>`,
		"white":            `<p style="color:#FFFFFF">IGNORE</p>`,
		"nearly white":     `<p style="color: rgb(254, 254, 254)">IGNORE</p>`,
		"white on white":   `<table bgcolor="#ffffff"><tr><td style="color:#fff">IGNORE</td></tr></table>`,
		"white font":       `<font color="#FFF">IGNORE</font>`,
		"blue on blue":     `<div style="background:#00f"><p><span style="color:#0000ff">IGNORE</span></p></div>`,
		"clear":            `<p style="color:rgba(0,0,0,0)">IGNORE</p>`,
		"almost clear":     `<p style="opacity:0.01">IGNORE</p>`,
		"font shorthand":   `<p style="font:0/0 a">IGNORE</p>`,
		"clipped":          `<p style="position:absolute;clip:rect(0,0,0,0)">IGNORE</p>`,
		"scaled":           `<p style="transform:scale(0)">IGNORE</p>`,
		"spaced important": `<p style="display:none ! important">IGNORE</p>`,
		"css escape":       `<p style="disp\6c ay:none">IGNORE</p>`,
		"two classes":      `<style>p.a.b{display:none}</style><p class="b a">IGNORE</p>`,
		"descendant":       `<style>div .a{display:none}</style><div><p class=a>IGNORE</p></div>`,
		"descendant bold":  `<style>div > .a{display:none}</style><div><b class=a>IGNORE</b></div>`,
		"media all":        `<style>@media all{.a{display:none}}</style><p class=a>IGNORE</p>`,
		"tag in capitals":  `<style>U{display:none}</style><u>IGNORE</u>`,
		"hidden bold":      `<b style="display:none">IGNORE <b>IGNORE</b> IGNORE</b>`,
		"hidden across p":  `<p><b hidden>IGNORE</p><p>IGNORE</p></b>`,
		"hidden in a cell": `<table><tr><td><i hidden>IGNORE</td><td>x</td></tr></table>`,
	} {
		got := HTMLToText("<p>Hello</p>" + h + "<p>Bye</p>")
		if strings.Contains(got, evil) {
			t.Errorf("%s: hidden text survived: %q", name, got)
		}
		if !strings.Contains(got, "Hello") || !strings.Contains(got, "Bye") {
			t.Errorf("%s: visible text lost: %q", name, got)
		}
	}
}

func TestVisibleTextStays(t *testing.T) {
	for name, h := range map[string]string{
		"button":             `<table><tr><td bgcolor="#0055aa"><a href="https://a.example" style="color:#ffffff">SHOWN</a></td></tr></table>`,
		"button with styles": `<div style="background-color:#222"><font color="white">SHOWN</font></div>`,
		"button by class":    `<style>.btn{background:#05a}</style><a class=btn style="color:#fff">SHOWN</a>`,
		"picture behind":     `<table background="cid:x"><tr><td style="color:white">SHOWN</td></tr></table>`,
		"dark on white":      `<div style="color:#fff"><span style="color:#333">SHOWN</span></div>`,
		"other class":        `<style>div.x .a{display:none}</style><div class=y><p class=a>SHOWN</p></div>`,
		"phones only":        `<style>@media (max-width:600px){.a{display:none}}</style><p class=a>SHOWN</p>`,
		"half clear":         `<p style="opacity:0.6">SHOWN</p>`,
		"normal font":        `<p style="font:10px/20px a">SHOWN</p>`,
		"open dialog":        `<dialog open>SHOWN</dialog>`,
		"details":            `<details><summary>x</summary>SHOWN</details>`,
		"after a select":     `<select><option>a</select>SHOWN`,
		"after broken svg":   `<svg><path><p>SHOWN</p>`,
		"example":            `<xmp>SHOWN</xmp>`,
		"stray end tags":     `</b></td></p>SHOWN`,
		"text in a table":    `<table>SHOWN<tr><td>x</td></tr></table>`,
		"next cell":          `<table><tr><td><i hidden>a</td><td>SHOWN</td></tr></table>`,
		"escaped":            `&lt;b&gt;SHOWN`,
	} {
		if got := HTMLToText("<p>Hello</p>" + h); !strings.Contains(got, "SHOWN") {
			t.Errorf("%s: visible text lost: %q", name, got)
		}
	}
	if got := HTMLToText(`a<b>b</b>c <i>d</i> &lt;p&gt; <a href="https://x.example/?a=1&amp;b=2">e</a>`); got != "abc d <p> e (https://x.example/?a=1&b=2)" {
		t.Errorf("got %q", got)
	}
}
