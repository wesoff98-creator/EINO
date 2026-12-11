package tui

import (
	"fmt"
	"strings"
	"testing"
)

// The body of an answer is the biggest surface on the screen, so it has to be
// the palette's white, not the one the markdown library shipped with. This
// catches a return to any of Dracula's inks, including inside code blocks.
func TestAnswerBodyUsesThePaletteNotTheLibraryDefault(t *testing.T) {
	md := "## What changed\n\n" +
		"**Bold claim** and *emphasis* and `inline code`.\n\n" +
		"- first item\n" +
		"- second item\n\n" +
		"```go\nfunc Add(a, b int) int { return a + b }\n```\n\n" +
		"[a link](https://example.com)\n"

	out := renderMarkdown(md, 60)
	if strings.TrimSpace(out) == "" {
		t.Fatal("nothing rendered")
	}

	// Dracula, as shipped by the markdown library: document #f8f8f2, strong
	// #ffb86c, code #50fa7b, link #8be9fd, emph #f1fa8c, heading #bd93f9,
	// link text #ff79c6, comment #6272A4, error #ff5555.
	dracula := []string{
		"248;248;242", "255;184;108", "80;250;123", "139;233;253",
		"241;250;140", "189;147;249", "255;121;198", "98;114;164", "255;85;85",
	}
	for _, hex := range dracula {
		if strings.Contains(out, hex) {
			t.Errorf("the rendered answer still uses Dracula ink %s", hex)
		}
	}
	want := tokenValue(TokText)
	want = strings.TrimPrefix(want, "#")
	var r, g, b int
	fmt.Sscanf(want[0:2], "%02x", &r)
	fmt.Sscanf(want[2:4], "%02x", &g)
	fmt.Sscanf(want[4:6], "%02x", &b)
	seq := fmt.Sprintf("%d;%d;%d", r, g, b)
	if !strings.Contains(out, seq) {
		t.Errorf("the answer body is not the palette text colour (%s):\n%q", tokenValue(TokText), out)
	}
}

// The markdown style is built by hand, so the colours can drift away from the
// palette without anyone noticing. This pins each one to the palette constant.
func TestMarkdownStyleTakesItsInksFromThePalette(t *testing.T) {
	st := markdownStyle()
	check := func(what string, got *string, want string) {
		t.Helper()
		if got == nil {
			t.Errorf("%s has no colour, want %s", what, want)
			return
		}
		if strings.ToLower(*got) != strings.ToLower(want) {
			t.Errorf("%s is %s, want the palette's %s", what, *got, want)
		}
	}
	check("document text", st.Document.Color, string(cText))
	check("heading", st.Heading.Color, string(cVioletLit))
	check("h3", st.H3.Color, string(cViolet))
	check("link", st.Link.Color, string(cBorder))
	check("inline code", st.Code.Color, string(cCyan))
	check("inline code chip", st.Code.BackgroundColor, string(cPanel))
	check("strong", st.Strong.Color, string(cText))
	check("emphasis", st.Emph.Color, string(cViolet))
	check("list marker", st.Item.Color, string(cDim))
	if st.CodeBlock.Chroma != nil {
		t.Error("code blocks still carry the library's own highlight theme")
	}
}
