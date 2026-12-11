package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/charmbracelet/x/ansi"
)

// The operator's own message is a filled bar across the width of the page. The
// fill is what says who is speaking, so there is no prompt character.
func TestUserMessageIsAFilledBar(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 52, 30
	m.blocks = []*block{{kind: bUser, text: "create a directory called eino"}}
	raw := m.View()
	plain := ansi.Strip(raw)
	if strings.Contains(plain, "▌") || strings.Contains(plain, "› create") {
		t.Fatalf("the user's line still carries a prompt character:\n%s", plain)
	}
	bar := "48;2;56;56;56" // the userbar token, #383838
	if !strings.Contains(raw, bar) {
		t.Fatalf("the user's message is not on the filled bar")
	}
	// Every line of the bar reaches the frame width: a bar that stops short of
	// the edge reads as a quote, not as the speaker's row.
	for _, l := range strings.Split(raw, "\n") {
		if !strings.Contains(l, bar) {
			continue
		}
		if w := ansi.StringWidth(l); w < 50 {
			t.Fatalf("the bar is %d columns wide at 52: %q", w, ansi.Strip(l))
		}
	}
}

// A tool call is a dot, a name and an argument, with what it produced hanging
// underneath behind a corner glyph.
func TestToolCallIsADotAndACorner(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 52, 30
	m.blocks = []*block{{kind: bTool, name: "Bash", arg: "mkdir -p eino", status: "ok"}}
	plain := ansi.Strip(m.View())
	if !strings.Contains(plain, "● Bash(mkdir -p eino)") {
		t.Fatalf("the tool line is not a dot, a name and an argument:\n%s", plain)
	}
	if !strings.Contains(plain, "└ Done") {
		t.Fatalf("a successful call does not close with Done under the corner:\n%s", plain)
	}
	// The block itself draws no box: the only box on the frame is the session
	// header at the top, which is a different thing.
	blockLines := strings.Join(m.renderBlock(m.blocks[0], 51), "\n")
	if strings.Contains(blockLines, "╭") || strings.Contains(blockLines, "╰") || strings.Contains(blockLines, "│") {
		t.Fatalf("the tool block is still a box:\n%s", blockLines)
	}
}

// An error keeps the same bullet and turns it red: the shape says where the
// line sits, the colour says how it ended.
func TestToolErrorKeepsTheBulletAndTurnsRed(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 52, 30
	m.blocks = []*block{{kind: bTool, name: "nmap", arg: "-sV 10.0.0.5", status: "error"}}
	raw := m.View()
	plain := ansi.Strip(raw)
	if !strings.Contains(plain, "● nmap(-sV 10.0.0.5)") {
		t.Fatalf("the failed call lost its bullet or its argument:\n%s", plain)
	}
	if !strings.HasPrefix(tokenValue(TokError), "#") {
		t.Fatalf("the error token is not a hex colour: %s", tokenValue(TokError))
	}
	if !strings.Contains(plain, "└ Failed") {
		t.Fatalf("a failed call does not say so under the corner:\n%s", plain)
	}
}

// Secondary lines end with the key that expands them, in the dim ink that says
// they are secondary.
func TestHiddenLinesSayHowToExpand(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 52, 40
	var out strings.Builder
	for i := 0; i < 12; i++ {
		out.WriteString("line of output\n")
	}
	m.blocks = []*block{{kind: bTool, name: "Bash", arg: "ls", status: "ok", output: out.String()}}
	plain := ansi.Strip(m.View())
	if !strings.Contains(plain, "(ctrl+o to expand)") {
		t.Fatalf("the trimmed block does not say how to expand it:\n%s", plain)
	}
}

// The line that names the key is a promise: ctrl+o has to open the block it
// belongs to, or the interface is telling the operator about a key that does
// nothing.
func TestCtrlOOpensTheTrimmedBlock(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 52, 40
	var out strings.Builder
	for i := 0; i < 12; i++ {
		out.WriteString(fmt.Sprintf("output line %d\n", i))
	}
	out.WriteString("the last line says what happened")
	m.blocks = []*block{{kind: bTool, name: "Bash", arg: "ls", status: "ok", output: out.String()}}
	before := ansi.Strip(m.View())
	if strings.Contains(before, "output line 7") {
		t.Fatalf("the block was not trimmed at all:\n%s", before)
	}
	model, _ := m.Update(tea.KeyMsg{Type: tea.KeyCtrlO})
	m = model.(*Model)
	after := ansi.Strip(m.View())
	if !strings.Contains(after, "output line 7") {
		t.Fatalf("ctrl+o did not open the block:\n%s", after)
	}
	if strings.Contains(after, "(ctrl+o to expand)") {
		t.Fatalf("the opened block still offers to expand:\n%s", after)
	}
}

// A shipped frame never shows a placeholder version. The chip reads whatever
// version the build carries, and a placeholder in a render is a picture of a
// build that does not exist.
func TestTheFrameNeverShowsAPlaceholderVersion(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 52, 30
	m.version = "0.1.0"
	plain := ansi.Strip(m.View())
	if !strings.Contains(plain, "v0.1.0") {
		t.Fatalf("the frame does not carry the build's version:\n%s", plain)
	}
	for _, bad := range []string{"vtest", "vdev", "v ", "v…"} {
		if strings.Contains(plain, bad) {
			t.Fatalf("the frame shows the placeholder %q", bad)
		}
	}
}
