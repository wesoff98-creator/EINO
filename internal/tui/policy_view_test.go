package tui

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/agent"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

// The permission gate has to be visible in the interface, not just in the log:
// a blocked tool shows as blocked with its reason, a preview shows as a preview,
// and both fit his 52-column terminal.
func TestBlockedAndPreviewToolsAreVisibleAt52Columns(t *testing.T) {
	cfg := config.Default()
	pool := gateway.NewPool(cfg)
	sess := agent.New(cfg, pool, tools.New(), ".")
	m := New(cfg, pool, sess, ".", "0.1.0")
	m.splash = false
	m.width, m.height, m.provider = 52, 30, "groq"
	m.blocks = []*block{
		{kind: bTool, id: "1", name: "edit_file", arg: "text/reverse.go", status: "blocked",
			output: "ask mode in a non-interactive run: nobody can approve this. Start with --yes, or set permission_mode: auto in config.json, to allow edits."},
		{kind: bTool, id: "2", name: "run_shell", arg: "go test ./...", status: "dry-run",
			output: "would run go test ./..."},
		{kind: bTool, id: "3", name: "read_file", arg: "text/reverse.go", status: "ok", output: "package text"},
	}
	out := m.View()

	plain := ansiRE.ReplaceAllString(out, "")
	// The right border must survive: the view clamps lines to w-1, and a box
	// drawn at exactly w used to lose its corner to that clamp.
	for _, line := range strings.Split(plain, "\n") {
		if strings.HasPrefix(line, "╭") && !strings.HasSuffix(strings.TrimRight(line, " "), "╮") {
			t.Errorf("a box top lost its right corner: %q", line)
		}
	}
	for _, want := range []string{"blocked", "preview"} {
		if !strings.Contains(plain, want) {
			t.Errorf("the interface never says %q:\n%s", want, plain)
		}
	}
	for _, line := range strings.Split(plain, "\n") {
		if len([]rune(line)) > 51 {
			t.Errorf("line is %d columns wide, wider than 51: %q", len([]rune(line)), line)
		}
	}
	// Keep the exact rendering for the screenshot, so the picture is of the
	// real view and not a reconstruction.
	if err := os.WriteFile("/tmp/tui-policy.txt", []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = agent.KindToolEnd
}

// The frame is more than its boxes. The header is drawn by its own code path
// with its own clamp, so it gets its own check: at 52 columns a long root path
// must be cut on purpose (with an ellipsis) instead of running past the edge or
// stopping mid-word, and it must not push the rest of the frame around.
func TestHeaderFitsTheFrameAt52Columns(t *testing.T) {
	cfg := config.Default()
	pool := gateway.NewPool(cfg)
	long := "/home/sandbox/projects/2026/client-work/eino-big-rewrite"
	sess := agent.New(cfg, pool, tools.New(), long)
	m := New(cfg, pool, sess, long, "0.1.0")
	m.splash = false
	m.width, m.height, m.provider = 52, 30, "groq"
	m.blocks = []*block{
		{kind: bTool, id: "1", name: "edit_file", arg: "text/reverse.go", status: "blocked",
			output: "ask mode in a non-interactive run: nobody can approve this."},
	}
	plain := ansiRE.ReplaceAllString(m.View(), "")
	lines := strings.Split(plain, "\n")
	head := lines[0]
	if n := len([]rune(head)); n > 51 {
		t.Errorf("header is %d columns, wider than 51: %q", n, head)
	}
	if !strings.HasSuffix(strings.TrimRight(head, " "), "…") {
		t.Errorf("header was cut without an ellipsis, so the cut reads as clipped text: %q", head)
	}
	for i, line := range lines {
		if n := len([]rune(line)); n > 51 {
			t.Errorf("line %d is %d columns wide, wider than 51: %q", i, n, line)
		}
	}
	os.WriteFile("/tmp/tui-header.txt", []byte(m.View()), 0o644)
}
