package tui

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// TestDumpFrames writes the frames the model actually renders, so a person can
// look at the surface without a terminal. It writes nothing unless
// EINO_DUMP_DIR is set.
func TestDumpFrames(t *testing.T) {
	dir := os.Getenv("EINO_DUMP_DIR")
	if dir == "" {
		t.Skip("set EINO_DUMP_DIR to write frames")
	}
	write := func(name string, frame string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(frame), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, size := range [][2]int{{52, 30}, {80, 30}, {52, 20}} {
		w, h := size[0], size[1]

		// The first frame, as it opens: the chat, with nothing in front of it.
		m := newTestModel()
		m.width, m.height = w, h
		m.version = "0.1.0"
		write(frameName("firstframe", w, h), m.View())

		// The session behind it: a user message on its bar, a tool call with its
		// result, and the answer.
		s := newTestModel()
		s.width, s.height = w, h
		s.model = "groq/openai/gpt-oss-20b"
		s.root = "~/eino"
		s.version = "0.1.0"
		s.thinkTokens = 0
		s.blocks = []*block{
			{kind: bWelcome, arg: "0.1.0", text: ""},
			{kind: bUser, text: "create a directory called eino and make it the home for this engagement"},
			{kind: bTool, name: "Bash", arg: "mkdir -p ~/eino", status: "ok", elapsed: 120 * time.Millisecond},
			{kind: bAssistant, text: "The directory is there. **Two things worth doing next:**\n\n1. Initialize it as a git repo?\n2. Add a scope file before any scan runs?"},
			{kind: bTool, name: "sec_scope", arg: "10.0.0.5/32", status: "error", elapsed: 90 * time.Millisecond},
		}
		s.blocks[0] = s.welcomeBlock()
		if w == 52 {
			// At the narrow size the frame shows the greeting and the first
			// exchange; the wider example is the one that carries the failure.
			s.blocks = s.blocks[:3]
		} else {
			s.blocks = []*block{s.blocks[0], s.blocks[1], s.blocks[2], s.blocks[4]}
		}
		write(frameName("transcript", w, h), s.View())

		// The approval prompt, a warning and a task line, in the shape the
		// reference screenshots show.
		a := newTestModel()
		a.width, a.height, a.version = w, h, "0.1.0"
		a.model, a.root = "groq/openai/gpt-oss-20b", "~/eino"
		a.blocks = []*block{
			{kind: bDiff, name: "write_file", arg: "package.json", approvalID: "x", choices: true,
				text: "This command requires approval.\nDo you want to proceed?"},
			{kind: bStatus, text: "the debug log is at /home/eino/.eino/debug/fe7380ae.txt"},
			{kind: bTodo, todos: []tools.Todo{{Content: "build the front end", Status: "in_progress"}, {Content: "write the scope file", Status: "open"}}},
		}
		write(frameName("approval", w, h), a.View())

		// The welcome frame on its own, which is the one the mark is judged in.
		wm := newTestModel()
		wm.width, wm.height, wm.version = w, h, "0.1.0"
		wm.model, wm.root = "groq/openai/gpt-oss-20b", "~/eino"
		wm.blocks = []*block{wm.welcomeBlock()}
		write(frameName("welcome", w, h), wm.View())

		// The palette open over it.
		model, _ := s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
		s = model.(*Model)
		model, _ = s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("co")})
		s = model.(*Model)
		write(frameName("palette", w, h), s.View())
	}
}

// TestDumpLightFrames is the same frames in the light theme: the surface has to
// be the same design inverted, not a dark screen with a white page behind it.
func TestDumpLightFrames(t *testing.T) {
	dir := os.Getenv("EINO_DUMP_DIR")
	if dir == "" {
		t.Skip("set EINO_DUMP_DIR to write frames")
	}
	applyTheme("light")
	defer applyTheme("dark")
	m := newTestModel()
	m.width, m.height = 52, 30
	m.version = "0.1.0"
	if err := os.WriteFile(filepath.Join(dir, "firstframe-light-52x30.txt"), []byte(m.View()), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newTestModel()
	s.width, s.height = 52, 30
	s.model, s.root, s.version = "groq/openai/gpt-oss-20b", "~/eino", "0.1.0"
	s.blocks = []*block{s.welcomeBlock(), {kind: bUser, text: "create a directory called eino"}, {kind: bTool, name: "Bash", arg: "mkdir -p ~/eino", status: "ok"}}
	if err := os.WriteFile(filepath.Join(dir, "transcript-light-52x30.txt"), []byte(s.View()), 0o644); err != nil {
		t.Fatal(err)
	}
	model, _ := s.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
	s = model.(*Model)
	if err := os.WriteFile(filepath.Join(dir, "palette-light-52x30.txt"), []byte(s.View()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func frameName(kind string, w, h int) string {
	return kind + "-" + itoa(w) + "x" + itoa(h) + ".txt"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
