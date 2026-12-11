package agent

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

func toolResult(t *testing.T, msgs []gateway.Message) string {
	t.Helper()
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "tool" {
			return msgs[i].Content
		}
	}
	return ""
}

// A non-interactive run must not write anything unless auto mode was chosen,
// and the refusal has to say exactly what would allow it.
func TestReadOnlyRunRefusesToWriteAndSaysWhy(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "write_file", `{"path":"made.txt","content":"hi"}`))
			return
		}
		stream(w, textChunk("m1", "I cannot write in read-only mode."))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Policy = tools.NewPolicy(tools.ModeReadOnly)

	runSession(t, s, "make a file")

	if _, err := os.Stat(filepath.Join(dir, "made.txt")); !os.IsNotExist(err) {
		t.Fatal("read-only mode wrote a file")
	}
	got := toolResult(t, f.lastMessages())
	if !strings.Contains(got, "read-only mode") || !strings.Contains(got, "--yes") {
		t.Errorf("the refusal does not explain itself: %q", got)
	}
	if len(s.Policy.Blocks()) != 1 {
		t.Errorf("the refusal was not recorded for the run report: %+v", s.Policy.Blocks())
	}
}

func TestAskModeRefusesInHeadless(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "write_file", `{"path":"made.txt","content":"hi"}`))
			return
		}
		stream(w, textChunk("m1", "ok"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Policy = tools.NewPolicy(tools.ModeAsk)

	runSession(t, s, "make a file")

	if _, err := os.Stat(filepath.Join(dir, "made.txt")); !os.IsNotExist(err) {
		t.Fatal("ask mode wrote a file with nobody to ask")
	}
	got := toolResult(t, f.lastMessages())
	if !strings.Contains(got, "permission_mode: auto") {
		t.Errorf("the refusal does not name the config key: %q", got)
	}
}

// A dry run shows the change and touches nothing.
func TestDryRunShowsTheChangeWithoutWriting(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "hello.txt")
	if err := os.WriteFile(target, []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "edit_file", `{"path":"hello.txt","old_string":"hello","new_string":"goodbye"}`))
			return
		}
		stream(w, textChunk("m1", "that is what I would change"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	pol := tools.NewPolicy(tools.ModeAuto)
	pol.DryRun = true
	s.Policy = pol

	runSession(t, s, "change the greeting")

	if got, _ := os.ReadFile(target); string(got) != "hello world\n" {
		t.Fatalf("a dry run changed the file: %q", got)
	}
	changes := pol.Changes()
	if len(changes) != 1 {
		t.Fatalf("dry run recorded %d changes, want 1", len(changes))
	}
	if !strings.Contains(changes[0].Diff, "goodbye") {
		t.Errorf("the recorded change has no diff: %+v", changes[0])
	}
	if got := toolResult(t, f.lastMessages()); !strings.Contains(got, "dry-run") {
		t.Errorf("the model was not told it was a dry run: %q", got)
	}
}

// Auto mode is permission to edit, not permission to wipe a machine.
func TestDestructiveShellIsBlockedEvenInAutoMode(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "build")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "run_shell", `{"command":"rm -rf build"}`))
			return
		}
		stream(w, textChunk("m1", "blocked, so I stopped"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true
	s.Policy = tools.NewPolicy(tools.ModeAuto)

	runSession(t, s, "clean the build directory")

	if _, err := os.Stat(victim); err != nil {
		t.Fatal("the destructive command ran in auto mode")
	}
	got := toolResult(t, f.lastMessages())
	if !strings.Contains(got, "allow_destructive") {
		t.Errorf("the block does not say how to allow it: %q", got)
	}
}

// A tool that would prompt (running the project's tests) is refused in a
// non-interactive run, with the same explanation, instead of being silently
// approved or silently dropped.
func TestApprovalNeedingToolIsRefusedWithAReasonInHeadless(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module demo\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "run_shell", `{"command":"go mod tidy"}`))
			return
		}
		stream(w, textChunk("m1", "I cannot run them without permission."))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Policy = tools.NewPolicy(tools.ModeAsk)

	runSession(t, s, "tidy the module")

	got := toolResult(t, f.lastMessages())
	if !strings.Contains(got, "nobody") && !strings.Contains(got, "--yes") {
		t.Errorf("the refusal does not say why or how to allow it: %q", got)
	}
	if len(s.Policy.Blocks()) != 1 {
		t.Errorf("the refusal was not recorded: %+v", s.Policy.Blocks())
	}
}

// Reading is not a change: an ask-mode run with nobody to ask may still look
// around and run the tests, or it cannot diagnose anything.
func TestReadOnlyShellAndTestsAreAllowedInAskMode(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module demo\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		switch n {
		case 1:
			stream(w, toolChunk("m1", "c1", "run_shell", `{"command":"ls -la"}`))
		case 2:
			stream(w, toolChunk("m1", "c2", "run_tests", `{"path":""}`))
		default:
			stream(w, textChunk("m1", "looked around"))
		}
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Policy = tools.NewPolicy(tools.ModeAsk)

	evs := runSession(t, s, "look around")

	for _, e := range evs {
		if e.Kind == KindToolEnd && (e.Status == "blocked" || e.Status == "rejected") {
			t.Errorf("%s was blocked, but it only reads: %s", e.Name, e.Output)
		}
	}
	if len(s.Policy.Blocks()) != 0 {
		t.Errorf("read-only actions were recorded as refusals: %+v", s.Policy.Blocks())
	}
	_ = f
}
