package agent

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/wesoff98-creator/eino/internal/checkpoint"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// A bad edit has to be reversible with one command. The agent captures every
// file a mutating tool touches before it touches it.
func TestAnEditMadeByTheAgentCanBeUndone(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "hello.txt")
	if err := os.WriteFile(target, []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "edit_file",
				`{"path":"hello.txt","old_string":"hello","new_string":"goodbye"}`))
			return
		}
		stream(w, textChunk("m1", "edited"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true
	s.Checkpoints = checkpoint.NewStore(filepath.Join(t.TempDir(), "ckpt"))

	runSession(t, s, "change the greeting")

	if got, _ := os.ReadFile(target); string(got) != "goodbye world\n" {
		t.Fatalf("the edit did not land: %q", got)
	}
	n, e, err := s.Checkpoints.Undo()
	if err != nil || e == nil {
		t.Fatalf("nothing to undo after an edit: %v", err)
	}
	if n != 1 {
		t.Errorf("undo restored %d files, want 1", n)
	}
	if got, _ := os.ReadFile(target); string(got) != "hello world\n" {
		t.Errorf("undo left %q, want the original", got)
	}
}

func TestUndoRemovesAFileTheAgentCreated(t *testing.T) {
	dir := t.TempDir()
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "write_file", `{"path":"new.txt","content":"hi"}`))
			return
		}
		stream(w, textChunk("m1", "created"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true
	s.Checkpoints = checkpoint.NewStore(filepath.Join(t.TempDir(), "ckpt"))

	runSession(t, s, "make a file")

	if _, err := os.Stat(filepath.Join(dir, "new.txt")); err != nil {
		t.Fatalf("the file was not created: %v", err)
	}
	if _, _, err := s.Checkpoints.Undo(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "new.txt")); !os.IsNotExist(err) {
		t.Error("undo left the created file behind")
	}
}
