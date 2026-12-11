package checkpoint

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUndoRestoresBytesAndRemovesCreatedFiles(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, ".ckpt"))
	keep := filepath.Join(dir, "a.txt")
	created := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(keep, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := store.Snap("apply_patch", 1, []string{keep, created}); err != nil {
		t.Fatal(err)
	}
	// the tool now changes one file and creates the other
	if err := os.WriteFile(keep, []byte("clobbered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(created, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}

	n, e, err := store.Undo()
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || e == nil {
		t.Fatalf("undo restored %d files, entry %v", n, e)
	}
	if got, _ := os.ReadFile(keep); string(got) != "original" {
		t.Errorf("a.txt = %q, want the original bytes", got)
	}
	if _, err := os.Stat(created); !os.IsNotExist(err) {
		t.Error("the created file is still there; undo must remove what the tool created")
	}
	// the entry is consumed, so a second undo has nothing to do
	if _, e, _ := store.Undo(); e != nil {
		t.Error("undo repeated an entry it already restored")
	}
}

func TestEntriesUndoNewestFirst(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, ".ckpt"))
	f := filepath.Join(dir, "f.txt")
	os.WriteFile(f, []byte("v0"), 0o644)

	store.Snap("edit_file", 1, []string{f})
	os.WriteFile(f, []byte("v1"), 0o644)
	store.Snap("edit_file", 1, []string{f})
	os.WriteFile(f, []byte("v2"), 0o644)

	store.Undo()
	if got, _ := os.ReadFile(f); string(got) != "v1" {
		t.Fatalf("after one undo f = %q, want v1", got)
	}
	store.Undo()
	if got, _ := os.ReadFile(f); string(got) != "v0" {
		t.Fatalf("after two undos f = %q, want v0", got)
	}
}

// A turn that edited several files is one undo, and undo stays repeatable so a
// person can walk back turn by turn.
func TestUndoTurnRestoresTheWholeTurn(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, ".ckpt"))
	a := filepath.Join(dir, "a.txt")
	b := filepath.Join(dir, "b.txt")
	os.WriteFile(a, []byte("a0"), 0o644)
	os.WriteFile(b, []byte("b0"), 0o644)

	// Turn 1: two tool calls, two files.
	store.Snap("edit_file", 1, []string{a})
	os.WriteFile(a, []byte("a1"), 0o644)
	store.Snap("edit_file", 1, []string{b})
	os.WriteFile(b, []byte("b1"), 0o644)
	// Turn 2: one call, one file.
	store.Snap("edit_file", 2, []string{a})
	os.WriteFile(a, []byte("a2"), 0o644)

	turn, _ := store.LastTurn()
	if turn != 2 {
		t.Fatalf("last turn = %d, want 2", turn)
	}
	touched, err := store.UndoTurn(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(touched) != 1 {
		t.Errorf("undoing turn 2 touched %d files, want 1: %v", len(touched), touched)
	}
	if got, _ := os.ReadFile(a); string(got) != "a1" {
		t.Errorf("a after undoing turn 2 = %q, want a1", got)
	}
	if got, _ := os.ReadFile(b); string(got) != "b1" {
		t.Errorf("b must be untouched by undoing turn 2, got %q", got)
	}

	// Undo again: the whole of turn 1, both files, back to the start.
	turn, _ = store.LastTurn()
	if turn != 1 {
		t.Fatalf("after undoing turn 2 the last turn = %d, want 1", turn)
	}
	if _, err := store.UndoTurn(1); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(a); string(got) != "a0" {
		t.Errorf("a after undoing turn 1 = %q, want a0", got)
	}
	if got, _ := os.ReadFile(b); string(got) != "b0" {
		t.Errorf("b after undoing turn 1 = %q, want b0", got)
	}
}

// His own uncommitted work is not ours to revert: undo puts back the files the
// turn touched, and leaves everything else exactly as he left it.
func TestUndoLeavesUntouchedFilesAlone(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, ".ckpt"))
	edited := filepath.Join(dir, "edited.txt")
	mine := filepath.Join(dir, "his-work-in-progress.txt")
	os.WriteFile(edited, []byte("v0"), 0o644)
	// A file he is working on, not in any repository, not committed anywhere.
	os.WriteFile(mine, []byte("half-finished thought"), 0o644)

	store.Snap("edit_file", 1, []string{edited})
	os.WriteFile(edited, []byte("v1"), 0o644)
	// He keeps typing in his own file while the agent works.
	os.WriteFile(mine, []byte("half-finished thought, plus more"), 0o644)

	if _, err := store.UndoTurn(1); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(edited); string(got) != "v0" {
		t.Errorf("edited.txt = %q, want v0", got)
	}
	if got, _ := os.ReadFile(mine); string(got) != "half-finished thought, plus more" {
		t.Errorf("his uncommitted work was clobbered: %q", got)
	}
}

// A file created in one call and edited in the next is still one undo: the
// turn did not exist before it, so undoing the turn removes it.
func TestUndoTurnRemovesFilesCreatedDuringTheTurn(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, ".ckpt"))
	f := filepath.Join(dir, "new.txt")

	store.Snap("write_file", 1, []string{f}) // did not exist
	os.WriteFile(f, []byte("created"), 0o644)
	store.Snap("edit_file", 1, []string{f})
	os.WriteFile(f, []byte("created and edited"), 0o644)

	if _, err := store.UndoTurn(1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Errorf("a file created during the turn must be gone after undo, stat err = %v", err)
	}
}
