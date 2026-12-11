package checkpoint

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitOK(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
}

// The shadow must work in a directory that is not a repository at all: his
// project may have no git, and that is the case the safety net exists for.
func TestShadowSnapshotsOutsideAnyRepository(t *testing.T) {
	gitOK(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "calc.go")
	os.WriteFile(f, []byte("v0"), 0o644)

	sh := NewShadow(filepath.Join(dir, ".eino", "shadow.git"), dir)
	if !sh.Available() {
		t.Fatal("git is installed but the shadow says it is unavailable")
	}
	if err := sh.Commit(1, "edit_file"); err != nil {
		t.Fatalf("commit turn 1: %v", err)
	}
	os.WriteFile(f, []byte("v1"), 0o644)
	if err := sh.Commit(2, "edit_file"); err != nil {
		t.Fatalf("commit turn 2: %v", err)
	}

	log, err := sh.Log()
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != 2 {
		t.Fatalf("shadow log has %d commits, want 2: %+v", len(log), log)
	}
	if log[0].Turn != 2 || log[1].Turn != 1 {
		t.Errorf("log is not newest-first by turn: %+v", log)
	}

	// The diff of turn 2 shows the change that turn made.
	d, err := sh.DiffTurn(2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d, "-v0") || !strings.Contains(d, "+v1") {
		t.Errorf("diff of turn 2 does not show the change:\n%s", d)
	}

	// Restoring turn 2 puts the file back to the state before that turn.
	os.WriteFile(f, []byte("v2"), 0o644)
	if err := sh.RestoreTurn(2); err != nil {
		t.Fatalf("restore turn 2: %v", err)
	}
	if got, _ := os.ReadFile(f); string(got) != "v1" {
		t.Errorf("after restoring turn 2 the file is %q, want v1", got)
	}
	// And restoring turn 1 goes back to the original bytes.
	if err := sh.RestoreTurn(1); err != nil {
		t.Fatalf("restore turn 1: %v", err)
	}
	if got, _ := os.ReadFile(f); string(got) != "v0" {
		t.Errorf("after restoring turn 1 the file is %q, want v0", got)
	}
}

// His own repository must be untouched: no commits, no index changes, no new
// refs in .git. That is the whole promise of the separate git dir.
func TestShadowLeavesTheUsersRepositoryAlone(t *testing.T) {
	gitOK(t)
	dir := t.TempDir()
	run := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "--quiet")
	run("config", "user.email", "user@example.com")
	run("config", "user.name", "User")
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("mine"), 0o644)
	run("add", "-A")
	run("commit", "--quiet", "-m", "his own commit")
	before := run("rev-parse", "HEAD")
	beforeCount := run("rev-list", "--count", "HEAD")

	sh := NewShadow(filepath.Join(dir, ".eino", "shadow.git"), dir)
	for turn := 1; turn <= 2; turn++ {
		os.WriteFile(filepath.Join(dir, "a.txt"), []byte("changed by eino"), 0o644)
		if err := sh.Commit(turn, "edit_file"); err != nil {
			t.Fatalf("commit: %v", err)
		}
	}

	if got := run("rev-parse", "HEAD"); got != before {
		t.Errorf("the user's HEAD moved: %s -> %s", before, got)
	}
	if got := run("rev-list", "--count", "HEAD"); got != beforeCount {
		t.Errorf("the user's history gained commits: %s -> %s", beforeCount, got)
	}
	if status := run("status", "--porcelain"); !strings.Contains(status, "a.txt") {
		t.Errorf("the user's working tree state was disturbed: %q", status)
	}
}
