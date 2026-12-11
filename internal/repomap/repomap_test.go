package repomap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) string {
	root := t.TempDir()
	// Hub: a type two other packages use.
	write(t, root, "core/core.go", `package core

type Engine struct{ Name string }

func (e *Engine) Start() error { return nil }
`)
	// Two consumers of the hub.
	write(t, root, "a/a.go", `package a

import "example/core"

func Run() { e := core.Engine{}; _ = e.Start() }
`)
	write(t, root, "b/b.go", `package b

import "example/core"

func Go2() { e := core.Engine{}; _ = e.Start() }
`)
	// A leaf nobody uses: it must rank last.
	write(t, root, "leaf/leaf.go", `package leaf

func Unused() {}
`)
	return root
}

// The map's only job is to put the file the model should open first at the
// top. If ranking breaks, the model is back to guessing.
func TestHubRanksAboveLeaf(t *testing.T) {
	m, err := Build(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 4 {
		t.Fatalf("want 4 files, got %d: %+v", len(m.Files), m.Files)
	}
	if !strings.HasPrefix(m.Files[0].Path, "core/") {
		t.Errorf("the file everyone imports should rank first, got %q", m.Files[0].Path)
	}
	if m.Files[len(m.Files)-1].Path != "leaf/leaf.go" {
		t.Errorf("the unreferenced leaf should rank last, got %q", m.Files[len(m.Files)-1].Path)
	}
	// The receiver method must appear as Type.Method, not as a bare Start.
	names := []string{}
	for _, s := range m.Files[0].Symbols {
		names = append(names, s.Name)
	}
	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "Engine.Start") || !strings.Contains(joined, "Engine") {
		t.Errorf("symbols should carry the receiver type, got %s", joined)
	}
}

// The budget is the whole contract: the map exists so the prompt stays small.
func TestRenderRespectsBudget(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"aa", "bb", "cc", "dd", "ee", "ff"} {
		write(t, root, n+"/"+n+".go", "package "+n+"\n\nfunc Do"+strings.ToUpper(n)+"() {}\n")
	}
	m, err := Build(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, budget := range []int{80, 160, 300, 1400} {
		out := m.Render(budget, 3)
		if len(out) > budget {
			t.Errorf("budget %d exceeded: %d bytes\n%s", budget, len(out), out)
		}
		if out == "" {
			t.Errorf("budget %d produced nothing at all", budget)
		}
		if !strings.Contains(out, "6") || !strings.Contains(out, "file") {
			t.Errorf("the header must say how many files exist, got %q", strings.SplitN(out, "\n", 2)[0])
		}
	}
	// Determinism: the same tree must render identically twice, or the prompt
	// cache and the model's picture of the repo drift between runs.
	a := m.Render(400, 3)
	b2, _ := Build(root)
	if a != b2.Render(400, 3) {
		t.Errorf("render is not deterministic:\n%s\n---\n%s", a, b2.Render(400, 3))
	}
}

// A real tree, so the map is proven on code nobody wrote for the test.
func TestMapOnThisRepository(t *testing.T) {
	m, err := Build("../..")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) < 20 {
		t.Fatalf("expected a real repository, scanned only %d files", len(m.Files))
	}
	out := m.Render(1400, 5)
	if len(out) > 1400 || out == "" {
		t.Fatalf("bad render (%d bytes):\n%s", len(out), out)
	}
	t.Logf("map of this repo:\n%s", out)
}
