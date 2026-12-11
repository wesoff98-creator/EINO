package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

func tree(t *testing.T, files int) string {
	t.Helper()
	root := t.TempDir()
	for i := 0; i < files; i++ {
		dir := filepath.Join(root, "p"+string(rune('a'+i%6)))
		os.MkdirAll(dir, 0o755)
		body := "package p\n\nfunc F" + string(rune('A'+i)) + "() {}\n"
		if err := os.WriteFile(filepath.Join(dir, "f"+string(rune('a'+i))+".go"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// The map is opt-in, and when it is on it must only appear for a tree big
// enough to need one. It did not earn a default: on the 26-file benchmark it
// did not cut tokens or round trips.
func TestRepoMapIsOptInAndSizedToTheTree(t *testing.T) {
	cfg := config.Default()
	pool := gateway.NewPool(cfg)
	big := tree(t, 20)

	if s := New(cfg, pool, tools.New(), big); strings.Contains(s.Msgs[0].Content, "repo map (") {
		t.Errorf("the map must be off by default; it did not earn the prompt space")
	}

	on := true
	cfg2 := config.Default()
	cfg2.RepoMap = &on
	s2 := New(cfg2, pool, tools.New(), big)
	if !strings.Contains(s2.Msgs[0].Content, "repo map (") {
		t.Fatalf("repo_map: true on a 20-file tree got no map:\n%s", s2.Msgs[0].Content)
	}
	if !strings.Contains(s2.Msgs[0].Content, "ranked, not complete") {
		t.Errorf("the map must say it is ranked, not complete, or the model trusts it as a file list")
	}

	small := tree(t, 3)
	if s := New(cfg2, pool, tools.New(), small); strings.Contains(s.Msgs[0].Content, "repo map (") {
		t.Errorf("a 3-file tree should not spend prompt space on a map")
	}
}
