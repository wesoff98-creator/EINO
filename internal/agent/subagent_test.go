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

// The helper's search output must never enter the main thread: the main agent
// gets one paragraph, not the files the helper read.
func TestExploreKeepsSearchOutputOutOfTheMainContext(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "big.go"), []byte(strings.Repeat("// filler\n", 400)+"func Target() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		system := req.Messages[0].Content
		if strings.Contains(system, "exploration helper") {
			// the helper: read a file, then answer
			if len(req.Messages) == 2 {
				stream(w, toolChunk("helper", "h1", "read_file", `{"path":"big.go","limit":400}`))
				return
			}
			stream(w, textChunk("helper", "Target is defined in big.go:401 and nothing calls it."))
			return
		}
		// the main agent: ask the helper, then answer
		if len(req.Messages) == 2 {
			stream(w, toolChunk("main", "m1", "explore", `{"question":"where is Target defined?"}`))
			return
		}
		stream(w, textChunk("main", "fixed it"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.WithExplore(tools.New()), dir)
	s.Auto = true

	runSession(t, s, "fix Target")

	// the main conversation holds the question and the paragraph, never the file
	for _, m := range s.Msgs {
		if m.Role == "tool" && strings.Contains(m.Content, "filler") {
			t.Fatalf("the helper's file output leaked into the main context (%d bytes)", len(m.Content))
		}
	}
	var got string
	for _, m := range s.Msgs {
		if m.Role == "tool" {
			got += m.Content
		}
	}
	if !strings.Contains(got, "big.go:401") {
		t.Errorf("the helper's conclusion never reached the main agent: %q", got)
	}
	if f.count() < 3 {
		t.Errorf("only %d requests: the helper never ran", f.count())
	}
}

func TestHelperCannotWriteOrSpawn(t *testing.T) {
	dir := t.TempDir()
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if strings.Contains(req.Messages[0].Content, "exploration helper") {
			stream(w, toolChunk("helper", "h1", "write_file", `{"path":"x.txt","content":"no"}`))
			return
		}
		stream(w, textChunk("main", "done"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.WithExplore(tools.New()), dir)
	s.Auto = true

	answer, err := s.spawn(t.Context(), "write a file")
	if err != nil {
		t.Fatalf("spawn failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "x.txt")); !os.IsNotExist(err) {
		t.Fatal("the helper wrote a file")
	}
	if strings.TrimSpace(answer) == "" {
		t.Error("the helper returned nothing")
	}
}
