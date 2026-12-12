package agent

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// The run ends with the model's own account of what it found, after the engine's
// line and the report path. The person asked for an agent, not a log.
func TestTheModelSpeaksAfterTheEngine(t *testing.T) {
	dir := t.TempDir()
	eng := writeSecScope(t, dir, []string{"127.0.0.1"})
	if _, err := eng.Store.Add(sec.Finding{ID: "F-test0001", Title: "reflected input in id", Severity: "medium", Confidence: "confirmed", Target: "127.0.0.1", Technique: sec.TechWeb, Tool: "sec_proof", Evidence: sec.Evidence{Tool: "sec_proof", Argv: []string{"sec_proof", "--class", "proof.echo"}, Target: "127.0.0.1", Raw: "brackets came back twice"}}); err != nil {
		t.Fatal(err)
	}
	var asked string
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if len(req.Messages) > 0 {
			asked = req.Messages[len(req.Messages)-1].Content
		}
		stream(w, textChunk("m1", "الفكرة إن الفحص خلص ولقينا حاجة واحدة: F-test0001."))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.AttachSecurity(eng)
	s.Playbook.Finish("test")
	s.lastRef = "p1/auto"
	evs := make(chan Event, 8)
	s.Events = evs
	s.speakFindings(context.Background())
	close(evs)
	found := false
	for ev := range evs {
		if ev.Kind == KindText && strings.Contains(ev.Text, "F-test0001") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no paragraph from the model; it asked: %q", asked)
	}
	if !strings.Contains(asked, "F-test0001") || !strings.Contains(asked, "language the person used") {
		t.Fatalf("the model was not given the findings and the language rule: %q", asked)
	}
	if f.count() != 1 {
		t.Fatalf("want exactly one bounded call, got %d", f.count())
	}
}

// A model that fails does not hold the turn: no paragraph, and nothing is said
// about the failure in the chat.
func TestASilentModelEndsTheTurnWithoutAParagraph(t *testing.T) {
	dir := t.TempDir()
	eng := writeSecScope(t, dir, []string{"127.0.0.1"})
	if _, err := eng.Store.Add(sec.Finding{ID: "F-test0002", Title: "x", Severity: "low", Confidence: "confirmed", Target: "127.0.0.1", Technique: sec.TechWeb, Tool: "sec_proof", Evidence: sec.Evidence{Tool: "sec_proof", Argv: []string{"sec_proof", "--class", "proof.echo"}, Target: "127.0.0.1", Raw: "brackets came back twice"}}); err != nil {
		t.Fatal(err)
	}
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"message":"upstream down"}}`))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.AttachSecurity(eng)
	s.lastRef = "p1/auto"
	evs := make(chan Event, 8)
	s.Events = evs
	s.speakFindings(context.Background())
	close(evs)
	for ev := range evs {
		if ev.Kind == KindText && strings.Contains(ev.Text, "F-test0002") {
			t.Fatal("a failed model still produced a paragraph")
		}
	}
}
