package agent

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

func planChunk(model, items string) string {
	return toolChunk(model, "t1", "todo_write", items)
}

// A plan the agent never checks is decoration. A turn that is about to finish
// with an unfinished item must ask the model to reconcile it, once.
func TestTurnWithAnUnfinishedPlanCannotEndSilently(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		switch n {
		case 1:
			stream(w, planChunk("m1", `{"todos":[{"content":"fix Reverse","status":"in_progress"}]}`))
		default:
			stream(w, textChunk("m1", "done"))
		}
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "fix it")

	if f.count() < 3 {
		t.Fatalf("the model was allowed to finish with an in_progress item: %d requests", f.count())
	}
	msgs := f.lastMessages()
	asked := false
	for _, m := range msgs {
		if m.Role == "user" && strings.Contains(m.Content, "unfinished item") {
			asked = true
		}
	}
	if !asked {
		t.Error("nothing asked the model to reconcile its plan")
	}
	// It refused to tick the item, so the turn must say so rather than imply
	// the plan was completed.
	warned := false
	for _, e := range evs {
		if e.Kind == KindInfo && strings.Contains(e.Text, "plan not completed") {
			warned = true
		}
	}
	if !warned {
		t.Error("an abandoned plan ended the turn without a word")
	}
}

func TestReconciledPlanEndsTheTurnCleanly(t *testing.T) {
	dir := t.TempDir()
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		switch n {
		case 1:
			stream(w, planChunk("m1", `{"todos":[{"content":"fix Reverse","status":"in_progress"}]}`))
		case 2:
			stream(w, textChunk("m1", "done"))
		default:
			stream(w, planChunk("m1", `{"todos":[{"content":"fix Reverse","status":"done"}]}`))
		}
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "fix it")

	for _, e := range evs {
		if e.Kind == KindInfo && strings.Contains(e.Text, "plan not completed") {
			t.Errorf("a ticked plan was still reported as abandoned: %q", e.Text)
		}
	}
}

// The step budget is a setting, not a constant, and hitting it still ends with
// a closing summary made without tools.
func TestStepBudgetIsConfigurableAndStillSummarises(t *testing.T) {
	dir := t.TempDir()
	var lastTools int
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		lastTools = len(req.Tools)
		if len(req.Tools) == 0 {
			stream(w, textChunk("m1", "summary of what I did"))
			return
		}
		stream(w, toolChunk("m1", fmt.Sprintf("c%d", n), "list_dir", `{"path":"."}`))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	cfg.MaxSteps = 7
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "loop")

	if lastTools != 0 {
		t.Errorf("the closing request still offered %d tools", lastTools)
	}
	text := ""
	for _, e := range evs {
		if e.Kind == KindText {
			text += e.Text
		}
	}
	if !strings.Contains(text, "summary of what I did") {
		t.Errorf("no closing summary: %q", text)
	}
}

func TestDefaultStepBudgetIsThirty(t *testing.T) {
	cfg := config.Default()
	if cfg.MaxSteps != 30 {
		t.Errorf("default max steps = %d, want 30", cfg.MaxSteps)
	}
}

// Real run: after the work was done, the reconciliation nudge got answered with
// a tool that does not exist, and the turn died on a provider error. Bookkeeping
// must never turn a finished job into a failure.
func TestBrokenReconciliationStillFinishesWithAnHonestLine(t *testing.T) {
	dir := t.TempDir()
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		switch n {
		case 1:
			stream(w, planChunk("m1", `{"todos":[{"content":"fix Reverse","status":"in_progress"}]}`))
		case 2:
			stream(w, textChunk("m1", "all tests pass"))
		default:
			stream(w, `{"error":{"message":"attempted to call tool 'repo_browser.print_tree' which was not in request.tools"}}`)
		}
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "fix it")

	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("a failed plan nudge ended the turn: %q", e.Text)
	}
	if _, ok := findEvent(evs, KindDone); !ok {
		t.Fatal("the turn never finished")
	}
	warned := false
	for _, e := range evs {
		if e.Kind == KindInfo && strings.Contains(e.Text, "plan not completed") {
			warned = true
		}
	}
	if !warned {
		t.Error("the abandoned plan was not reported")
	}
}
