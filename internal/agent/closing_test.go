package agent

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// A real run finished its work and then died on the step budget with
// "stopped after 12 steps without finishing" - true of the budget, useless
// about the project. The turn must end with an answer, asked for with tools
// withdrawn so it cannot spend the summary on another tool call.
func TestStepLimitEndsWithAClosingSummary(t *testing.T) {
	dir := t.TempDir()
	var lastTools int
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		lastTools = len(req.Tools)
		if len(req.Tools) == 0 {
			stream(w, textChunk("m1", "I fixed Reverse and the tests pass."))
			return
		}
		stream(w, toolChunk("m1", "c1", "read_file", `{"path":"x.go"}`))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	cfg.MaxSteps = 2
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "keep reading forever")

	if lastTools != 0 {
		t.Errorf("the closing request still offered %d tools", lastTools)
	}
	text := ""
	for _, e := range evs {
		if e.Kind == KindText {
			text += e.Text
		}
	}
	if !strings.Contains(text, "I fixed Reverse") {
		t.Errorf("the turn ended without an answer: %q", text)
	}
}
