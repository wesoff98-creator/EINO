package agent

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// The sequence that broke a real run: the model emits a tool call and its stream
// ends immediately, then the tool runs. The stream ending is not the turn
// ending: a tool call from that turn has to finish and its result has to reach
// the model before anything is cancelled.
func TestAToolCallFromAFinishedStreamStillCompletes(t *testing.T) {
	var toolDone bool
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "slow_tool", `{}`))
			return
		}
		for _, m := range req.Messages {
			if m.Role == "tool" && m.Content == "slept five seconds and returned" {
				toolDone = true
			}
		}
		stream(w, textChunk("m1", "done"))
	})
	cfg := testCfg(srv.URL, "p1/m1")
	cfg.MaxSteps = 4
	reg := tools.New()
	reg.Register(&tools.Tool{
		Name:        "slow_tool",
		Description: "sleeps five seconds",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(ctx context.Context, args map[string]any, tc *tools.Ctx) (tools.Result, error) {
			select {
			case <-time.After(5 * time.Second):
				return tools.Result{Output: "slept five seconds and returned"}, nil
			case <-ctx.Done():
				return tools.Result{}, ctx.Err()
			}
		},
	})
	sess := New(cfg, gateway.NewPool(cfg), reg, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go sess.Run(ctx, "use the slow tool")

	for ev := range sess.Events {
		if ev.Kind == KindToolEnd && ev.Status != "ok" {
			t.Fatalf("the tool call from a finished stream ended %s after %s: %s", ev.Status, ev.Elapsed, ev.Output)
		}
		if ev.Kind == KindDone {
			break
		}
	}
	if !toolDone {
		t.Fatal("the tool finished but its result never reached the model")
	}
}
