package agent

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// A tool that takes longer than half a minute, inside the loop, with nothing
// cancelling the turn: it must finish. This is the control for the report that a
// security tool inside the loop dies with "context canceled" after about 38s.
func TestASlowToolInsideTheLoopIsNotCancelledByTheLoop(t *testing.T) {
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "slow_tool", `{}`))
			return
		}
		stream(w, textChunk("m1", "done"))
	})
	cfg := testCfg(srv.URL, "p1/m1")
	cfg.MaxSteps = 4
	reg := tools.New()
	reg.Register(&tools.Tool{
		Name:        "slow_tool",
		Description: "sleeps longer than the reported 38 second cancel",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(ctx context.Context, args map[string]any, tc *tools.Ctx) (tools.Result, error) {
			select {
			case <-time.After(42 * time.Second):
				return tools.Result{Output: "finished after 42s"}, nil
			case <-ctx.Done():
				return tools.Result{}, ctx.Err()
			}
		},
	})
	sess := New(cfg, gateway.NewPool(cfg), reg, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go sess.Run(ctx, "use the slow tool")
	for ev := range sess.Events {
		if ev.Kind == KindToolEnd {
			if ev.Status != "ok" {
				t.Fatalf("a slow tool inside the loop ended %s after %s: %s", ev.Status, ev.Elapsed, ev.Output)
			}
			t.Logf("slow tool finished in %s", ev.Elapsed)
		}
		if ev.Kind == KindDone {
			return
		}
	}
}
