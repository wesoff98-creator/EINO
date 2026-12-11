package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// The security profile is a model loop, not a fixed pipeline: the model is
// handed each tool's real output and chooses the next call from what it read.
// This test pins that path end to end. The model here is a stand-in, because no
// provider key belongs in a test, but nothing else is: the guard, the tools,
// the page, the discovery and the HTTP traffic are real, and the second call is
// built out of the text the first tool returned. If the loop ever stops feeding
// results back, the stand-in has nothing to read and the run ends early.
func TestSecurityLoopHandsTheToolOutputBackAndTheNextCallUsesIt(t *testing.T) {
	// A page with one link parameter, served on 127.0.0.1 so a local scope can
	// name it.
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			w.Write([]byte(`<html><body><a href="/search?q=hello">search</a></body></html>`))
		case "/search":
			w.Write([]byte(`<html><body>results for ` + r.URL.Query().Get("q") + `</body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &sec.Scope{
		Engagement:   "loop",
		AuthorizedBy: "Ahmed",
		StartsAt:     now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:       now.Add(time.Hour).Format(time.RFC3339),
		Targets:      []string{"127.0.0.1"},
		Techniques:   []string{sec.TechRecon, sec.TechEnum, sec.TechWeb},
		Confirmed:    true,
		ConfirmedBy:  "Ahmed",
	}
	sc.Authorization = &sec.Authorization{AuthorizedBy: "Ahmed", Method: "typed", SignedAt: now.Format(time.RFC3339), MaxAgeDays: 90}
	sc.Authorization.ScopeSHA256 = sec.ScopeHash(sc)
	if err := sec.SignScope(dir, sc); err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(sc, "", "  ")
	if err := os.WriteFile(sec.ScopePathFor(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := sec.OpenEng(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	store, err := sec.OpenStore(sec.FindingsPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}

	// What the stand-in read from the first tool's result, captured so the
	// assertions can show the next call was built from it rather than guessed.
	var seenParams string
	var secondCallArgs map[string]any

	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		switch n {
		case 1:
			stream(w, toolChunk("m1", "c1", "sec_params", `{"url":"`+site.URL+`/"}`))
		case 2:
			// Read the tool result the loop handed back.
			for _, m := range req.Messages {
				if m.Role == "tool" || strings.Contains(m.Content, "parameter") {
					seenParams += m.Content
				}
			}
			if !strings.Contains(seenParams, "q") {
				// Nothing to read means the loop did not feed it back.
				stream(w, textChunk("m1", "no parameter was reported, so there is nothing to test"))
				return
			}
			args := `{"url":"` + site.URL + `/search","class":"proof.echo","param":"q","value":"hello"}`
			secondCallArgs = map[string]any{"url": site.URL + "/search", "class": "proof.echo", "param": "q"}
			stream(w, toolChunk("m1", "c2", "sec_proof", args))
		default:
			stream(w, textChunk("m1", "done"))
		}
	})

	cfg := testCfg(srv.URL, "p1/m1")
	reg := tools.WithSecurity(tools.New(), &tools.SecHooks{Eng: eng, Store: store, Runner: &sec.Runner{}})
	sess := New(cfg, gateway.NewPool(cfg), reg, dir)
	sess.AttachSecurity(eng)
	// The plan is the authorization for each step. Approved and auto, so the
	// stand-in does not have to answer approval prompts: the gate itself, the
	// guard check and the tools all still run.
	plan := &sec.Plan{Engagement: "loop", Approved: true, Auto: true, Steps: []sec.PlanStep{
		{ID: 1, Tool: "sec_params", Target: "127.0.0.1", Technique: sec.TechWeb, Why: "find injectable input"},
		{ID: 2, Tool: "sec_proof", Target: "127.0.0.1", Technique: sec.TechWeb, ProofClass: "proof.echo", Why: "test the parameter"},
	}}
	if err := sess.SetPlan(plan); err != nil {
		t.Fatalf("installing the plan: %v", err)
	}
	sess.Policy = tools.NewPolicy(tools.ModeAsk)
	sess.Auto = false

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go sess.Run(ctx, "find anything injectable on "+site.URL+"/ and test it")

	var out strings.Builder
	for ev := range sess.Events {
		if ev.Kind == KindText {
			out.WriteString(ev.Text)
		}
		if ev.Kind == KindToolEnd {
			t.Logf("tool %s -> %s: %q", ev.Name, ev.Status, ev.Output)
		}
		if ev.Kind == KindDone {
			break
		}
	}

	if f.count() < 3 {
		t.Fatalf("the loop made %d model request(s); it stopped before the second decision", f.count())
	}
	if secondCallArgs == nil {
		t.Fatalf("the stand-in never saw a discovered parameter, so the tool output never reached it. text=%q", out.String())
	}
	// The parameter the second call names is the one the real tool found.
	if !strings.Contains(seenParams, "q") {
		t.Fatalf("the tool result the model read does not name the parameter: %q", seenParams)
	}
	// And the second request carries the first tool's result as a tool message.
	last := f.lastMessages()
	found := false
	for _, m := range last {
		if m.Role == "tool" && strings.Contains(m.Content, "q") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the second model request has no tool message carrying the discovery result")
	}
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// A headless security run has nobody to ask, and the coding advice ("start with
// --yes") names a flag the security profile refuses. The refusal has to point at
// something that can actually approve a step.
func TestHeadlessSecurityApprovalRefusalDoesNotPointAtYes(t *testing.T) {
	cfg := testCfg("http://127.0.0.1:1", "p1/m1")
	sess := New(cfg, nil, tools.New(), t.TempDir())
	sess.Policy = tools.NewPolicy(tools.ModeAsk)
	sess.AttachSecurity(&sec.Eng{})
	why := sess.approvalRefusalReason("sec_plan")
	if strings.Contains(why, "--yes") && !strings.Contains(why, "--yes cannot") {
		t.Fatalf("the security refusal tells the reader to start with --yes: %q", why)
	}
	if !strings.Contains(why, "--plan") {
		t.Fatalf("the refusal does not name the one thing that can pre-approve a step: %q", why)
	}
}
