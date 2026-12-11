package agent

import (
	"context"
	"encoding/json"
	"io"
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

// captureStderr runs fn with os.Stderr redirected and returns what was written.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	os.Stderr = old
	w.Close()
	return <-done
}

// exitSession builds a security session over a local page, with a stand-in
// model whose script decides how the turn ends.
func exitSession(t *testing.T, script func(n int, w http.ResponseWriter)) *Session {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &sec.Scope{
		Engagement: "exits", AuthorizedBy: "Ahmed",
		StartsAt:   now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:     now.Add(time.Hour).Format(time.RFC3339),
		Targets:    []string{"127.0.0.1"},
		Techniques: []string{sec.TechWeb}, Confirmed: true, ConfirmedBy: "Ahmed",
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
	t.Cleanup(func() { eng.Close() })
	store, err := sec.OpenStore(sec.FindingsPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) { script(n, w) })
	cfg := testCfg(srv.URL, "p1/m1")
	cfg.MaxSteps = 3
	reg := tools.WithSecurity(tools.New(), &tools.SecHooks{Eng: eng, Store: store, Runner: &sec.Runner{}})
	sess := New(cfg, gateway.NewPool(cfg), reg, dir)
	sess.AttachSecurity(eng)
	plan := &sec.Plan{Engagement: "exits", Approved: true, Auto: true, Steps: []sec.PlanStep{
		{ID: 1, Tool: "sec_params", Target: "127.0.0.1", Technique: sec.TechWeb},
		{ID: 2, Tool: "sec_proof", Target: "127.0.0.1", Technique: sec.TechWeb},
		{ID: 3, Tool: "sec_proof", Target: "127.0.0.1", Technique: sec.TechWeb},
	}}
	if err := sess.SetPlan(plan); err != nil {
		t.Fatalf("installing the plan: %v", err)
	}
	sess.Policy = tools.NewPolicy(tools.ModeAsk)
	return sess
}

// An exit that ends a security turn without saying why is what cost three runs
// and then a whole sweep. Every exit writes a PLAYBOOK line, and this walks the
// ones a stand-in model can reach.
func TestEveryExitWritesAPlaybookLine(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><a href="/search?q=hello">search</a></body></html>`))
	}))
	defer site.Close()

	t.Run("the model answers and stops", func(t *testing.T) {
		sess := exitSession(t, func(n int, w http.ResponseWriter) { stream(w, textChunk("m1", "nothing to do")) })
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out := captureStderr(t, func() { sess.Run(ctx, "look at "+site.URL+"/") })
		if !strings.Contains(out, "PLAYBOOK exit=") {
			t.Fatalf("no exit line was written; stderr was:\n%s", out)
		}
	})

	t.Run("the turn is cancelled", func(t *testing.T) {
		sess := exitSession(t, func(n int, w http.ResponseWriter) { stream(w, textChunk("m1", "x")) })
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		out := captureStderr(t, func() { sess.Run(ctx, "look at "+site.URL+"/") })
		if !strings.Contains(out, "PLAYBOOK exit=") {
			t.Fatalf("a cancelled turn exited without a line; stderr was:\n%s", out)
		}
	})
}

// The same, for a turn that reaches the step limit with a proof owed: it must
// say so, and it must not end silently.
func TestTheStepLimitExitSaysWhy(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><a href="/search?q=hello">search</a></body></html>`))
	}))
	defer site.Close()
	sess := exitSession(t, func(n int, w http.ResponseWriter) {
		stream(w, toolChunk("m1", "c1", "sec_params", `{"url":"`+site.URL+`/?q=1"}`))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out := captureStderr(t, func() { sess.Run(ctx, "map "+site.URL+"/") })
	if !strings.Contains(out, "PLAYBOOK exit=") {
		t.Fatalf("the step limit exited without a line; stderr was:\n%s", out)
	}
}

// A model that produces nothing at all leaves no discovery, so the layer reads
// the page itself and proves it. The finding must say the layer made the call,
// and the log must say the layer read the page.
func TestTheLayerDiscoversWhenTheModelProducesNothing(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>results for ` + r.URL.Query().Get("q") + `</body></html>`))
	}))
	defer site.Close()

	sess := exitSession(t, func(n int, w http.ResponseWriter) {
		http.Error(w, `{"error":{"message":"provider down"}}`, 500)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out := captureStderr(t, func() { sess.Run(ctx, "test "+site.URL+"/?q=1") })

	if !strings.Contains(out, "PLAYBOOK exit=") {
		t.Fatalf("no exit line:\n%s", out)
	}
	fs, err := sess.Sec.Store.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) == 0 {
		t.Fatalf("the layer found nothing; stderr was:\n%s", out)
	}
	if fs[0].Origin != sec.OriginLayer {
		t.Fatalf("the finding must say the layer made the call, origin = %q", fs[0].Origin)
	}
	recs, err := sec.ReadRecords(sec.AuditPathFor(sess.Sec.Dir))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range recs {
		if r.Kind == sec.KindDiscover && r.Tool == "sec_layer" {
			found = true
		}
	}
	if !found {
		t.Fatal("the layer's discovery was not recorded under its own tool name")
	}
}

// A page the model read and then walked away from used to end with nobody
// proving it: the guard refused a glued-together target, the model answered with
// a paragraph, and the turn finished with params=[] and done=false. That is the
// page that scored "not tested" in the sweep. The layer has to take it.
func TestTheLayerProvesAPageTheModelReadAndAbandoned(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body>results for ` + r.URL.Query().Get("q") + `</body></html>`))
	}))
	defer site.Close()

	sess := exitSession(t, func(n int, w http.ResponseWriter) {
		if n == 0 {
			// A target with a space in it: exactly what the model built in the
			// sweep, and exactly what the guard refuses.
			stream(w, toolChunk("m1", "c1", "sec_params", `{"url":"`+site.URL+`/?q=1, path:q:1"}`))
			return
		}
		stream(w, textChunk("m1", "nothing to do"))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out := captureStderr(t, func() { sess.Run(ctx, "test "+site.URL+"/?q=1") })

	if strings.Contains(out, "turns=0 done=false params=[]") {
		t.Fatalf("the turn ended with the page abandoned and nobody taking it:\n%s", out)
	}
	recs, err := sec.ReadRecords(sec.AuditPathFor(sess.Sec.Dir))
	if err != nil {
		t.Fatal(err)
	}
	var layerRead, layerProof bool
	for _, r := range recs {
		if r.Kind == sec.KindDiscover && r.Tool == "sec_layer" {
			layerRead = true
		}
		if r.Kind == sec.KindRun && r.Tool == "sec_proof" {
			layerProof = true
		}
	}
	if !layerRead {
		t.Fatalf("the layer did not read the abandoned page; stderr was:\n%s", out)
	}
	if !layerProof {
		t.Fatalf("the layer read the page and proved nothing; stderr was:\n%s", out)
	}
}

// A model that tries one class, confirms nothing and declares the plan finished
// used to end the page there: the row was scored not-tested although the page
// had been read. The layer now runs the declared classes the plan left untried,
// and never re-runs the one the model already answered.
func TestCoverageCompletionRunsTheClassesThePlanLeftUntried(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><body><form action="/search"><input name="q" value="` +
			r.URL.Query().Get("q") + `"></form></body></html>`))
	}))
	defer site.Close()

	// newFake counts requests from 1, not 0: a script keyed on case 0 never
	// fires and the first turn gets whatever the default is.
	sess := exitSession(t, func(n int, w http.ResponseWriter) {
		switch n {
		case 1:
			stream(w, toolChunk("m1", "c1", "sec_params", `{"url":"`+site.URL+`/?q=1"}`))
		case 2:
			stream(w, toolChunk("m1", "c2", "sec_proof", `{"class":"proof.cmdi","param":"q","url":"`+site.URL+`/?q=1","why":"proving q because the form posts it into the command"}`))
		default:
			stream(w, textChunk("m1", "done"))
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out := captureStderr(t, func() { sess.Run(ctx, "test "+site.URL+"/?q=1") })

	// The "the plan finished without trying ..." line is an event, and this
	// harness only captures stderr, so the assertion is on the records the run
	// left: the classes that ran are the evidence, not the sentence.
	_ = out
	recs, err := sec.ReadRecords(sec.AuditPathFor(sess.Sec.Dir))
	if err != nil {
		t.Fatal(err)
	}
	tried := map[string]int{}
	for _, r := range recs {
		if r.Kind == sec.KindRun && r.Tool == "sec_proof" && r.Class != "" {
			tried[r.Class]++
		}
	}
	if tried["proof.cmdi"] != 1 {
		t.Fatalf("the class the model already answered ran %d time(s), want 1: %v", tried["proof.cmdi"], tried)
	}
	var others int
	for class, n := range tried {
		if class != "proof.cmdi" && n > 0 {
			others++
		}
	}
	if others < 2 {
		t.Fatalf("coverage completion ran %d other class(es), want the declared order: %v", others, tried)
	}
}
