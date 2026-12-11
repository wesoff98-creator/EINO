package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

type fakeGateway struct {
	mu       sync.Mutex
	requests []gateway.ChatRequest
	handle   func(n int, req gateway.ChatRequest, w http.ResponseWriter)
}

func newFake(t *testing.T, handle func(n int, req gateway.ChatRequest, w http.ResponseWriter)) (*fakeGateway, *httptest.Server) {
	t.Helper()
	f := &fakeGateway{handle: handle}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req gateway.ChatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.requests = append(f.requests, req)
		n := len(f.requests)
		f.mu.Unlock()
		f.handle(n, req, w)
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeGateway) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeGateway) lastMessages() []gateway.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		return nil
	}
	return f.requests[len(f.requests)-1].Messages
}

func stream(w http.ResponseWriter, chunks ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	fl, _ := w.(http.Flusher)
	for _, c := range chunks {
		fmt.Fprintf(w, "data: %s\n\n", c)
		if fl != nil {
			fl.Flush()
		}
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}

func textChunk(model, text string) string {
	b, _ := json.Marshal(text)
	return fmt.Sprintf(`{"model":%q,"choices":[{"delta":{"content":%s}}]}`, model, b)
}

func toolChunk(model, id, name, args string) string {
	a, _ := json.Marshal(args)
	return fmt.Sprintf(`{"model":%q,"choices":[{"delta":{"tool_calls":[{"index":0,"id":%q,"type":"function","function":{"name":%q,"arguments":%s}}]}}]}`,
		model, id, name, a)
}

func testCfg(url string, chain ...string) *config.Config {
	cfg := &config.Config{
		Providers: []config.Provider{
			{Name: "p1", BaseURL: url + "/v1", Model: "m1"},
			{Name: "p2", BaseURL: url + "/v1", Model: "m2"},
		},
		Routes:        map[string][]string{},
		MaxSteps:      6,
		ContextTokens: 32000,
	}
	for _, task := range []string{config.TaskChat, config.TaskSmallEdit, config.TaskLongReasoning, config.TaskToolHeavy} {
		cfg.Routes[task] = chain
	}
	return cfg
}

func runSession(t *testing.T, s *Session, prompt string) []Event {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go s.Run(ctx, prompt)
	var evs []Event
	for ev := range s.Events {
		evs = append(evs, ev)
		if ev.Kind == KindDone {
			return evs
		}
	}
	return evs
}

func findEvent(evs []Event, kind Kind) (Event, bool) {
	for _, e := range evs {
		if e.Kind == kind {
			return e, true
		}
	}
	return Event{}, false
}

func TestFitElidesToolOutputBeforeDroppingTurns(t *testing.T) {
	cfg := &config.Config{ContextTokens: 6000}
	s := New(cfg, gateway.NewPool(cfg), tools.New(), ".")
	big := strings.Repeat("x", 20000)
	s.Msgs = append(s.Msgs,
		gateway.Message{Role: "user", Content: "read the big file"},
		gateway.Message{Role: "assistant", ToolCalls: []gateway.ToolCall{{ID: "c1", Type: "function", Function: gateway.FunctionCall{Name: "read_file", Arguments: `{"path":"big.txt"}`}}}},
		gateway.Message{Role: "tool", ToolCallID: "c1", Name: "read_file", Content: big},
		gateway.Message{Role: "assistant", Content: "I read it."},
		gateway.Message{Role: "user", Content: "now the other one"},
		gateway.Message{Role: "assistant", ToolCalls: []gateway.ToolCall{{ID: "c2", Type: "function", Function: gateway.FunctionCall{Name: "read_file", Arguments: `{"path":"big2.txt"}`}}}},
		gateway.Message{Role: "tool", ToolCallID: "c2", Name: "read_file", Content: big},
		gateway.Message{Role: "user", Content: "finish up"},
	)
	before := len(s.Msgs)
	dropped, elided := s.fit()

	if elided == 0 {
		t.Fatal("no tool output was elided")
	}
	if dropped != 0 {
		t.Errorf("dropped %d messages; eliding should have been enough", dropped)
	}
	if len(s.Msgs) != before {
		t.Errorf("message count changed from %d to %d", before, len(s.Msgs))
	}
	if s.Msgs[0].Role != "system" {
		t.Error("system prompt lost")
	}
	if s.Msgs[len(s.Msgs)-1].Content != "finish up" {
		t.Error("the newest user message was lost")
	}
	for _, m := range s.Msgs {
		if m.Role == "tool" && !strings.Contains(m.Content, "elided") {
			t.Errorf("tool output not elided")
		}
	}
	if est := estimateTokens(s.Msgs); est > 3952 {
		t.Errorf("still %d tokens, budget is 3952", est)
	}
}

func TestFitDropsOldestTurnsAndKeepsToolPairsIntact(t *testing.T) {
	cfg := &config.Config{ContextTokens: 6000}
	s := New(cfg, gateway.NewPool(cfg), tools.New(), ".")
	for i := 0; i < 12; i++ {
		id := fmt.Sprintf("c%d", i)
		s.Msgs = append(s.Msgs,
			gateway.Message{Role: "user", Content: fmt.Sprintf("step %d %s", i, strings.Repeat("u", 200))},
			gateway.Message{Role: "assistant", ToolCalls: []gateway.ToolCall{{ID: id, Type: "function", Function: gateway.FunctionCall{Name: "read_file", Arguments: `{"path":"a.go"}`}}}},
			gateway.Message{Role: "tool", ToolCallID: id, Name: "read_file", Content: strings.Repeat("y", 500)},
			gateway.Message{Role: "assistant", Content: strings.Repeat("a", 800)},
		)
	}
	dropped, _ := s.fit()
	if dropped == 0 {
		t.Fatal("nothing was dropped, so the test proves nothing")
	}
	if s.Msgs[0].Role != "system" {
		t.Error("system prompt lost")
	}
	first := ""
	for _, m := range s.Msgs {
		if m.Role != "system" {
			first = m.Role
			break
		}
	}
	if first != "user" {
		t.Errorf("first non-system message is %q, want user", first)
	}
	open := map[string]bool{}
	for _, m := range s.Msgs {
		for _, tc := range m.ToolCalls {
			open[tc.ID] = true
		}
		if m.Role == "tool" && !open[m.ToolCallID] {
			t.Errorf("orphan tool result %q", m.ToolCallID)
		}
	}
	if est := estimateTokens(s.Msgs); est > 3952 {
		t.Errorf("still %d tokens, budget is 3952", est)
	}
}

func TestRunExecutesAToolAndFinishes(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("the secret is 42\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "call_1", "read_file", `{"path":"hello.txt"}`))
			return
		}
		stream(w, textChunk("m1", "done: 42"))
	})
	cfg := testCfg(srv.URL, "p1/auto", "p2/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "what is the secret?")

	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("turn failed: %s", e.Text)
	}
	if f.count() != 2 {
		t.Fatalf("requests = %d, want 2", f.count())
	}
	var toolResult string
	for _, m := range f.lastMessages() {
		if m.Role == "tool" && m.ToolCallID == "call_1" {
			toolResult = m.Content
		}
	}
	if !strings.Contains(toolResult, "the secret is 42") {
		t.Errorf("the tool result did not reach the model: %q", toolResult)
	}
	if e, ok := findEvent(evs, KindToolEnd); !ok || e.Status != "ok" {
		t.Errorf("tool end event = %+v", e)
	}
}

func TestRunTrimsAndRetriesWhenTheProviderSaysContextTooLong(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":{"message":"This model's maximum context length is 8192 tokens"}}`)
			return
		}
		stream(w, textChunk("m1", "fit now"))
	})
	cfg := testCfg(srv.URL, "p1/auto", "p2/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true
	s.Window = 8192

	evs := runSession(t, s, "a long task")
	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("turn failed instead of trimming: %s", e.Text)
	}
	if f.count() != 2 {
		t.Fatalf("requests = %d, want 2", f.count())
	}
	if s.Window >= 8192 {
		t.Errorf("window was not shrunk: %d", s.Window)
	}
	trimmed := false
	for _, e := range evs {
		if e.Kind == KindInfo && strings.Contains(e.Text, "context did not fit") {
			trimmed = true
		}
	}
	if !trimmed {
		t.Error("no trimming event was emitted")
	}
}

func TestRunSwitchesModelOnAQuotaWall(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if req.Model == "m1" {
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":{"message":"insufficient_quota: your credits are used up"}}`)
			return
		}
		stream(w, textChunk("m2", "answered by the second model"))
	})
	cfg := testCfg(srv.URL, "p1/auto", "p2/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "hello")
	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("turn failed: %s", e.Text)
	}
	found := false
	for _, e := range evs {
		if e.Kind == KindRoute && e.Route != nil && e.Route.Type == "switch" && e.Route.To == "p2/auto" {
			found = true
		}
	}
	if !found {
		t.Error("no switch to p2")
	}
	if f.count() != 2 {
		t.Errorf("requests = %d, want 2", f.count())
	}
	if e, ok := findEvent(evs, KindDone); !ok || e.Model != "p2/auto" {
		t.Errorf("done event = %+v", e)
	}
}

func TestRunReportsAToolFailureToTheModel(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "call_1", "read_file", `{"path":"missing.txt"}`))
			return
		}
		stream(w, textChunk("m1", "the file does not exist"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "read missing.txt")
	if _, ok := findEvent(evs, KindError); ok {
		t.Fatal("a failed tool must not end the turn")
	}
	if f.count() != 2 {
		t.Fatalf("requests = %d, want 2", f.count())
	}
	var toolResult string
	for _, m := range f.lastMessages() {
		if m.Role == "tool" {
			toolResult = m.Content
		}
	}
	if !strings.Contains(toolResult, "error") {
		t.Errorf("the model was not told the tool failed: %q", toolResult)
	}
}

func TestRunStopsAtMaxSteps(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		stream(w, toolChunk("m1", fmt.Sprintf("call_%d", n), "list_dir", `{"path":"."}`))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	cfg.MaxSteps = 3
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "loop forever")
	// Three working steps, then exactly one closing request with tools taken
	// away so the turn ends with an answer instead of a budget error.
	if f.count() != cfg.MaxSteps+1 {
		t.Errorf("requests = %d, want %d", f.count(), cfg.MaxSteps+1)
	}
	if _, ok := findEvent(evs, KindError); ok {
		t.Error("running out of steps is not an error any more; the turn ends with a summary")
	}
	if _, ok := findEvent(evs, KindDone); !ok {
		t.Error("the turn never finished")
	}
}

func TestFitWritesADigestOfWhatItDropped(t *testing.T) {
	cfg := &config.Config{ContextTokens: 6000}
	s := New(cfg, gateway.NewPool(cfg), tools.New(), ".")
	for i := 0; i < 12; i++ {
		id := fmt.Sprintf("c%d", i)
		s.Msgs = append(s.Msgs,
			gateway.Message{Role: "user", Content: fmt.Sprintf("step %d %s", i, strings.Repeat("u", 200))},
			gateway.Message{Role: "assistant", ToolCalls: []gateway.ToolCall{{ID: id, Type: "function", Function: gateway.FunctionCall{Name: "read_file", Arguments: `{"path":"internal/calc.go"}`}}}},
			gateway.Message{Role: "tool", ToolCallID: id, Name: "read_file", Content: "package calc\nfunc Add(a,b int) int { return a-b }\n"},
			gateway.Message{Role: "assistant", Content: strings.Repeat("a", 1200)},
		)
	}
	dropped, _ := s.fit()
	if dropped == 0 {
		t.Fatal("nothing was dropped")
	}
	if s.Msgs[0].Role != "system" || !strings.Contains(s.Msgs[0].Content, "terminal coding agent") {
		t.Fatal("the real system prompt is not first")
	}
	if s.Msgs[1].Role != "system" || !strings.Contains(s.Msgs[1].Content, digestPrefix) {
		t.Fatalf("no digest after the system prompt: %q", s.Msgs[1].Content)
	}
	d := s.Msgs[1].Content
	if !strings.Contains(d, "internal/calc.go") {
		t.Error("the digest does not say which file was read")
	}
	if !strings.Contains(d, "ran read_file") {
		t.Error("the digest does not say which tool ran")
	}
	if len(d) > digestCap+len(digestPrefix)+200 {
		t.Errorf("digest is %d bytes, over its cap", len(d))
	}
	if est := estimateTokens(s.Msgs); est > 3952 {
		t.Errorf("still %d tokens, budget is 3952", est)
	}

	before := 0
	for _, m := range s.Msgs {
		if strings.HasPrefix(m.Content, digestPrefix) {
			before++
		}
	}
	s.Msgs = append(s.Msgs,
		gateway.Message{Role: "user", Content: strings.Repeat("more ", 300)},
		gateway.Message{Role: "assistant", Content: strings.Repeat("b", 4000)},
	)
	s.fit()
	after := 0
	for _, m := range s.Msgs {
		if strings.HasPrefix(m.Content, digestPrefix) {
			after++
		}
	}
	if after != 1 || before != 1 {
		t.Errorf("digests = %d then %d, want exactly 1", before, after)
	}
}

func TestRunCancelsPromptly(t *testing.T) {
	dir := t.TempDir()
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: %s\n\n", textChunk("m1", "thinking"))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		time.Sleep(1200 * time.Millisecond)
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx, "a task that never ends")
	time.Sleep(80 * time.Millisecond)
	start := time.Now()
	cancel()

	var evs []Event
	deadline := time.After(3 * time.Second)
loop:
	for {
		select {
		case ev := <-s.Events:
			evs = append(evs, ev)
			if ev.Kind == KindDone {
				break loop
			}
		case <-deadline:
			t.Fatal("the loop did not stop within 3s of a cancel")
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v to stop after cancel", d)
	}
	if e, ok := findEvent(evs, KindError); ok {
		t.Errorf("a cancel must not be reported as an error: %s", e.Text)
	}
	cancelled := false
	for _, e := range evs {
		if e.Kind == KindInfo && strings.Contains(e.Text, "cancelled") {
			cancelled = true
		}
	}
	if !cancelled {
		t.Errorf("no cancellation notice was emitted; events: %+v", evs)
	}
}

func TestRunPublishesThePlanToTheInterface(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "call_1", "todo_write",
				`{"todos":[{"content":"find the bug","status":"in_progress"},{"content":"fix it","status":"pending"}]}`))
			return
		}
		stream(w, textChunk("m1", "working on it"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "fix the bug")
	ev, ok := findEvent(evs, KindTodo)
	if !ok {
		t.Fatal("no plan event was emitted")
	}
	if len(ev.Todos) != 2 || ev.Todos[0].Content != "find the bug" || ev.Todos[0].Status != "in_progress" {
		t.Errorf("plan event = %+v", ev.Todos)
	}
	if done, total := s.Todos.Counts(); done != 0 || total != 2 {
		t.Errorf("session plan = %d/%d", done, total)
	}
	// The plan is left unfinished on purpose here, so the turn spends its one
	// reconciliation nudge before it may finish.
	if f.count() != 3 {
		t.Errorf("requests = %d, want 3 (two steps plus the plan nudge)", f.count())
	}
}

func TestRunVerifiesItsOwnWorkAndFeedsTheFailureBack(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module demo\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	broken := "package demo\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "calc_test.go"), []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}

	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		switch n {
		case 1:
			body, _ := json.Marshal(map[string]any{"path": "calc.go", "content": "package demo\n\nfunc Add(a, b int) int { return a - b }\n"})
			stream(w, toolChunk("m1", "c1", "write_file", string(body)))
		case 2:
			stream(w, textChunk("m1", "done"))
		case 3:
			body, _ := json.Marshal(map[string]any{"edits": []any{
				map[string]any{"path": "calc.go", "old_string": "return a - b", "new_string": "return a + b"},
			}})
			stream(w, toolChunk("m1", "c2", "apply_patch", string(body)))
		default:
			stream(w, textChunk("m1", "fixed"))
		}
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "make the test pass")
	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("turn failed: %s", e.Text)
	}

	verifications, gotFailure, gotPass := 0, false, false
	for _, e := range evs {
		if e.Kind != KindInfo {
			continue
		}
		if strings.HasPrefix(e.Text, "verification") {
			verifications++
		}
		if strings.Contains(e.Text, "verification failed") {
			gotFailure = true
		}
		if strings.Contains(e.Text, "verification passed") {
			gotPass = true
		}
	}
	if verifications < 2 {
		t.Errorf("verifications = %d, want at least 2", verifications)
	}
	if !gotFailure || !gotPass {
		t.Errorf("failure seen = %v, pass seen = %v; want both", gotFailure, gotPass)
	}
	if f.count() < 4 {
		t.Errorf("requests = %d, the model was never shown the verification result", f.count())
	}
	b, err := os.ReadFile(filepath.Join(dir, "calc.go"))
	if err != nil || !strings.Contains(string(b), "a + b") {
		t.Errorf("calc.go was not fixed: %q", string(b))
	}
	if _, err := os.Stat(filepath.Join(dir, "calc_test.go")); err != nil {
		t.Errorf("the test file was not created: %v", err)
	}
}

func TestRunDoesNotVerifyWhenNothingChanged(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		stream(w, textChunk("m1", "just talking"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true
	evs := runSession(t, s, "hello")
	if f.count() != 1 {
		t.Errorf("requests = %d, want 1", f.count())
	}
	for _, e := range evs {
		if e.Kind == KindInfo && strings.HasPrefix(e.Text, "verification") {
			t.Error("a turn with no edits was verified")
		}
	}
}

func TestAgentsFileGoesIntoTheSystemPrompt(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("Always use tabs.\nRun make fmt before committing.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ContextTokens: 32000}
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	if s.Msgs[0].Role != "system" {
		t.Fatal("no system prompt")
	}
	if !strings.Contains(s.Msgs[0].Content, "Always use tabs") {
		t.Errorf("AGENTS.md was not loaded: %q", s.Msgs[0].Content)
	}
	if !strings.Contains(s.Msgs[0].Content, "AGENTS.md") {
		t.Error("the prompt does not say where the instructions came from")
	}

	bare := t.TempDir()
	s2 := New(cfg, gateway.NewPool(cfg), tools.New(), bare)
	if strings.Contains(s2.Msgs[0].Content, "Project instructions") {
		t.Error("a project with no AGENTS.md got instructions anyway")
	}
}

func TestSessionSavesAndResumes(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, toolChunk("m1", "c1", "todo_write", `{"todos":[{"content":"step one","status":"in_progress"}]}`))
			return
		}
		stream(w, textChunk("m1", "noted"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true
	runSession(t, s, "first turn")

	path := filepath.Join(t.TempDir(), "s1.json")
	if err := s.Save(path, "s1"); err != nil {
		t.Fatalf("Save: %v", err)
	}

	s2 := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	n, err := s2.Resume(path)
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if n == 0 {
		t.Fatal("nothing was resumed")
	}
	if len(s2.Msgs) != len(s.Msgs) {
		t.Errorf("resumed %d messages, want %d", len(s2.Msgs), len(s.Msgs))
	}
	if done, total := s2.Todos.Counts(); total != 1 || done != 0 {
		t.Errorf("todos not restored: %d/%d", done, total)
	}
	before := f.count()
	runSession(t, s2, "second turn")
	if f.count() <= before {
		t.Fatal("the second turn made no request")
	}
	found := false
	for _, m := range f.lastMessages() {
		if m.Role == "user" && m.Content == "first turn" {
			found = true
		}
	}
	if !found {
		t.Error("the resumed history did not reach the model")
	}
}
