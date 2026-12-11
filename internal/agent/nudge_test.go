package agent

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// A real model called a tool that was never offered ("print_tree"). Groq
// reported it as a 200 carrying an error, and that used to end the turn. The
// agent must correct the model and keep going.
func TestUnknownToolCallIsCorrectedInsteadOfEndingTheTurn(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, `{"error":{"message":"Tool call validation failed: attempted to call tool 'print_tree' which was not in request.tools"}}`)
			return
		}
		stream(w, textChunk("m1", "no tree tool here; here is the answer"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "show me the tree")

	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("the turn ended on a wrong tool name: %q", e.Text)
	}
	mentioned := false
	for _, e := range evs {
		if e.Kind == KindInfo && strings.Contains(e.Text, "print_tree") {
			mentioned = true
		}
	}
	if !mentioned {
		t.Error("nothing told the operator the model invented a tool")
	}
	if f.count() < 2 {
		t.Fatalf("the model was never given a second chance: %d requests", f.count())
	}
	msgs := f.lastMessages()
	last := msgs[len(msgs)-1]
	if last.Role != "user" || !strings.Contains(last.Content, "There is no tool called") {
		t.Errorf("the correction was not sent back to the model: %+v", last)
	}
	if !strings.Contains(last.Content, "read_file") {
		t.Errorf("the correction did not list the real tools: %q", last.Content)
	}
}

// Two corrections are allowed, then the turn ends with a diagnosis rather than
// looping forever against a model that keeps inventing tools.
func TestUnknownToolNudgesAreBounded(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		stream(w, fmt.Sprintf(`{"error":{"message":"attempted to call tool 'ghost%d' which was not in request.tools"}}`, n))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "do something")

	// The turn now ends with a diagnosis in the log and a closing answer made
	// without tools, rather than a provider error.
	sawDiagnosis := false
	for _, e := range evs {
		if e.Kind == KindInfo && strings.Contains(e.Text, "which does not exist") {
			sawDiagnosis = true
		}
	}
	if !sawDiagnosis {
		t.Error("the invented tool was never reported")
	}
	if _, ok := findEvent(evs, KindDone); !ok {
		t.Error("the turn never finished")
	}
	if f.count() > 4 {
		t.Errorf("corrections were not bounded: %d requests", f.count())
	}
}

// A real provider validated the model's tool arguments and refused the call
// before it ran (search without its required "pattern"). That is a retryable
// mistake, not a dead turn.
func TestBadToolArgumentsAreCorrectedInsteadOfEndingTheTurn(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, `{"error":{"message":"Tool call validation failed: parameters for tool search did not match schema: errors: [missing properties: 'pattern']"}}`)
			return
		}
		stream(w, textChunk("m1", "retried with a pattern"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "find the thing")

	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("a schema rejection ended the turn: %q", e.Text)
	}
	msgs := f.lastMessages()
	last := msgs[len(msgs)-1]
	if last.Role != "user" || !strings.Contains(last.Content, "never ran") {
		t.Errorf("the schema rejection was not sent back to the model: %+v", last)
	}
	if !strings.Contains(last.Content, "pattern") {
		t.Errorf("the correction lost the provider's reason: %q", last.Content)
	}
}

func TestDiagnoseNamesAToolCallRejection(t *testing.T) {
	err := gateway.NewAPIErrorForTest(200, `{"error":{"message":"Tool call validation failed: parameters for tool search did not match schema: errors: [missing properties: 'pattern']"}}`)
	got := Diagnose(err, "groq/openai/gpt-oss-120b", nil)
	for _, w := range []string{"tool-call", "schema", "Fix:"} {
		if !strings.Contains(got, w) {
			t.Errorf("%q does not mention %q", got, w)
		}
	}
}

// Free models invent namespaced tool names ("repo_browser.list_dir"). The
// correction must say the names are flat and name the tool that was meant.
func TestNamespacedToolNameIsCorrectedWithTheRealOne(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, `{"error":{"message":"attempted to call tool 'repo_browser.list_dir' which was not in request.tools"}}`)
			return
		}
		stream(w, textChunk("m1", "used the real one"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	runSession(t, s, "look at the repo")

	msgs := f.lastMessages()
	last := msgs[len(msgs)-1]
	if !strings.Contains(last.Content, "no namespace") || !strings.Contains(last.Content, `"list_dir"`) {
		t.Errorf("the correction did not explain namespaces: %q", last.Content)
	}
}

// A model that cannot stop inventing tools still owes an answer. The turn ends
// with what it knows, not with a provider error.
func TestEndlessInventedToolsStillEndWithAnAnswer(t *testing.T) {
	dir := t.TempDir()
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if len(req.Tools) == 0 {
			stream(w, textChunk("m1", "I could not inspect the project, but the tests fail on Unicode."))
			return
		}
		stream(w, `{"error":{"message":"attempted to call tool 'repo_browser.print_tree' which was not in request.tools"}}`)
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "find the bug")

	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("the turn ended on a provider error: %q", e.Text)
	}
	text := ""
	for _, e := range evs {
		if e.Kind == KindText {
			text += e.Text
		}
	}
	if !strings.Contains(text, "could not inspect") {
		t.Errorf("no closing answer was produced: %q", text)
	}
}

// Groq reports malformed tool-call JSON as its own message. It is the same
// class of mistake as a schema rejection and must be corrected, not fatal.
func TestUnparseableToolArgumentsAreCorrected(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			stream(w, `{"error":{"message":"Failed to parse tool call arguments as JSON"}}`)
			return
		}
		stream(w, textChunk("m1", "tried again"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "do it")

	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("malformed arguments ended the turn: %q", e.Text)
	}
	if f.count() < 2 {
		t.Fatal("the model was not given another chance")
	}
	msgs := f.lastMessages()
	if last := msgs[len(msgs)-1]; !strings.Contains(last.Content, "never ran") {
		t.Errorf("the correction was not sent: %q", last.Content)
	}
}
