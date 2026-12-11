package agent

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// A resumed session must put back the conversation the user had, not the
// instructions the agent wrote to itself. The nudges stay in the message list
// for the model; they are marked internal so the replay can skip them.
func TestResumedSessionDoesNotReplayInternalNudges(t *testing.T) {
	s := &Session{Todos: &tools.TodoList{}}
	s.Msgs = append(s.Msgs, gateway.Message{Role: "system", Content: "you are EINO"})
	s.Msgs = append(s.Msgs, gateway.Message{Role: "user", Content: "fix the failing test"})
	s.appendInternal(gateway.Message{Role: "user", Content: "There is no tool called \"repo.browser\". Use one of those, or answer without a tool."})
	s.Msgs = append(s.Msgs, gateway.Message{Role: "assistant", Content: "changed a - b to a + b"})
	s.appendInternal(gateway.Message{Role: "user", Content: "Automatic verification after your edits: `go test ./...` passed."})

	path := t.TempDir() + "/s.json"
	if err := s.Save(path, "s"); err != nil {
		t.Fatalf("save: %v", err)
	}

	back := &Session{Todos: &tools.TodoList{}}
	n, err := back.Resume(path)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if n != 4 {
		t.Fatalf("resume brought back %d messages, want 4 (the system prompt is replaced)", n)
	}
	// The model still gets every message, nudges included.
	if len(back.Msgs) != 4 {
		t.Fatalf("the model's conversation lost messages: %d", len(back.Msgs))
	}

	tr := back.Transcript()
	if len(tr) != 2 {
		t.Fatalf("replay has %d messages, want 2 (his prompt and the answer): %+v", len(tr), tr)
	}
	if tr[0].Role != "user" || tr[0].Content != "fix the failing test" {
		t.Errorf("first replayed message is %q (%s), want his prompt", tr[0].Content, tr[0].Role)
	}
	if tr[1].Role != "assistant" {
		t.Errorf("second replayed message is %s, want the answer", tr[1].Role)
	}
	for _, m := range tr {
		if strings.Contains(m.Content, "Use one of those") || strings.Contains(m.Content, "Automatic verification") {
			t.Errorf("a nudge reached the replay: %q", m.Content)
		}
	}
}

// A passed verification used to be followed by another request, and the model
// answered it with a second copy of the paragraph it had just written. The
// turn now ends on the verdict: one answer on screen, one round trip less.
func TestPassedVerificationEndsTheTurnInsteadOfAskingAgain(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			// A real edit, so the session is dirty and verification runs.
			stream(w, toolChunk("m1", "c1", "write_file", `{"path":"calc.go","content":"package live\n"}`))
			return
		}
		stream(w, textChunk("m1", "changed a - b to a + b; tests pass."))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	cfg.VerifyCommand = "true"
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "fix the failing test")

	// One request for the edit, one for the answer, and nothing after the
	// tests passed: the third request was what produced the second paragraph.
	if f.count() != 2 {
		t.Fatalf("%d requests: the model was asked to repeat itself after the tests passed", f.count())
	}
	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("the turn ended on an error: %q", e.Text)
	}
	verdict := false
	for _, e := range evs {
		if e.Kind == KindInfo && strings.Contains(e.Text, "verification passed") {
			verdict = true
		}
	}
	if !verdict {
		t.Error("the passing verification was never reported to the person watching")
	}
	if _, ok := findEvent(evs, KindDone); !ok {
		t.Error("the turn did not finish after the tests passed")
	}
}

// The context window drops whole turns when it is full. The mark that keeps a
// nudge out of the replay used to be an index, so a drop moved it onto some
// other message: the nudge came back on screen and a real message vanished.
// This is the case that got through the first time.
func TestInternalMarkStaysWithItsMessageWhenTheContextDropsTurns(t *testing.T) {
	s := &Session{Todos: &tools.TodoList{}}
	s.add(gateway.Message{Role: "system", Content: "sys"})
	big := strings.Repeat("x", 4000)
	for i := 0; i < 6; i++ {
		s.add(gateway.Message{Role: "user", Content: fmt.Sprintf("task %d %s", i, big)})
		s.add(gateway.Message{Role: "assistant", Content: "working"})
		s.add(gateway.Message{Role: "tool", Content: big})
	}
	s.appendInternal(gateway.Message{Role: "user", Content: "the nudge"})
	s.Window = 6000
	if dropped, _ := s.fit(); dropped == 0 {
		t.Fatal("nothing was dropped, so this test proves nothing")
	}

	found := 0
	for i, m := range s.Msgs {
		if strings.Contains(m.Content, "the nudge") {
			found++
			if !s.IsInternal(i) {
				t.Errorf("the nudge lost its mark when the context dropped turns")
			}
			continue
		}
		if s.IsInternal(i) {
			t.Errorf("message %d (%s) is marked internal, but it is not the nudge: %q", i, m.Role, firstRunes(m.Content, 40))
		}
	}
	if found != 1 {
		t.Fatalf("the nudge is in the conversation %d times, want 1", found)
	}
	for _, m := range s.Transcript() {
		if strings.Contains(m.Content, "the nudge") {
			t.Error("the nudge reached the replay after the context was trimmed")
		}
	}
}

func firstRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
