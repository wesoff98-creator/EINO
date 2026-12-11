package agent

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// A security engagement must send the security prompt, not the coding prompt
// with the security one added on top. The base prompt tells the model it is a
// coding agent with todo_write, apply_patch and run_tests; a model told that
// inside an engagement decides the task is finished and stops, which is the
// failure the 7B showed. This test reads the messages the session would send.
func TestSecurityProfileReplacesTheCodingPrompt(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &sec.Scope{
		Engagement: "prompt", AuthorizedBy: "Ahmed",
		StartsAt:   now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:     now.Add(time.Hour).Format(time.RFC3339),
		Targets:    []string{"127.0.0.1"},
		Techniques: []string{sec.TechWeb}, Confirmed: true, ConfirmedBy: "Ahmed",
	}
	sc.Authorization = &sec.Authorization{AuthorizedBy: "Ahmed", Method: "typed",
		SignedAt: now.Format(time.RFC3339), MaxAgeDays: 90}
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

	cfg := &config.Config{}
	cfg.MaxSteps = 3
	sess := New(cfg, gateway.NewPool(cfg), tools.New(), dir)

	before := sess.Msgs[0].Content
	if !strings.Contains(before, "todo_write") || !strings.Contains(before, "apply_patch") {
		t.Fatalf("the base prompt is not the coding prompt this test is about:\n%s", before)
	}

	sess.AttachSecurity(eng)

	after := sess.Msgs[0].Content
	if strings.Contains(after, "todo_write") || strings.Contains(after, "apply_patch") || strings.Contains(after, "run_tests") {
		t.Fatalf("the coding rules survived into a security engagement:\n%s", after)
	}
	if !strings.Contains(after, "SECURITY PROFILE") || !strings.Contains(after, "authorized engagement") {
		t.Fatalf("the security prompt is not what the model gets:\n%s", after)
	}
	if want := sec.SystemPrompt(eng.Guard); after != want {
		t.Fatalf("the system message is not the security prompt verbatim")
	}
	for i, m := range sess.Msgs {
		if m.Role == "system" && i > 0 {
			t.Fatalf("a second system message is in the request at %d", i)
		}
	}
}
