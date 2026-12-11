package tui

import (
	"os"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/agent"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// A security step is a three-way question, and the third key has to be visible
// at his 52-column terminal: an answer nobody can see is not an option.
func TestSecurityStepApprovalAt52Columns(t *testing.T) {
	cfg := config.Default()
	pool := gateway.NewPool(cfg)
	sess := agent.New(cfg, pool, tools.New(), ".")
	m := New(cfg, pool, sess, ".", "0.1.0")
	m.splash = false
	m.width, m.height, m.provider = 52, 30, "groq"

	pending := &block{
		kind:       bDiff,
		id:         "call-1",
		name:       "nmap",
		arg:        "step 1: nmap 10.0.0.5",
		status:     "waiting",
		approvalID: "call-1",
		choices:    true,
		text: "tool:      nmap\n" +
			"target:    10.0.0.5\n" +
			"technique: enum\n" +
			"ports:     80,443\n" +
			"why:       service versions on the staging host\n\n" +
			"2 of 3 steps remain.",
	}
	m.blocks = []*block{pending}
	m.pending = pending

	out := m.View()
	plain := ansiRE.ReplaceAllString(out, "")

	for _, line := range strings.Split(plain, "\n") {
		if strings.HasPrefix(line, "╭") && !strings.HasSuffix(strings.TrimRight(line, " "), "╮") {
			t.Errorf("a box top lost its right corner: %q", line)
		}
		if len([]rune(line)) > 51 {
			t.Errorf("line is %d columns wide, wider than 51: %q", len([]rune(line)), line)
		}
	}
	// The hints name the keys that actually answer a security question, in the
	// one dim line the reference screenshots show.
	for _, want := range []string{"Esc", "this", "rest", "stop"} {
		if !strings.Contains(plain, want) {
			t.Errorf("the hints line never offers %q:\n%s", want, plain)
		}
	}
	if strings.Contains(plain, "apply") || strings.Contains(plain, "reject") {
		t.Errorf("the file-change wording leaked into a security question:\n%s", plain)
	}
	if err := os.WriteFile("/tmp/tui-sec-approval.txt", []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A plan question is a yes/no: it must not offer "the rest", because the plan
// is the whole thing.
func TestPlanApprovalOffersTwoAnswers(t *testing.T) {
	cfg := config.Default()
	pool := gateway.NewPool(cfg)
	sess := agent.New(cfg, pool, tools.New(), ".")
	m := New(cfg, pool, sess, ".", "0.1.0")
	m.splash = false
	m.width, m.height, m.provider = 52, 30, "groq"
	pending := &block{
		kind: bDiff, id: "call-2", name: "sec_plan", arg: "plan: 3 steps",
		status: "waiting", approvalID: "call-2",
		text: "plan for staging: 3 steps\n  [ ] 1. nmap 10.0.0.5 (enum ports 80,443)\n  [ ] 2. httpx https://10.0.0.5 (web)",
	}
	m.blocks = []*block{pending}
	m.pending = pending
	plain := ansiRE.ReplaceAllString(m.View(), "")
	if !strings.Contains(plain, "apply") {
		t.Errorf("a plan question lost its apply key:\n%s", plain)
	}
	if strings.Contains(plain, "the rest too") {
		t.Errorf("a plan question must not offer \"the rest\":\n%s", plain)
	}
}

// A refused tool must look failed, not absent. The approval block used to stay
// behind after the answer, spinning forever with no result, so the screen
// showed a step that appeared to run and produce nothing.
func TestRefusedStepLooksFailedNotAbsent(t *testing.T) {
	cfg := config.Default()
	pool := gateway.NewPool(cfg)
	sess := agent.New(cfg, pool, tools.New(), ".")
	m := New(cfg, pool, sess, ".", "0.1.0")
	m.splash = false
	m.width, m.height, m.provider = 100, 34, "groq"

	call := "call-1"
	m.handleEvent(agent.Event{Kind: agent.KindApproval, ID: call, Name: "nmap_scan",
		Approval: &agent.ApprovalReq{ID: call, Tool: "nmap_scan", Title: "step 1: nmap_scan 10.0.0.5", Kind: tools.KindApprovalStep, Choices: true}})
	m.handleEvent(agent.Event{Kind: agent.KindToolStart, ID: call, Name: "nmap_scan", Arg: `{"target":"10.0.0.5"}`})
	m.handleEvent(agent.Event{Kind: agent.KindToolEnd, ID: call, Name: "nmap_scan", Status: "error",
		Output: "/usr/local/bin/nmap on PATH is not nmap (--version said): impostor 1.0"})

	var withID []*block
	for _, b := range m.blocks {
		if b.id == call {
			withID = append(withID, b)
		}
	}
	if len(withID) != 1 {
		t.Fatalf("the step left %d blocks behind; it must leave one", len(withID))
	}
	if withID[0].status == "running" || withID[0].status == "waiting" {
		t.Fatalf("the block is still %q after the refusal", withID[0].status)
	}
	if !strings.Contains(withID[0].output, "impostor 1.0") {
		t.Fatalf("the refusal text was lost: %q", withID[0].output)
	}
	plain := ansiRE.ReplaceAllString(m.View(), "")
	if !strings.Contains(plain, "is not nmap") {
		t.Fatalf("the screen does not show the refusal:\n%s", plain)
	}
}
