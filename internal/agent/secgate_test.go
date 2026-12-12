package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// writeSecScope lays down a confirmed, authorized engagement for a test.
func writeSecScope(t *testing.T, dir string, targets []string) *sec.Eng {
	t.Helper()
	now := time.Now().UTC()
	sc := &sec.Scope{
		Engagement:   "test",
		AuthorizedBy: "Ahmed",
		StartsAt:     now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:       now.Add(time.Hour).Format(time.RFC3339),
		Targets:      targets,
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
	path := sec.ScopePathFor(dir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := sec.OpenEng(dir)
	if err != nil {
		t.Fatalf("open engagement: %v", err)
	}
	t.Cleanup(func() { eng.Close() })
	return eng
}

// secSession builds a session with a fake scanning tool that is a plan step.
func secSession(t *testing.T, eng *sec.Eng) (*Session, *int32, *tools.Registry) {
	t.Helper()
	var runs int32
	reg := tools.New()
	fake := &tools.Tool{
		Name:        "fake_nmap",
		Description: "a scanner that does not exist outside this test",
		Schema:      map[string]any{"type": "object"},
		PlanStep:    true,
		Run: func(ctx context.Context, args map[string]any, tc *tools.Ctx) (tools.Result, error) {
			atomic.AddInt32(&runs, 1)
			return tools.Result{Output: "ran " + tools.Str(args, "target")}, nil
		},
	}
	reg.Register(fake)
	// A tool whose approval a flag must never answer.
	request := &tools.Tool{
		Name:          "fake_request",
		Description:   "asks for more scope",
		Schema:        map[string]any{"type": "object"},
		NeedsApproval: true,
		NeverAuto:     true,
		Run: func(ctx context.Context, args map[string]any, tc *tools.Ctx) (tools.Result, error) {
			atomic.AddInt32(&runs, 1)
			return tools.Result{Output: "widened"}, nil
		},
	}
	reg.Register(request)

	cfg := &config.Config{}
	s := New(cfg, nil, reg, t.TempDir())
	s.Policy = &tools.Policy{Mode: tools.ModeAsk, Interactive: true}
	s.AttachSecurity(eng)
	return s, &runs, reg
}

func waitApproval(t *testing.T, s *Session) *ApprovalReq {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev := <-s.Events:
			if ev.Kind == KindApproval && ev.Approval != nil {
				return ev.Approval
			}
		case <-deadline:
			t.Fatal("no approval was asked for")
			return nil
		}
	}
}

func call(name, args string) gateway.ToolCall {
	return gateway.ToolCall{ID: "call-" + name, Type: "function", Function: gateway.FunctionCall{Name: name, Arguments: args}}
}

func toolOutput(s *Session) string {
	var b strings.Builder
	for _, m := range s.Msgs {
		if m.Role == "tool" {
			b.WriteString(m.Content)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func TestStepWithoutPlanIsRefused(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5"})
	s, runs, _ := secSession(t, eng)
	// Attaching a signed engagement now approves the plan built from it, so the
	// no-plan world has to be made here: a session that never got a plan.
	s.Plan = nil
	s.runTool(context.Background(), call("fake_nmap", `{"target":"10.0.0.5","technique":"enum"}`))
	if atomic.LoadInt32(runs) != 0 {
		t.Fatal("the tool ran without an approved plan")
	}
	out := toolOutput(s)
	if !strings.Contains(out, "no_approved_plan") {
		t.Fatalf("want a no_approved_plan refusal, got %q", out)
	}
	if !strings.Contains(out, "10.0.0.5") {
		t.Fatalf("the refusal must carry the allowed set, got %q", out)
	}
}

func TestApprovedStepRunsAfterYes(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5"})
	s, runs, _ := secSession(t, eng)
	p := &sec.Plan{Engagement: "test", Approved: true, Steps: []sec.PlanStep{
		{ID: 1, Tool: "fake_nmap", Target: "10.0.0.5", Technique: sec.TechEnum},
		{ID: 2, Tool: "fake_nmap", Target: "10.0.0.5", Technique: sec.TechWeb},
	}}
	if err := s.SetPlan(p); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		s.runTool(context.Background(), call("fake_nmap", `{"target":"10.0.0.5","technique":"enum"}`))
		close(done)
	}()
	appr := waitApproval(t, s)
	if appr.Kind != tools.KindApprovalStep || !appr.Choices {
		t.Fatalf("want a step question with choices, got kind=%q choices=%v", appr.Kind, appr.Choices)
	}
	s.RespondChoice(appr.ID, ChoiceAll)
	<-done
	if atomic.LoadInt32(runs) != 1 {
		t.Fatalf("the step did not run (runs=%d)", runs)
	}
	if !s.Plan.Auto {
		t.Fatal("\"continue the rest\" did not stick")
	}
	if s.Plan.Remaining() != 1 {
		t.Fatalf("the step was not marked done: %d remain", s.Plan.Remaining())
	}
	if !strings.Contains(toolOutput(s), "ran 10.0.0.5") {
		t.Fatalf("no tool output: %q", toolOutput(s))
	}
}

func TestStepStopStopsThePlan(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5"})
	s, runs, _ := secSession(t, eng)
	s.SetPlan(&sec.Plan{Engagement: "test", Approved: true, Steps: []sec.PlanStep{
		{ID: 1, Tool: "fake_nmap", Target: "10.0.0.5", Technique: sec.TechEnum},
	}})
	done := make(chan struct{})
	go func() {
		s.runTool(context.Background(), call("fake_nmap", `{"target":"10.0.0.5","technique":"enum"}`))
		close(done)
	}()
	appr := waitApproval(t, s)
	s.RespondChoice(appr.ID, ChoiceStop)
	<-done
	if atomic.LoadInt32(runs) != 0 {
		t.Fatal("a stopped step still ran")
	}
	if !strings.Contains(toolOutput(s), "plan_deviation") && !strings.Contains(toolOutput(s), "stopped") {
		t.Fatalf("want a stop refusal, got %q", toolOutput(s))
	}
}

func TestDeviationAsksAndIsRefused(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5", "10.0.0.6"})
	s, runs, _ := secSession(t, eng)
	s.SetPlan(&sec.Plan{Engagement: "test", Approved: true, Auto: true, Steps: []sec.PlanStep{
		{ID: 1, Tool: "fake_nmap", Target: "10.0.0.5", Technique: sec.TechEnum},
	}})
	done := make(chan struct{})
	go func() {
		s.runTool(context.Background(), call("fake_nmap", `{"target":"10.0.0.6","technique":"enum"}`))
		close(done)
	}()
	appr := waitApproval(t, s)
	if appr.Kind != tools.KindApprovalDeviation {
		t.Fatalf("want a deviation question, got %q", appr.Kind)
	}
	if !strings.Contains(appr.Body, "10.0.0.6") || !strings.Contains(appr.Body, "10.0.0.5") {
		t.Fatalf("the deviation body does not show both targets: %q", appr.Body)
	}
	s.Respond(appr.ID, false)
	<-done
	if atomic.LoadInt32(runs) != 0 {
		t.Fatal("a refused deviation still ran")
	}
	if !strings.Contains(toolOutput(s), "plan_deviation") {
		t.Fatalf("want a plan_deviation refusal, got %q", toolOutput(s))
	}
}

func TestDeviationApprovedIsAddedToThePlan(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5", "10.0.0.6"})
	s, runs, _ := secSession(t, eng)
	s.SetPlan(&sec.Plan{Engagement: "test", Approved: true, Auto: true, Steps: []sec.PlanStep{
		{ID: 1, Tool: "fake_nmap", Target: "10.0.0.5", Technique: sec.TechEnum},
	}})
	done := make(chan struct{})
	go func() {
		s.runTool(context.Background(), call("fake_nmap", `{"target":"10.0.0.6","technique":"enum"}`))
		close(done)
	}()
	appr := waitApproval(t, s)
	s.Respond(appr.ID, true)
	<-done
	if atomic.LoadInt32(runs) != 1 {
		t.Fatal("the approved deviation did not run")
	}
	if s.Plan.Auto {
		t.Fatal("\"continue the rest\" must be cleared by a deviation")
	}
	var found bool
	for _, st := range s.Plan.Steps {
		if st.Target == "10.0.0.6" && st.Deviation != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the deviation was not added to the plan: %+v", s.Plan.Steps)
	}
}

func TestScopeChangeMidSessionIsRechecked(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5"})
	s, runs, _ := secSession(t, eng)
	s.SetPlan(&sec.Plan{Engagement: "test", Approved: true, Auto: true, Steps: []sec.PlanStep{
		{ID: 1, Tool: "fake_nmap", Target: "10.0.0.5", Technique: sec.TechEnum},
	}})
	// The window closes after the plan was approved.
	eng.Guard.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	s.runTool(context.Background(), call("fake_nmap", `{"target":"10.0.0.5","technique":"enum"}`))
	if atomic.LoadInt32(runs) != 0 {
		t.Fatal("a step ran after the window closed")
	}
	if !strings.Contains(toolOutput(s), "window_closed") {
		t.Fatalf("want a window_closed refusal, got %q", toolOutput(s))
	}
}

func TestNeverAutoIsRefusedEvenWithYes(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5"})
	s, runs, _ := secSession(t, eng)
	s.Auto = true
	s.Policy.Interactive = false
	s.runTool(context.Background(), call("fake_request", `{"targets":["10.0.0.6"],"reason":"more"}`))
	if atomic.LoadInt32(runs) != 0 {
		t.Fatal("a NeverAuto tool ran under --yes")
	}
	if !strings.Contains(toolOutput(s), "human_decision_required") && !strings.Contains(toolOutput(s), "cannot be taken automatically") {
		t.Fatalf("want a human-only refusal, got %q", toolOutput(s))
	}
}

func TestSecurityPromptReplacesCodingPrompt(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5"})
	s, _, _ := secSession(t, eng)
	sys := s.Msgs[0].Content
	if !strings.Contains(sys, "SECURITY PROFILE") {
		t.Fatalf("the security prompt is not in place: %q", sys[:200])
	}
	if strings.Contains(sys, "terminal coding agent") {
		t.Fatal("the coding prompt survived into the security profile")
	}
	if !strings.Contains(sys, "10.0.0.5") {
		t.Fatal("the engagement is not in the system prompt")
	}
}

// fakeScanner writes an executable that answers a version flag and otherwise
// prints canned scanner output, leaving a marker so a test can prove it ran or
// did not.
func fakeScanner(t *testing.T, dir, name, version, out string) (string, string) {
	t.Helper()
	marker := filepath.Join(dir, name+".ran")
	path := filepath.Join(dir, name)
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ] || [ \"$1\" = \"-version\" ] || [ \"$1\" = \"-V\" ]; then\n" +
		"  echo '" + version + "'\n  exit 0\nfi\n" +
		"echo run >> '" + marker + "'\n" +
		"cat <<'OUT'\n" + out + "\nOUT\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, marker
}

const testNmapXML = `<?xml version="1.0"?>
<nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
</ports></host></nmaprun>`

// The whole chain, not a fake: the real nmap_scan tool, the real gate, the real
// wrapper and the real store. If any link is missing, either the tool runs
// without approval or nothing lands in the findings file.
func TestRealNmapRunsOnlyAsApprovedStepAndStoresEvidence(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5"})
	bin, marker := fakeScanner(t, t.TempDir(), "nmap", "Nmap version 7.94", testNmapXML)
	eng.Runner = &sec.Runner{Look: func(name string) (string, error) {
		if name != "nmap" {
			t.Errorf("the wrapper looked up %q, not nmap", name)
		}
		return bin, nil
	}}

	reg := tools.WithSecurity(tools.New(), nil)
	s := New(&config.Config{}, nil, reg, t.TempDir())
	s.Policy = &tools.Policy{Mode: tools.ModeAsk, Interactive: true}
	s.AttachSecurity(eng)
	// The signed scope approves its own plan now, so the no-plan world is made
	// explicit: clear it, and the step must be refused rather than run.
	s.Plan = nil

	// Without an approved plan the tool must not run at all.
	s.runTool(context.Background(), call("nmap_scan", `{"target":"10.0.0.5","profile":"top"}`))
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("nmap ran without an approved plan")
	}
	if !strings.Contains(toolOutput(s), "no_approved_plan") {
		t.Fatalf("want a no_approved_plan refusal, got %q", toolOutput(s))
	}

	if err := s.SetPlan(&sec.Plan{Engagement: "test", Approved: true, Steps: []sec.PlanStep{
		{ID: 1, Tool: "nmap_scan", Target: "10.0.0.5", Technique: sec.TechEnum},
	}}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		s.runTool(context.Background(), call("nmap_scan", `{"target":"10.0.0.5","profile":"top"}`))
		close(done)
	}()
	appr := waitApproval(t, s)
	s.RespondChoice(appr.ID, ChoiceStep)
	<-done

	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the approved step never executed nmap")
	}
	out := toolOutput(s)
	if !strings.Contains(out, "22/tcp open (ssh)") || !strings.Contains(out, "23/tcp open (telnet)") {
		t.Fatalf("the tool output does not name the open ports:\n%s", out)
	}

	found, err := eng.Store.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 {
		t.Fatalf("want 2 stored findings, got %d: %+v", len(found), found)
	}
	for _, f := range found {
		if f.Evidence.Raw == "" {
			t.Fatalf("finding %s has no raw output", f.ID)
		}
		if f.Evidence.Tool != "nmap" || f.Evidence.Exit != 0 || f.Evidence.AuditSeq == 0 {
			t.Fatalf("finding %s has incomplete evidence: %+v", f.ID, f.Evidence)
		}
	}
	// telnet is the one that should stand out, and ssh must not be called a
	// vulnerability just for being open.
	ranked, err := eng.Store.Ranked()
	if err != nil {
		t.Fatal(err)
	}
	if ranked[0].Severity != "low" || !strings.Contains(ranked[0].Title, "telnet") {
		t.Fatalf("ranking did not put the exposed service first: %+v", ranked[0])
	}
	if ranked[1].Severity != "info" {
		t.Fatalf("an open ssh port is information, not %s", ranked[1].Severity)
	}
}

// The TUI builds the security profile with one registry and no hooks: the
// engagement is opened after the registry exists and attached to the session.
// The plan preview used to read the registry's hooks, so in the real interface
// every plan was refused with "no engagement is loaded" and the plan question
// could never be asked. This is that wiring, not a shortcut of it.
func TestPlanPreviewWorksWhenTheRegistryHasNoHooks(t *testing.T) {
	eng := writeSecScope(t, t.TempDir(), []string{"10.0.0.5"})
	reg := tools.WithSecurity(tools.New(), nil)
	s := New(&config.Config{}, nil, reg, t.TempDir())
	s.Policy = &tools.Policy{Mode: tools.ModeAsk, Interactive: true}
	s.AttachSecurity(eng)

	done := make(chan struct{})
	go func() {
		s.runTool(context.Background(), call("sec_plan",
			`{"steps":[{"tool":"nmap_scan","target":"10.0.0.5","technique":"enum","why":"ports"}]}`))
		close(done)
	}()
	appr := waitApproval(t, s)
	if appr.Kind != tools.KindApprovalPlan {
		t.Fatalf("want a plan question, got kind %q: %s", appr.Kind, toolOutput(s))
	}
	if !strings.Contains(appr.Body, "10.0.0.5") || !strings.Contains(appr.Title, "1 step") {
		t.Fatalf("the plan question does not show the plan: %q / %q", appr.Title, appr.Body)
	}
	s.Respond(appr.ID, false)
	<-done
	// The scope plan is already in force, so the check is that the rejected one
	// was not installed on top of it: its step is nowhere in the plan that runs.
	if s.Plan != nil {
		for _, st := range s.Plan.Steps {
			if st.Tool == "nmap_scan" {
				t.Fatal("a rejected plan was installed anyway")
			}
		}
	}
}
