package agent

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// ensurePlan makes a security run runnable.
//
// The failure this exists for: every security step is refused with
// no_approved_plan until a plan is approved, the system prompt tells the model to
// propose one with sec_plan and wait for a human, and in a run where nobody is
// answering that wait never ends. The model answers in prose, the loop treats the
// prose as the end of the turn, and the run reports "the model produced no
// discovery" when the truth is that nobody proposed a plan. A 0.5B model made
// this look like a weak-model problem; it was not one.
//
// The plan built here comes from the signed scope and nothing else: one crawl,
// one parameter read and one proof step per in-scope target, in the classes the
// signature already opens. It cannot widen the authorisation, because every step
// is checked against the same guard that checks the model's calls.
//
// Who approves it:
//   - auto mode: the approval is recorded as given by the scope signature, with
//     auto set, and the audit chain keeps that line. The person signed the scope
//     and started a run that says "do not ask me".
//   - ask mode with a person watching: the plan is printed and the run stops,
//     telling them to approve it with --yes or to run sec confirm again. A
//     question in a headless run is a dead end, so it is not asked there.
//   - read-only mode: nothing is approved, because read-only cannot approve
//     anything. The run says so in one line and stops instead of blaming the
//     model.
func (s *Session) ensurePlan() bool {
	if s == nil || s.Sec == nil || s.Sec.Guard == nil {
		return true
	}
	if s.Plan != nil && s.Plan.Approved {
		return true
	}
	scope := s.Sec.Guard.Scope
	plan := planFromScope(scope)
	if plan == nil {
		s.emit(Event{Kind: KindInfo, Text: "no plan could be built from the scope: it names no target to test"})
		return false
	}
	if err := plan.Validate(s.Sec.Guard); err != nil {
		s.emit(Event{Kind: KindInfo, Text: "the plan built from the signed scope does not pass the guard: " + err.Error()})
		return false
	}

	mode, interactive := tools.ModeAsk, false
	if s.Policy != nil {
		mode, interactive = s.Policy.Mode, s.Policy.Interactive
	}
	if !s.ApproveScopePlan {
		// Nobody said they approve a plan built from the scope, so the plan is
		// printed and the run stops. A question in a headless run is a dead end,
		// so the line names the flag that answers it.
		s.emit(Event{Kind: KindText, Text: "\n" + plan.Text() + "\n"})
		s.emit(Event{Kind: KindInfo, Text: "this plan is built only from your signed scope. Approve it with -approve-plan, or run eino interactively and approve it there."})
		return false
	}
	switch {
	case mode == tools.ModeReadOnly:
		s.emit(Event{Kind: KindInfo, Text: "read-only mode cannot approve the plan that security work needs, so nothing could run. Run it with -mode auto, or approve the plan yourself."})
		return false
	case interactive && mode != tools.ModeAuto:
		s.emit(Event{Kind: KindText, Text: "\n" + plan.Text() + "\n"})
		s.emit(Event{Kind: KindInfo, Text: "the plan above is built from your signed scope and is waiting for your yes; run again with -yes to approve it and let the engagement proceed."})
		return false
	}

	by := strings.TrimSpace(scope.AuthorizedBy)
	if by == "" {
		by = "the scope signature"
	}
	plan.Approve(by+" (scope signature), auto-approved by the run", true, time.Now())
	if err := sec.SavePlan(sec.PlanPathFor(s.Sec.Dir), plan); err != nil {
		s.emit(Event{Kind: KindInfo, Text: "the plan could not be saved: " + err.Error()})
		return false
	}
	s.Plan = plan
	_ = s.Sec.RecordApproval("plan", fmt.Sprintf("%d steps built from the signed scope for %s", len(plan.Steps), plan.Engagement), true)
	s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("plan approved from the signed scope: %d step(s) across %s", len(plan.Steps), strings.Join(scope.Targets, ", "))})
	return true
}

// planFromScope is the deterministic plan: for each target, read the site, read
// its inputs, and prove. No model output goes in, so approving it approves
// exactly what the signature already allowed.
func planFromScope(scope *sec.Scope) *sec.Plan {
	if scope == nil {
		return nil
	}
	var steps []sec.PlanStep
	n := 0
	for _, target := range scope.Targets {
		host := strings.TrimSpace(target)
		if host == "" {
			continue
		}
		add := func(tool, technique, class, why string) {
			n++
			steps = append(steps, sec.PlanStep{ID: n, Tool: tool, Target: host, Technique: technique, ProofClass: class, Why: why})
		}
		add("sec_crawl", "web", "", "read the site and the pages it links to")
		add("sec_params", "web", "", "read each page for the inputs a proof can inject into")
		add("sec_proof", "web", "", "prove the classes this signature opens on those inputs")
	}
	if len(steps) == 0 {
		return nil
	}
	return &sec.Plan{Engagement: scope.Engagement, Steps: steps}
}

// planHint is the one line a person sees when a security run has no plan and
// cannot make one.
func planHint() string {
	return "a security run needs an approved plan; -mode auto approves the plan built from your signed scope"
}

var _ = os.Stderr
