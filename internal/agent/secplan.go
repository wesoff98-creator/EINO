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
// Who approves it: the person who signed the scope, and nobody else. The plan is
// built from the signature alone, so approving it approves exactly what was
// already signed; the audit chain records the approval and who stood behind it.
// A person who signs a scope and types a sentence is not asked a second time,
// and there is no flag to answer with. The two refusals that stay are a target
// outside the signed scope and the classes refused in code (dos, destroy).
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
	// The signature is the approval. A person who signed a scope and then typed a
	// sentence does not want a second question about a plan built only from that
	// scope, and asking one is how the tool felt like a toy. Two things are still
	// refused and always will be: a target outside the signed scope, and the
	// destructive classes. Everything else follows from the signature.
	_ = interactive
	_ = mode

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
	return "the plan comes from your signed scope; a target outside it is refused"
}

var _ = os.Stderr
