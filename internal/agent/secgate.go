package agent

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// secTargetArg is the host this call is aimed at. Several security tools name
// it with a url and carry no target field, and asking the guard to check an
// empty target refused every one of them with "target is empty" after the plan
// had already matched. The guard should be asked about the host the tool will
// really reach.
func secTargetArg(args map[string]any) string {
	if t := strings.TrimSpace(tools.Str(args, "target")); t != "" {
		return t
	}
	raw := strings.TrimSpace(tools.Str(args, "url"))
	if raw == "" {
		// A set-shaped call names its host in the first URL of the list.
		if list, ok := args["urls"].([]any); ok {
			for _, item := range list {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					raw = strings.TrimSpace(s)
					break
				}
			}
		}
	}
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return ""
}

// gateStep is the approval path for one security step. It answers three
// questions in order: is there an approved plan, is this call the approved
// step, and may it run right now. Any "no" is a refusal the model can read.
func (s *Session) gateStep(ctx context.Context, call gateway.ToolCall, tool *tools.Tool, args map[string]any) (int, bool) {
	name := call.Function.Name
	if s.Plan == nil || !s.Plan.Approved {
		s.playbookState("no-plan-refused")
		s.refuseSec(call, noPlanRefusal(s.Sec))
		return 0, false
	}
	target := secTargetArg(args)
	technique := tools.Str(args, "technique")
	ports := tools.Str(args, "ports")

	step, deviation := s.Plan.Match(name, args)
	if deviation != "" {
		// A deviation is a new question even when the human said "continue the
		// rest": the standing yes covered the plan, not this.
		if s.Policy != nil && !s.Policy.Interactive {
			s.playbookState("plan-deviation-refused")
			s.refuseSec(call, deviationRefusal(s.Sec, deviation))
			return 0, false
		}
		ok, choice := s.askSecurity(ctx, call, tool, args, tools.KindApprovalDeviation,
			"deviation: "+deviation, s.deviationBody(step, name, target, technique, ports))
		if !ok || choice == ChoiceStop {
			s.stopPlanOnRefusal()
			_ = s.Sec.RecordApproval(tools.KindApprovalDeviation, deviation, false)
			s.refuseSec(call, deviationRefusal(s.Sec, deviation))
			return 0, false
		}
		_ = s.Sec.RecordApproval(tools.KindApprovalDeviation, deviation, true)
		added := sec.PlanStep{
			ID:        s.nextStepID(),
			Tool:      name,
			Target:    target,
			Technique: technique,
			Ports:     ports,
			Why:       "deviation approved by the human",
			Deviation: deviation,
		}
		s.Plan.Steps = append(s.Plan.Steps, added)
		// The plan changed, so the standing "continue the rest" no longer
		// covers what comes next.
		s.Plan.Stop()
		step = &s.Plan.Steps[len(s.Plan.Steps)-1]
	} else if !s.Plan.Auto {
		ok, choice := s.askSecurity(ctx, call, tool, args, tools.KindApprovalStep,
			fmt.Sprintf("step %d: %s %s", step.ID, name, target), s.stepBody(step))
		switch {
		case !ok, choice == ChoiceStop:
			s.stopPlanOnRefusal()
			_ = s.Sec.RecordApproval(tools.KindApprovalStep, fmt.Sprintf("step %d", step.ID), false)
			s.refuseSec(call, deviationRefusal(s.Sec, "the human stopped the plan at this step"))
			return 0, false
		case choice == ChoiceAll:
			s.Plan.Auto = true
			_ = s.Sec.RecordApproval(tools.KindApprovalStep, fmt.Sprintf("step %d and the rest", step.ID), true)
		default:
			_ = s.Sec.RecordApproval(tools.KindApprovalStep, fmt.Sprintf("step %d", step.ID), true)
		}
	}

	// Execution-time check: the guard is asked again now, not at plan time.
	// The scope may have changed, the window may have closed and a host name
	// may resolve somewhere else than it did an hour ago.
	checkTech := technique
	if checkTech == "" && step != nil {
		checkTech = step.Technique
	}
	if _, err := s.Sec.Check(checkTech, target); err != nil {
		s.refuseSec(call, err)
		return 0, false
	}
	if err := s.Sec.Guard.CheckPorts(ports); err != nil {
		s.refuseSec(call, err)
		return 0, false
	}
	s.secRunTarget = target
	_, _ = s.Sec.RecordRun(name, []string{name, target}, sec.Target{Raw: target, Host: target}, checkTech)
	if step == nil {
		return 0, true
	}
	return step.ID, true
}

// askSecurity puts a security question in front of a person and waits. A
// security question is never answered by a flag, so this is only reached in an
// interactive session.
func (s *Session) askSecurity(ctx context.Context, call gateway.ToolCall, tool *tools.Tool, args map[string]any, kind, title, body string) (bool, string) {
	req := &ApprovalReq{
		ID:    call.ID,
		Tool:  call.Function.Name,
		Title: title,
		Body:  body,
		Args:  args,
		Kind:  kind,
		Reply: make(chan bool, 1),
	}
	if kind == tools.KindApprovalStep {
		req.Choices = true
		req.Choice = make(chan string, 1)
	}
	s.mu.Lock()
	s.approvals[req.ID] = req
	s.mu.Unlock()
	s.emit(Event{Kind: KindApproval, ID: call.ID, Name: call.Function.Name, Approval: req})

	select {
	case ok := <-req.Reply:
		if !ok {
			return false, ChoiceStop
		}
		return true, ChoiceStep
	case choice := <-req.Choice:
		if choice == "" {
			choice = ChoiceStep
		}
		if choice == ChoiceStop {
			return false, ChoiceStop
		}
		return true, choice
	case <-ctx.Done():
		return false, ChoiceStop
	case <-time.After(15 * time.Minute):
		return false, ChoiceStop
	}
}

func (s *Session) stepBody(step *sec.PlanStep) string {
	var b strings.Builder
	if step == nil {
		return ""
	}
	fmt.Fprintf(&b, "tool:      %s\n", step.Tool)
	fmt.Fprintf(&b, "target:    %s\n", step.Target)
	fmt.Fprintf(&b, "technique: %s\n", step.Technique)
	// What a proof may do is part of what the person is approving.
	if step.ProofClass != "" {
		fmt.Fprintf(&b, "class:     %s\n", step.ProofClass)
	}
	if step.Ports != "" {
		fmt.Fprintf(&b, "ports:     %s\n", step.Ports)
	}
	if step.Why != "" {
		fmt.Fprintf(&b, "why:       %s\n", step.Why)
	}
	if s.Plan != nil {
		fmt.Fprintf(&b, "\n%d of %d steps remain.\n", s.Plan.Remaining(), len(s.Plan.Steps))
	}
	// The keys are drawn by the interface under the box, so the body does not
	// repeat them: at 52 columns that line was truncated and said nothing the
	// footer did not already say.
	return b.String()
}

func (s *Session) deviationBody(step *sec.PlanStep, tool, target, technique, ports string) string {
	var b strings.Builder
	b.WriteString("the model wants to do something the approved plan does not contain.\n\n")
	if step != nil {
		fmt.Fprintf(&b, "approved: %s %s (%s", step.Tool, step.Target, step.Technique)
		if step.Ports != "" {
			fmt.Fprintf(&b, " ports %s", step.Ports)
		}
		b.WriteString(")\n")
	}
	fmt.Fprintf(&b, "wanted:   %s %s (%s", tool, target, technique)
	if ports != "" {
		fmt.Fprintf(&b, " ports %s", ports)
	}
	b.WriteString(")\n\n")
	b.WriteString("approving adds this one step to the plan and clears \"continue the rest\".\n")
	b.WriteString("a = approve this deviation, r = refuse it")
	return b.String()
}

func (s *Session) nextStepID() int {
	max := 0
	if s.Plan != nil {
		for _, st := range s.Plan.Steps {
			if st.ID > max {
				max = st.ID
			}
		}
	}
	return max + 1
}

// stopPlanOnRefusal clears the standing approval: after a stop, a refusal or a
// deviation the model has to ask again.
func (s *Session) stopPlanOnRefusal() {
	if s.Plan != nil {
		s.Plan.Stop()
	}
}

// refuseSec feeds a security refusal back to the model as the structured object
// it is, so a weak model sees the allowed set instead of a sentence.
func (s *Session) refuseSec(call gateway.ToolCall, err error) {
	var r *sec.Refusal
	text := err.Error()
	// The model gets the structured refusal; the person watching gets a
	// sentence. Printing the first line of the JSON put a single "{" on the
	// console, which told nobody why the step stopped.
	human := firstLine(text)
	if errors.As(err, &r) {
		text = r.JSON()
		human = fmt.Sprintf("%s: %s", r.Code, r.Reason)
		if r.Hint != "" {
			human += " · " + r.Hint
		}
	}
	s.appendToolResult(call, "refused: "+text)
	s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: call.Function.Name, Status: "blocked", Output: human})
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i > 0 {
		return s[:i]
	}
	return s
}

func noPlanRefusal(e *sec.Eng) *sec.Refusal {
	var g *sec.Guard
	if e != nil {
		g = e.Guard
	}
	r := &sec.Refusal{
		Code:    sec.CodeNoPlan,
		Reason:  "no approved plan covers this step; nothing runs before a human approves the plan",
		Allowed: sec.AllowedFrom(g),
		Hint:    "propose the plan with sec_plan and wait for the human to approve it",
		Next:    "call sec_plan with the steps you intend to run",
	}
	return r
}

func humanOnlyRefusal(e *sec.Eng, why string) *sec.Refusal {
	var g *sec.Guard
	if e != nil {
		g = e.Guard
	}
	return &sec.Refusal{
		Code:    sec.CodeHumanOnly,
		Reason:  why,
		Allowed: sec.AllowedFrom(g),
		Hint:    "this decision belongs to a person; nothing here can take it",
		Next:    "ask the human to approve it interactively, or to run it themselves",
	}
}

func deviationRefusal(e *sec.Eng, why string) *sec.Refusal {
	var g *sec.Guard
	if e != nil {
		g = e.Guard
	}
	return &sec.Refusal{
		Code:    sec.CodePlanDeviation,
		Reason:  why,
		Allowed: sec.AllowedFrom(g),
		Hint:    "this is not the approved plan, so it did not run",
		Next:    "follow the approved step, or propose a new plan",
	}
}
