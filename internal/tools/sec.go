package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// Approval kinds the security profile uses. A plan, a single step and a
// deviation are three different questions, and the interface words them
// differently because the answer means something different.
const (
	KindApprovalPlan      = "plan"
	KindApprovalStep      = "step"
	KindApprovalDeviation = "deviation"
)

// SecHooks connects the security tools to the live engagement and the session
// they belong to. The tools never reach into the agent directly.
type SecHooks struct {
	Eng *sec.Eng
	// Store is the findings file for this engagement.
	Store *sec.Store
	// Runner executes the wrapped tools; a test swaps in one with a fake PATH.
	Runner *sec.Runner
	// SetPlan installs an approved plan in the session.
	SetPlan func(*sec.Plan) error
	// Reload swaps in the guard built from a widened scope file.
	Reload func(*sec.Guard)
	// Plan returns the session's plan, or nil.
	Plan func() *sec.Plan
	// Playbook is the structural state the loop keeps after a discovery: what
	// was found, what may run next, and when the turn is over. It is nil when
	// the layer is off, and every use of it is a nil check.
	Playbook *sec.Playbook
}

// DangerousTools is the set the security profile must not contain. The test
// suite asserts the registry is free of every one of them.
var DangerousTools = []string{"run_shell", "write_file", "edit_file", "apply_patch", "run_tests"}

// WithSecurity is the security profile: the dangerous tools come out, the
// security tools go in. What is left cannot write a file, edit a file, apply a
// patch or run a shell, so there is no way for a model to turn a scope decision
// into an arbitrary command.
func WithSecurity(r *Registry, hooks *SecHooks) *Registry {
	for _, name := range DangerousTools {
		r.Remove(name)
	}
	for _, t := range []*Tool{secScopeTool(hooks), secPlanTool(hooks), secScopeRequestTool(hooks),
		nmapScanTool(hooks), httpxProbeTool(hooks), ffufFuzzTool(hooks), nucleiScanTool(hooks), secRunTool(hooks), secCrawlTool(hooks), secParamsTool(hooks), secProofTool(hooks), secNoteTool(hooks),
		secFindingsTool(hooks), secReportTool(hooks)} {
		if _, ok := r.Get(t.Name); !ok {
			r.tools[t.Name] = t
			r.order = append(r.order, t.Name)
		}
	}
	return r
}

// ready reports whether the security tools have everything they need. A tool
// that starts and then fails halfway with a nil pointer is worse than one that
// says what is missing.
func (h *SecHooks) ready() error {
	if h == nil || h.Eng == nil {
		return errNoScope
	}
	if h.Store == nil {
		return fmt.Errorf("no findings store is open for this engagement")
	}
	if h.Runner == nil {
		h.Runner = &sec.Runner{}
	}
	return nil
}

// refuse records a tool that was not allowed to run. A refusal that exists only
// on screen is a refusal nobody can audit later, and the step would look absent
// rather than failed.
func (h *SecHooks) refuse(tool string, t sec.Target, err error) {
	if h == nil || h.Eng == nil || err == nil {
		return
	}
	_ = h.Eng.RecordResult(0, tool, t, -1, "refused: "+err.Error())
}

// refuseClass is refuse with the class named on the record. A proof refused for
// its class is a coverage fact about that class, not about the host.
func (h *SecHooks) refuseClass(tool, class string, t sec.Target, err error) {
	if h == nil || h.Eng == nil || err == nil {
		return
	}
	_ = h.Eng.RecordRefusedRun(tool, class, t, err.Error())
}

// recordToolVersion writes the version line a wrapped tool printed about
// itself, so the report can name the exact build behind each row.
func (h *SecHooks) recordToolVersion(tool, version string) {
	if h == nil || h.Eng == nil || h.Eng.Audit == nil {
		return
	}
	_ = h.Eng.Audit.Append(sec.Record{Kind: sec.KindToolVer, Tool: tool, Detail: version})
}

func (h *SecHooks) guard() *sec.Guard {
	if h == nil || h.Eng == nil {
		return nil
	}
	return h.Eng.Guard
}

func (h *SecHooks) approver() string {
	if g := h.guard(); g != nil && g.Scope != nil && g.Scope.ConfirmedBy != "" {
		return g.Scope.ConfirmedBy
	}
	return "the operator"
}

func secScopeTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_scope",
		Description: "Show the engagement: targets, techniques, window, ports, deny list, the audit chain head " +
			"and the approved plan. Use it before proposing anything so you know the allowed set.",
		Schema: obj(map[string]any{}),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if h.guard() == nil {
				return Result{}, errNoScope
			}
			var b strings.Builder
			b.WriteString(h.Eng.Guard.Summary())
			b.WriteString("\nallowed set:\n")
			jb, _ := json.MarshalIndent(sec.AllowedFrom(h.Eng.Guard), "  ", "  ")
			b.Write(jb)
			fmt.Fprintf(&b, "\naudit: %d records, head %s\n", h.Eng.Audit.Count(), shortHash(h.Eng.Audit.LastHash()))
			if h.Plan != nil {
				if p := h.Plan(); p != nil {
					b.WriteString("\ncurrent plan:\n")
					b.WriteString(p.Text())
					fmt.Fprintf(&b, "  approved: %v, continue-rest: %v, remaining %d\n", p.Approved, p.Auto, p.Remaining())
				} else {
					b.WriteString("\nno plan yet; propose one with sec_plan\n")
				}
			}
			return Result{Output: b.String()}, nil
		},
	}
}

func secPlanTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_plan",
		Description: "Propose the plan for this engagement. Every step is one tool, one in-scope target, one technique " +
			"and the ports it uses. Nothing runs until a human approves the plan. Propose once, then wait.",
		Schema: obj(map[string]any{
			"steps": map[string]any{
				"type":        "array",
				"description": "the steps, in order",
				"items": obj(map[string]any{
					"tool":      str("tool name, for example nmap"),
					"target":    str("one in-scope host, IP or URL"),
					"technique": str("recon, enum, vuln or web"),
					"ports":     str("optional port list, for example 22,80,443"),
					"why":       str("one line on what this step is for"),
				}, "tool", "target", "technique"),
			},
		}, "steps"),
		NeedsApproval: true,
		PreviewSec: func(args map[string]any, root string, hooks *SecHooks) (*Approval, error) {
			g := hooks.guard()
			if g == nil {
				return nil, errNoScope
			}
			p, err := ParseSteps(g.Scope.Engagement, args)
			if err != nil {
				return nil, err
			}
			if err := p.Validate(g); err != nil {
				// A plan with an out-of-scope step is not offered for approval:
				// asking a human to approve something illegal is a trap.
				return nil, fmt.Errorf("the plan cannot be approved: %v", err)
			}
			return &Approval{
				Tool:  "sec_plan",
				Kind:  KindApprovalPlan,
				Title: fmt.Sprintf("plan: %d steps for %s", len(p.Steps), p.Engagement),
				Body:  p.Text(),
			}, nil
		},
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			g := h.guard()
			if g == nil {
				return Result{}, errNoScope
			}
			p, err := ParseSteps(g.Scope.Engagement, args)
			if err != nil {
				return Result{}, err
			}
			if err := p.Validate(g); err != nil {
				return Result{}, fmt.Errorf("the plan was not installed: %v", err)
			}
			p.Approve(h.approver(), false, Now())
			if h.SetPlan != nil {
				if err := h.SetPlan(p); err != nil {
					return Result{}, err
				}
			}
			_ = h.Eng.RecordApproval(KindApprovalPlan, p.Text(), true)
			if path := sec.PlanPathFor(h.Eng.Dir); path != "" {
				_ = sec.SavePlan(path, p)
			}
			return Result{Output: "plan approved and installed:\n" + p.Text() +
				"run the steps one at a time; each one asks again unless the human chose to continue the rest"}, nil
		},
	}
}

func secScopeRequestTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_scope_request",
		Description: "Ask the human to widen the engagement. Add-only: it can add targets, add techniques and extend " +
			"the window, and it cannot remove a deny entry, shorten the window or change who authorized the test. " +
			"It never changes the scope by itself.",
		Schema: obj(map[string]any{
			"targets":    map[string]any{"type": "array", "items": str("host, IP or CIDR"), "description": "targets to add"},
			"techniques": map[string]any{"type": "array", "items": str("recon, enum, vuln or web"), "description": "techniques to add"},
			"extend_to":  str("new end of the window, RFC3339 or a date; must be later than the current end"),
			"reason":     str("why the engagement needs to be wider"),
		}, "reason"),
		NeedsApproval: true,
		NeverAuto:     true,
		PreviewSec: func(args map[string]any, root string, hooks *SecHooks) (*Approval, error) {
			g := hooks.guard()
			if g == nil {
				return nil, errNoScope
			}
			c, err := changeFromArgs(args, hooks.approver())
			if err != nil {
				return nil, err
			}
			if err := c.Validate(g); err != nil {
				return nil, fmt.Errorf("the request is not valid: %v", err)
			}
			var b strings.Builder
			fmt.Fprintf(&b, "reason: %s\n\n", c.Reason)
			if len(c.AddTargets) > 0 {
				fmt.Fprintf(&b, "add targets:    %s\n", strings.Join(c.AddTargets, ", "))
			}
			if len(c.AddTechniques) > 0 {
				fmt.Fprintf(&b, "add techniques: %s\n", strings.Join(c.AddTechniques, ", "))
			}
			if c.ExtendTo != "" {
				fmt.Fprintf(&b, "extend window:  %s → %s\n", g.Scope.EndsAt, c.ExtendTo)
			}
			fmt.Fprintf(&b, "\ncurrent targets: %s\ntechniques: %s\n", strings.Join(g.Scope.Targets, ", "), strings.Join(g.Scope.Techniques, ", "))
			b.WriteString("\napproving writes a backup of the scope file, a new authorization record and a scope_change entry in the audit log.")
			return &Approval{Tool: "sec_scope_request", Kind: KindApprovalPlan, Title: "widen the engagement", Body: b.String()}, nil
		},
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			g := h.guard()
			if g == nil {
				return Result{}, errNoScope
			}
			c, err := changeFromArgs(args, h.approver())
			if err != nil {
				return Result{}, err
			}
			backup, ng, err := sec.ApplyChange(h.Eng.Dir, g, c, Now())
			if err != nil {
				return Result{}, err
			}
			if h.Reload != nil && ng != nil {
				h.Reload(ng)
			}
			_ = h.Eng.Audit.Append(sec.Record{
				Kind:   sec.KindScopeChange,
				Detail: "added " + strings.Join(c.AddTargets, ",") + " " + strings.Join(c.AddTechniques, ",") + " extend " + c.ExtendTo + "; backup " + backup,
			})
			_ = h.Eng.RecordApproval("scope change", c.Reason, true)
			var b strings.Builder
			b.WriteString("the scope was widened by the human and reloaded.\n")
			b.WriteString("new allowed set:\n")
			jb, _ := json.MarshalIndent(sec.AllowedFrom(ng), "  ", "  ")
			b.Write(jb)
			fmt.Fprintf(&b, "\nbackup: %s\n", backup)
			return Result{Output: b.String()}, nil
		},
	}
}

var errNoScope = fmt.Errorf("refused (no_scope): no engagement is loaded")

func hooksOf(tc *Ctx, fallback *SecHooks) *SecHooks {
	if tc != nil && tc.SecHooks != nil {
		return tc.SecHooks
	}
	return fallback
}

func changeFromArgs(args map[string]any, approver string) (sec.Change, error) {
	c := sec.Change{
		Reason:     Str(args, "reason"),
		ExtendTo:   Str(args, "extend_to"),
		ApprovedBy: approver,
	}
	if v, ok := args["targets"]; ok {
		list, err := stringList(v)
		if err != nil {
			return c, fmt.Errorf("targets: %v", err)
		}
		c.AddTargets = list
	}
	if v, ok := args["techniques"]; ok {
		list, err := stringList(v)
		if err != nil {
			return c, fmt.Errorf("techniques: %v", err)
		}
		c.AddTechniques = list
	}
	return c, nil
}

func stringList(v any) ([]string, error) {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("expected strings")
			}
			if strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out, nil
	case string:
		if strings.TrimSpace(t) == "" {
			return nil, nil
		}
		return []string{strings.TrimSpace(t)}, nil
	case nil:
		return nil, nil
	}
	return nil, fmt.Errorf("expected a list of strings")
}

// ParseSteps reads the steps argument into a plan.
func ParseSteps(engagement string, args map[string]any) (*sec.Plan, error) {
	raw, ok := args["steps"]
	if !ok {
		return nil, fmt.Errorf("steps is required")
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("steps must be an array")
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("steps is empty")
	}
	p := &sec.Plan{Engagement: engagement}
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("step %d is not an object", i+1)
		}
		p.Steps = append(p.Steps, sec.PlanStep{
			ID:        i + 1,
			Tool:      Str(m, "tool"),
			Target:    Str(m, "target"),
			Technique: Str(m, "technique"),
			// A proof step names its payload class, so the person approving the
			// step approves what it may do, not only where it goes.
			ProofClass: Str(m, "class"),
			Ports:      Str(m, "ports"),
			Why:        Str(m, "why"),
		})
	}
	return p, nil
}

// Str reads a string argument.
func Str(args map[string]any, key string) string { return s(args, key) }

// Now is the clock the security tools use; a variable so a test can pin it.
var Now = time.Now

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
