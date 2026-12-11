package sec

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// PlanStep is one approved unit of work: one tool, one target, one technique,
// the ports it will use and why it is there.
type PlanStep struct {
	ID        int    `json:"id"`
	Tool      string `json:"tool"`
	Target    string `json:"target"`
	Technique string `json:"technique"`
	Ports     string `json:"ports,omitempty"`
	// ProofClass is what a proof step will use (proof.echo, ...). The step
	// question shows it, so a person approves the class, not just the target.
	ProofClass string `json:"proof_class,omitempty"`
	Why        string `json:"why,omitempty"`
	Done       bool   `json:"done,omitempty"`
	// Deviation is set when a step is added or changed after approval.
	Deviation string `json:"deviation,omitempty"`
}

// Plan is the whole proposed campaign. Nothing in the security profile runs
// before a plan is approved, and nothing outside the plan runs at all without
// the human approving the deviation.
type Plan struct {
	Engagement string     `json:"engagement"`
	Steps      []PlanStep `json:"steps"`
	Approved   bool       `json:"approved"`
	// Auto is "continue the rest": the human approved every remaining step.
	Auto       bool   `json:"auto"`
	ApprovedBy string `json:"approved_by,omitempty"`
	ApprovedAt string `json:"approved_at,omitempty"`
}

// Validate checks every step against the guard. A plan that contains one
// out-of-scope step is not approvable, which is the point: the human approves a
// plan that is already legal.
func (p *Plan) Validate(g *Guard) error {
	if p == nil {
		return fmt.Errorf("no plan")
	}
	if len(p.Steps) == 0 {
		return fmt.Errorf("plan: no steps")
	}
	seen := map[int]bool{}
	for i := range p.Steps {
		s := &p.Steps[i]
		if s.ID == 0 {
			s.ID = i + 1
		}
		if seen[s.ID] {
			return fmt.Errorf("plan: duplicate step id %d", s.ID)
		}
		seen[s.ID] = true
		if strings.TrimSpace(s.Tool) == "" {
			return fmt.Errorf("plan step %d: no tool", s.ID)
		}
		if !knownTechnique(s.Technique) {
			return fmt.Errorf("plan step %d: technique %q is not one of %s", s.ID, s.Technique, strings.Join(Techniques, ", "))
		}
		if g == nil {
			return fmt.Errorf("plan step %d: no engagement loaded", s.ID)
		}
		if _, err := g.Check(s.Technique, s.Target); err != nil {
			return fmt.Errorf("plan step %d: %v", s.ID, err)
		}
		if err := g.CheckPorts(s.Ports); err != nil {
			return fmt.Errorf("plan step %d: %v", s.ID, err)
		}
	}
	return nil
}

// Text is the preview a human reads before approving.
func (p *Plan) Text() string {
	if p == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "plan for %s: %d steps\n", p.Engagement, len(p.Steps))
	for _, s := range p.Steps {
		mark := " "
		if s.Done {
			mark = "x"
		}
		ports := ""
		if s.Ports != "" {
			ports = " ports " + s.Ports
		}
		fmt.Fprintf(&b, "  [%s] %d. %s %s (%s%s)\n", mark, s.ID, s.Tool, s.Target, s.Technique, ports)
		if s.Why != "" {
			fmt.Fprintf(&b, "        %s\n", s.Why)
		}
	}
	return b.String()
}

// Match finds the step a tool call belongs to. An empty deviation means the
// call is exactly the approved step. A non-empty deviation says what differs,
// which is what the human is asked to approve.
// argTarget is the host a step names, however the tool spells it. Half the
// security tools take a url and no target, so reading only "target" made every
// such call look like a deviation from a plan that named the same host: the
// model would be told "target  instead of 127.0.0.1" and the step would never
// run. A plan is compared by the host it authorizes, not by the field name.
func argTarget(args map[string]any) string {
	if s := strings.TrimSpace(argString(args, "target")); s != "" {
		return normTarget(s)
	}
	if raw := strings.TrimSpace(argString(args, "url")); raw != "" {
		return normTarget(raw)
	}
	// A set-shaped call names its host in the first URL of the list.
	if list, ok := args["urls"].([]any); ok {
		for _, item := range list {
			if raw, ok := item.(string); ok && strings.TrimSpace(raw) != "" {
				return normTarget(raw)
			}
		}
	}
	return ""
}

func (p *Plan) Match(tool string, args map[string]any) (*PlanStep, string) {
	if p == nil {
		return nil, "no plan"
	}
	target := argTarget(args)
	tech := argString(args, "technique")
	ports := argString(args, "ports")
	var near *PlanStep
	for i := range p.Steps {
		s := &p.Steps[i]
		if s.Done || s.Tool != tool {
			continue
		}
		if near == nil {
			near = s
		}
		if normTarget(s.Target) != target {
			continue
		}
		near = s
		var diffs []string
		if tech != "" && !strings.EqualFold(tech, s.Technique) {
			diffs = append(diffs, fmt.Sprintf("technique %s instead of %s", tech, s.Technique))
		}
		if ports != "" && ports != s.Ports {
			diffs = append(diffs, fmt.Sprintf("ports %s instead of %s", ports, s.Ports))
		}
		if len(diffs) == 0 {
			return s, ""
		}
		return s, strings.Join(diffs, ", ")
	}
	if near != nil {
		return near, fmt.Sprintf("target %s instead of %s", target, near.Target)
	}
	return nil, fmt.Sprintf("tool %s on %s is not in the approved plan", tool, target)
}

// Next is the next unexecuted step.
func (p *Plan) Next() *PlanStep {
	if p == nil {
		return nil
	}
	for i := range p.Steps {
		if !p.Steps[i].Done {
			return &p.Steps[i]
		}
	}
	return nil
}

// Remaining counts unexecuted steps.
func (p *Plan) Remaining() int {
	if p == nil {
		return 0
	}
	n := 0
	for _, s := range p.Steps {
		if !s.Done {
			n++
		}
	}
	return n
}

// MarkDone closes a step. It returns the number still open.
func (p *Plan) MarkDone(id int) int {
	for i := range p.Steps {
		if p.Steps[i].ID == id {
			p.Steps[i].Done = true
		}
	}
	return p.Remaining()
}

// Stop clears the standing approval: after a stop, a deviation or the end of a
// plan, the model has to ask again.
func (p *Plan) Stop() {
	if p == nil {
		return
	}
	p.Auto = false
}

// AddTargets is a scope change that is add-only by construction.
func (p *Plan) sorted() *Plan {
	if p == nil {
		return p
	}
	sort.SliceStable(p.Steps, func(i, j int) bool { return p.Steps[i].ID < p.Steps[j].ID })
	return p
}

func argString(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

// PlanPathFor is where an engagement's plan is saved.
func PlanPathFor(dir string) string { return filepath.Join(dir, "plan.json") }

// SavePlan writes the plan so a headless run can be given it again.
func SavePlan(path string, p *Plan) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadPlan reads a plan file.
func LoadPlan(path string) (*Plan, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Plan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("plan file %s: %v", path, err)
	}
	return &p, nil
}

// Approve records the human decision on the plan.
func (p *Plan) Approve(by string, auto bool, now time.Time) {
	p.Approved = true
	p.Auto = auto
	p.ApprovedBy = by
	p.ApprovedAt = now.UTC().Format(time.RFC3339)
}
