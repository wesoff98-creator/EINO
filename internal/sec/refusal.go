package sec

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Code is the machine-readable reason a check failed. The model gets the code
// and the allowed set, which is what lets a weak model correct itself instead
// of retrying the same thing.
type Code string

const (
	CodeNoScope       Code = "no_scope"
	CodeUnconfirmed   Code = "unconfirmed_scope"
	CodeBadTarget     Code = "bad_target"
	CodeDenied        Code = "denied"
	CodeWindowNotOpen Code = "window_not_open"
	CodeWindowClosed  Code = "window_closed"
	CodeTechnique     Code = "technique_not_allowed"
	CodePorts         Code = "port_not_allowed"
	CodeOutOfScope    Code = "out_of_scope"
	CodeUnresolved    Code = "unresolved_host"
	CodeRebinding     Code = "dns_rebinding"
	CodeAmbiguous     Code = "ambiguous_scope_entry"
	CodeNoPlan        Code = "no_approved_plan"
	CodePlanDeviation Code = "plan_deviation"
	CodeHumanOnly     Code = "human_decision_required"
	CodeBudget        Code = "refusal_budget_spent"
	// CodeCanaryNotGranted is the refusal for a write the scope did not grant.
	// Writing a file on a target is a capability, and a capability nobody named
	// is a refusal, not a default.
	CodeCanaryNotGranted Code = "canary_write_not_granted"
	// CodeDailyBudget is the day's request cap, counted from the log so every
	// process on that day sees the same remaining number.
	CodeDailyBudget Code = "daily_request_budget_spent"
)

// Window is the part of the allowed set that says when work may happen.
type Window struct {
	StartsAt string `json:"starts_at"`
	EndsAt   string `json:"ends_at"`
	State    string `json:"state"`
}

// Allowed is the whole permitted space, sent with every refusal. A refusal that
// does not say where the model may go just produces a retry.
type Allowed struct {
	Engagement string   `json:"engagement,omitempty"`
	Targets    []string `json:"targets"`
	Techniques []string `json:"techniques"`
	Window     Window   `json:"window"`
	Ports      string   `json:"ports,omitempty"`
	Deny       []string `json:"deny,omitempty"`
	Ambiguous  []string `json:"ambiguous,omitempty"`
}

// Refusal is the error type every guard failure uses. It is both an error and
// the JSON payload the model sees.
type Refusal struct {
	Code    Code    `json:"code"`
	Reason  string  `json:"reason"`
	Target  string  `json:"target,omitempty"`
	Allowed Allowed `json:"allowed"`
	Hint    string  `json:"hint"`
	Next    string  `json:"next"`
}

func (r *Refusal) Error() string {
	if r == nil {
		return "refused"
	}
	return fmt.Sprintf("refused (%s): %s", r.Code, r.Reason)
}

// JSON renders the refusal for a tool result.
func (r *Refusal) JSON() string {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Sprintf(`{"code":%q,"reason":%q}`, r.Code, r.Reason)
	}
	return string(b)
}

// AllowedFrom builds the allowed set from a guard. A nil guard yields an empty
// set, which is itself the answer: nothing is allowed.
func AllowedFrom(g *Guard) Allowed {
	if g == nil || g.Scope == nil {
		return Allowed{Targets: []string{}, Techniques: []string{}, Window: Window{State: "unknown"}}
	}
	a := Allowed{
		Engagement: g.Scope.Engagement,
		Targets:    append([]string{}, g.Scope.Targets...),
		Techniques: append([]string{}, g.Scope.Techniques...),
		Window: Window{
			StartsAt: g.Scope.StartsAt,
			EndsAt:   g.Scope.EndsAt,
			State:    g.State(),
		},
		Ports:     g.Scope.Ports,
		Deny:      append([]string{}, g.Scope.Deny...),
		Ambiguous: append([]string{}, g.Scope.Ambiguous...),
	}
	return a
}

// refuse builds a refusal with the guard's allowed set and a hint derived from
// the code. Hints are written as instructions the model can act on.
func (g *Guard) refuse(code Code, reason, target string) *Refusal {
	r := &Refusal{Code: code, Reason: reason, Target: target, Allowed: AllowedFrom(g)}
	r.Hint, r.Next = hintFor(code, g, target)
	return r
}

func hintFor(code Code, g *Guard, target string) (hint, next string) {
	switch code {
	case CodeNoScope:
		return "No engagement is loaded, so no security tool is registered and nothing can run.",
			"Ask the human to create a scope file (eino sec init), then run with --profile security --scope PATH."
	case CodeUnconfirmed:
		return "The scope file is a draft. A draft allows nothing until a person reviews it.",
			"Ask the human to review and confirm it: eino sec confirm --scope PATH --by NAME."
	case CodeBadTarget:
		return "The target is not a plain host, IP, CIDR or http(s) URL. Shell syntax, spaces and credentials are refused before anything runs.",
			"Give one bare host or IP, for example 10.0.0.5 or https://app.example.com."
	case CodeDenied:
		return "The target is on the scope's deny list. Deny beats allow.",
			"Do not test this target. If it should be allowed, ask the human to change the scope file."
	case CodeWindowNotOpen:
		return "The engagement window has not opened yet. Time is part of the authorization.",
			"Wait for the window, or ask the human to change starts_at in the scope file."
	case CodeDailyBudget:
		return "The engagement has spent the requests its scope allows for today. The cap is per local day and resets at midnight, and it is counted from the log, so every process on the same day sees the same number.",
			"Stop for today, or ask the human to raise max_requests_per_day in the scope file."
	case CodeWindowClosed:
		return "The engagement window has closed. Work outside it is unauthorized.",
			"Stop. Ask the human for a new window if the engagement is extended."
	case CodeTechnique:
		return "That kind of work is not in the scope's technique list.",
			"Use only: " + strings.Join(g.Techniques(), ", ") + "."
	case CodePorts:
		return "The port is outside the scope's port restriction.",
			"Use only ports " + g.Scope.Ports + "."
	case CodeOutOfScope:
		return "The target is not in the engagement. Scanning it would be unauthorized.",
			"Choose a target from the allowed set, or ask the human to expand the scope with sec_scope_request."
	case CodeUnresolved:
		return "The name did not resolve, so it cannot be checked against the scope. An unresolved target is not a target.",
			"Check the spelling, or give the IP address that the scope lists."
	case CodeRebinding:
		return "The name resolves into loopback, link-local or private space that this engagement does not cover. That is how DNS rebinding escapes a scope, so it is refused.",
			"Do not retry. If the address is legitimately in scope, ask the human to add it explicitly."
	case CodeAmbiguous:
		return "The importer could not read this entry with confidence, so it is not a target.",
			"Ask the human to write the intended target into the scope file by hand."
	case CodeNoPlan:
		return "No approved plan covers this step. Nothing runs before a human approves the plan.",
			"Propose a plan with sec_plan first and wait for approval."
	case CodePlanDeviation:
		return "This step is not the approved plan: the tool, target, technique or ports differ.",
			"Either follow the approved step, or propose the change so the human can approve the deviation."
	case CodeHumanOnly:
		return "This decision belongs to a person and cannot be taken automatically.",
			"Ask the human to run it themselves or to approve it interactively."
	case CodeBudget:
		return "Too many refusals in this turn. Retrying is not going to work.",
			"Stop and report what you tried and what the allowed set is."
	}
	return "Refused.", "Report the refusal and ask the human."
}

// Techniques returns the allowed techniques of the guard, or none.
func (g *Guard) Techniques() []string {
	if g == nil || g.Scope == nil {
		return nil
	}
	return g.Scope.Techniques
}

// Tracker counts refusals so a loop cannot run forever: the third attempt at
// the same code and target is not executed, and the fifth refusal in a turn
// freezes the scan tools until a person intervenes.
type Tracker struct {
	counts map[string]int
	total  int
	// Cap is the per-turn refusal budget. Zero means 5.
	Cap int
}

// NewTracker returns a tracker with the default budget.
func NewTracker() *Tracker { return &Tracker{counts: map[string]int{}, Cap: 5} }

// Note records a refusal and reports how many times this code and target have
// now been refused, and whether the caller must stop instead of executing.
func (t *Tracker) Note(code Code, target string) (repeat int, stop bool) {
	if t == nil {
		return 1, false
	}
	if t.counts == nil {
		t.counts = map[string]int{}
	}
	key := string(code) + "\x00" + strings.ToLower(strings.TrimSpace(target))
	t.counts[key]++
	t.total++
	repeat = t.counts[key]
	capN := t.Cap
	if capN <= 0 {
		capN = 5
	}
	return repeat, repeat >= 3 || t.total >= capN
}

// Total is how many refusals this tracker has seen.
func (t *Tracker) Total() int {
	if t == nil {
		return 0
	}
	return t.total
}

// Reset clears the per-turn state. It is called when a new turn starts.
func (t *Tracker) Reset() {
	if t == nil {
		return
	}
	t.counts = map[string]int{}
	t.total = 0
}

// Refuse is the no-guard case: the caller has no engagement, so every security
// action is refused with the same code.
func RefuseNoScope(what string) *Refusal {
	r := &Refusal{
		Code:    CodeNoScope,
		Reason:  fmt.Sprintf("no engagement scope is loaded, so %s cannot run", what),
		Allowed: Allowed{Targets: []string{}, Techniques: []string{}, Window: Window{State: "unknown"}},
	}
	r.Hint, r.Next = hintFor(CodeNoScope, nil, "")
	return r
}
