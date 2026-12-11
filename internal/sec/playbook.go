package sec

import (
	"fmt"
	"sort"
	"strings"
)

// The playbook is the structural half of the weak-model layer. It is not a
// prompt and it does not ask the model to behave: it decides what may run next
// and when the turn is over, and the loop obeys it.
//
// It exists because of two measured failures, both from the bench in
// docs/secbench.md:
//
//   - Turning a tool result into a true sentence. The 0.5B read "4 pages, 4
//     with input, 4 parameter names" and wrote ten findings it had invented.
//     The fix is to make the true next step the only one available: after a
//     discovery, the next call must be a proof on one of the parameters that
//     were actually found, and the model has to name the one it picked.
//   - Knowing when to stop. With room it repeats itself; with a hard stop it
//     ends cleanly. So the stop is structural: the number of turns after a
//     discovery is the number of parameters found, and the turn ends by itself
//     when they are spent or when one of them confirms.
//
// The summary at the end is built from the records, not written by the model.
// A model that invents findings never gets to write the closing paragraph.

// PlaybookSlack is how many turns beyond one-per-parameter the loop allows,
// so a malformed call can be corrected once instead of ending the run on it.
const PlaybookSlack = 2

// Playbook is the state one turn keeps after a discovery step.
type Playbook struct {
	off bool
	// page is the page the discovery read, for the summary.
	page string
	// params are the parameters the tool actually found, in the order it
	// listed them.
	params []string
	// proved is parameter → outcome, so a second attempt at the same one is
	// caught instead of counted.
	proved map[string]string
	// tried is parameter|class → outcome, so the layer never re-runs a class
	// the log already shows failed on that parameter.
	tried map[string]string
	// proofs and confirmed are counts the summary reads back.
	proofs    int
	confirmed int
	// turns is how many model turns have passed since the discovery.
	turns int
	// protocolFailures counts turns where the provider was asked for a tool
	// call and answered with prose anyway. It is a different fact from a model
	// that chose to stop, and the log has to keep them apart.
	protocolFailures int
	// declines counts turns where a proof was owed and the answer was prose.
	// The layer takes the call on the second one, never before.
	declines int
	// retries is how many times the loop has asked for the proof it is waiting
	// for. A model that answers with a paragraph instead of a tool call gets
	// one more chance with the parameter list in front of it, and then the turn
	// ends: repeating the ask is what makes a weak model ramble.
	retries int
	// done and why are the end state.
	done bool
	why  string
}

// NewPlaybook returns a playbook that is on.
func NewPlaybook() *Playbook {
	return &Playbook{proved: map[string]string{}, tried: map[string]string{}}
}

// Disable turns the playbook off for this session. It exists so the bench can
// measure the same binary with the layer on and off: an A/B that swaps the code
// as well as the behaviour proves nothing.
func (p *Playbook) Disable() {
	if p != nil {
		p.off = true
	}
}

// Enabled says whether the playbook is doing anything.
func (p *Playbook) Enabled() bool { return p != nil && !p.off }

// ObserveDiscovery is called by the discovery tool with what it actually found.
// A page with no inputs is an end state, not a dead end: there is nothing to
// prove and the turn is over.
func (p *Playbook) ObserveDiscovery(page string, params []string) {
	if !p.Enabled() {
		return
	}
	// The first page that offered inputs is the one the proofs are about. A
	// later page in the same step can be a 404 the model invented, and proving
	// that answers nothing: the ledger showed exactly that, seven classes run
	// against a page that did not exist.
	if p.page == "" || len(p.params) == 0 {
		p.page = page
	}
	if len(params) == 0 {
		p.done = true
		p.why = "the page offered no injectable input, so there was nothing to prove"
		return
	}
	for _, n := range params {
		if !p.has(n) {
			p.params = append(p.params, n)
		}
	}
	p.turns = 0
	p.done = false
	p.why = ""
}

func (p *Playbook) has(param string) bool {
	for _, n := range p.params {
		if n == param {
			return true
		}
	}
	return false
}

// Pending says a discovery result is waiting for a proof.
func (p *Playbook) Pending() bool {
	return p.Enabled() && !p.done && len(p.params) > 0
}

// Done says the turn has reached its end state and the loop should stop.
func (p *Playbook) Done() bool { return p.Enabled() && p.done }

// TurnBudget is how many model turns this discovery allows: one per parameter,
// plus slack to correct a malformed call.
func (p *Playbook) TurnBudget() int {
	if !p.Enabled() {
		return 0
	}
	return len(p.params) + PlaybookSlack
}

func (p *Playbook) unproved() []string {
	var out []string
	for _, n := range p.params {
		if _, ok := p.proved[n]; !ok {
			out = append(out, n)
		}
	}
	return out
}

// Check is the gate: may this call run, given the discovery on the table?
// A refusal comes back as words the model can act on, naming the parameters it
// actually has to choose from.
func (p *Playbook) Check(tool string, args map[string]any) (bool, string) {
	if !p.Pending() {
		return true, ""
	}
	list := strings.Join(p.params, ", ")
	switch tool {
	case "sec_proof":
		param := playbookArg(args, "param")
		if param == "" {
			return false, "name the parameter: the page offered " + list + ". Put one of those names in \"param\"."
		}
		if !p.has(param) {
			return false, fmt.Sprintf("%q is not a parameter the page offered. It offered: %s. Pick one of those.", param, list)
		}
		if _, seen := p.proved[param]; seen {
			if rest := p.unproved(); len(rest) > 0 {
				return false, fmt.Sprintf("%s was already proved. The ones left are: %s.", param, strings.Join(rest, ", "))
			}
			return true, ""
		}
		why := playbookArg(args, "why")
		if !strings.Contains(strings.ToLower(why), strings.ToLower(param)) {
			return false, fmt.Sprintf("say which parameter you picked and why in \"why\", naming it. For example: \"why\": %q.",
				"proving "+param+" because the form posts it into the query")
		}
		return true, ""
	case "sec_note", "sec_resume", "sec_findings", "sec_report", "sec_coverage":
		// Reading and recording do not break the chain: they do not send a
		// payload and they do not answer the question the discovery asked.
		return true, ""
	}
	return false, "a discovery result is on the table: the next step is sec_proof on one of the parameters it listed (" + list + "). " +
		"Nothing else runs until that is done."
}

// playbookArg reads a string argument without pulling the tools package in.
func playbookArg(args map[string]any, name string) string {
	if args == nil {
		return ""
	}
	if v, ok := args[name].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// ObserveProof records one proof attempt and decides whether that was the last
// one. A confirmation ends the turn: there is nothing left to look for on this
// page that would be worth more requests.
func (p *Playbook) ObserveProof(param, class, outcome string) {
	if !p.Enabled() {
		return
	}
	if param == "" {
		return
	}
	// The count is of attempts, not of attempts-before-the-turn-ended: the
	// layer can run seven classes after the playbook has already decided the
	// turn is over, and a summary that says "1 proof attempted" after seven is
	// a number nobody can reproduce.
	p.proofs++
	if outcome == OutcomeConfirmed || outcome == OutcomeLikely {
		// Counted before the done check: the layer keeps working after the
		// playbook has decided the turn is over, and a summary that says "0
		// confirmed" next to a stored finding is a number nobody can reproduce.
		p.confirmed++
	}
	if p.done {
		if class != "" {
			p.tried[param+"|"+class] = outcome
		}
		return
	}
	p.proved[param] = outcome
	if class != "" {
		p.tried[param+"|"+class] = outcome
	}
	if outcome == OutcomeConfirmed || outcome == OutcomeLikely {
		p.finish("confirmed " + param)
		return
	}
	if len(p.unproved()) == 0 {
		p.finish("every parameter the page offered was proved and none of them confirmed")
	}
}

// ObserveTurn counts one model turn spent since the discovery, and ends the
// turn when the budget is gone. This is the structural stop: nothing asks the
// model to stop, the loop simply has no more turns to give.
func (p *Playbook) ObserveTurn() {
	if !p.Enabled() || p.done || len(p.params) == 0 {
		return
	}
	p.turns++
	if p.turns > p.TurnBudget() {
		p.finish("the turn budget was spent without a proof")
	}
}

// FallbackClassOrder is the order the layer tries classes in when it has to
// make the call itself. It is alphabetical on purpose: any other order would be
// a guess about the target dressed up as a heuristic, and the point of the
// fallback is to be declared rather than clever.
var FallbackClassOrder = []string{
	ProofCMDI, ProofCORS, ProofDifferential, ProofEcho, ProofRedirect, ProofSSTI, ProofTraversal,
}

// ObserveDecline records one turn where a proof was owed and prose came back.
func (p *Playbook) ObserveDecline() {
	if p == nil {
		return
	}
	p.declines++
}

// Declines is how many times the model declined a proof it owed.
func (p *Playbook) Declines() int {
	if p == nil {
		return 0
	}
	return p.declines
}

// FallbackDue says the layer may make the call itself: a proof is owed, the
// model has declined twice, and the turn has not ended.
func (p *Playbook) FallbackDue() bool {
	return p.Pending() && p.declines >= 2
}

// Retry says whether the loop may ask once more for the proof it is waiting
// for. It is true the first time and false afterwards.
func (p *Playbook) Retry() bool {
	if !p.Pending() {
		return false
	}
	if p.retries >= 1 {
		return false
	}
	p.retries++
	return true
}

// NextStep is the one sentence the loop puts in front of a model that answered
// without calling a tool: what to call, on which parameter, and why the answer
// it just gave is not a result.
func (p *Playbook) NextStep() string {
	if !p.Pending() {
		return ""
	}
	list := strings.Join(p.unproved(), ", ")
	if list == "" {
		list = strings.Join(p.params, ", ")
	}
	return fmt.Sprintf("You answered without calling a tool. Nothing is a result until a proof runs: "+
		"the page offered %s, and the next call is sec_proof with param set to one of them and why naming it. "+
		"Call sec_proof now on one of: %s.", Plural(len(p.params), "parameter", "parameters"), list)
}

// ProtocolFailure records that a required tool call came back as prose.
func (p *Playbook) ProtocolFailure() {
	if p == nil {
		return
	}
	p.protocolFailures++
}

// Turns is how many model turns have passed since the discovery.
func (p *Playbook) Turns() int {
	if p == nil {
		return 0
	}
	return p.turns
}

// Why is the end-state reason, empty while the turn is still open.
func (p *Playbook) Why() string {
	if p == nil {
		return ""
	}
	return p.why
}

// HasDiscovery says whether any page has been read for this turn. It is how the
// loop knows the model produced no discovery at all and the layer has to do it.
func (p *Playbook) HasDiscovery() bool {
	return p != nil && p.page != ""
}

// Page is the page the last discovery read.
func (p *Playbook) Page() string {
	if p == nil {
		return ""
	}
	return p.page
}

// Params is the parameters the page offered, in the order the tool listed them.
func (p *Playbook) Params() []string {
	if p == nil {
		return nil
	}
	return append([]string{}, p.params...)
}

// NextParam is the first parameter nothing has been proved on yet, or empty.
func (p *Playbook) NextParam() string {
	if p == nil {
		return ""
	}
	if rest := p.unproved(); len(rest) > 0 {
		return rest[0]
	}
	return ""
}

// TriedClass reports whether this class already ran on this parameter, so the
// layer does not spend a request repeating a question the log answered.
// UntriedClasses is the declared classes the log holds no answer for on this
// parameter, in the order given. It is the list coverage completion runs when a
// plan declares itself finished: a class the log already answered is never run
// again, whichever answer it gave.
func (p *Playbook) UntriedClasses(param string, order []string) []string {
	if p == nil {
		return nil
	}
	var out []string
	for _, class := range order {
		if _, ok := p.tried[param+"|"+class]; !ok {
			out = append(out, class)
		}
	}
	return out
}

// ConfirmedOn says whether any class already confirmed on this parameter. A
// parameter with a confirmation is found, and coverage completion leaves it
// alone: running the rest of the order on it would add findings to a row that
// already has one.
func (p *Playbook) ConfirmedOn(param string) bool {
	if p == nil {
		return false
	}
	for k, outcome := range p.tried {
		if !strings.HasPrefix(k, param+"|") {
			continue
		}
		if outcome == OutcomeConfirmed || outcome == OutcomeLikely {
			return true
		}
	}
	return false
}

func (p *Playbook) TriedClass(param, class string) bool {
	if p == nil {
		return false
	}
	_, ok := p.tried[param+"|"+class]
	return ok
}

// Finish ends the turn with a reason of the caller's choosing.
func (p *Playbook) Finish(why string) { p.finish(why) }

func (p *Playbook) finish(why string) {
	if !p.Enabled() || p.done {
		return
	}
	p.done = true
	p.why = why
}

// Summary is the true sentence about what happened, built from what was
// recorded: the page, the parameters it offered, what was proved, what came of
// it and why the turn ended. The model never writes this.
func (p *Playbook) Summary() string {
	if !p.Enabled() || !p.done {
		return ""
	}
	var b strings.Builder
	b.WriteString("playbook end state: ")
	if p.page != "" {
		fmt.Fprintf(&b, "%s offered %s", p.page, Plural(len(p.params), "parameter", "parameters"))
		if len(p.params) > 0 {
			list := append([]string{}, p.params...)
			sort.Strings(list)
			fmt.Fprintf(&b, " (%s)", strings.Join(list, ", "))
		}
	} else {
		b.WriteString("no page was read")
	}
	fmt.Fprintf(&b, "; %s attempted, %d confirmed", Plural(p.proofs, "proof", "proofs"), p.confirmed)
	if p.declines > 0 {
		fmt.Fprintf(&b, "; the model declined %s", Plural(p.declines, "time", "times"))
	}
	if p.protocolFailures > 0 {
		fmt.Fprintf(&b, "; %s ignored a required tool call", Plural(p.protocolFailures, "turn", "turns"))
	}
	if p.why != "" {
		// A sentence written before the last confirmation can say "none of them
		// confirmed" next to a stored finding: the layer keeps working after the
		// playbook decides the turn is over. The count wins; the sentence is
		// replaced rather than printed against it.
		if p.confirmed > 0 && strings.Contains(p.why, "none of them confirmed") {
			b.WriteString(fmt.Sprintf("; confirmed on %s", Plural(p.confirmed, "parameter", "parameters")))
		} else {
			b.WriteString("; " + p.why)
		}
	}
	b.WriteString(".")
	return b.String()
}
