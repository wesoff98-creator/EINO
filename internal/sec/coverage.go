package sec

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// The coverage ledger answers one question per target and per activity: what was
// actually exercised, with how many requests, on how many inputs, what came out
// of it, and - for everything that was not exercised - why not.
//
// Every number here is counted from runs.jsonl and findings.jsonl. A coverage
// line that no record backs is a bug in this file, not a rounding: the whole
// point of the ledger is that "we found nothing" and "we did not look" stop
// being the same sentence.

// The state of one (target, activity) pair.
const (
	// CovFound: it ran and produced at least one finding.
	CovFound = "found"
	// CovTested: it ran against every input that was found, and confirmed
	// nothing. This is a result.
	CovTested = "tested"
	// CovPartial: it ran, but something was left: an input found and never
	// probed, a run the log has no result for, or a class that spent its request
	// budget before it could decide.
	CovPartial = "partial"
	// CovNothingToTest: the page was read and offered no injectable input, so
	// there was nothing to send. This is not the same as CovTested.
	CovNothingToTest = "nothing-to-test"
	// CovBlocked: the guard refused it, or the tool failed, or it timed out.
	CovBlocked = "blocked"
	// CovSkipped: nothing in the log says it was tried.
	CovSkipped = "skipped"
)

// CoverageCell is one (target, activity) pair with the numbers behind its state.
type CoverageCell struct {
	Target   string `json:"target"`
	Activity string `json:"activity"`
	State    string `json:"state"`
	// Reason is why the cell is in that state, in one line. A state without a
	// reason is a verdict, and this ledger does not issue verdicts.
	Reason    string   `json:"reason,omitempty"`
	Runs      int      `json:"runs"`
	LocalRuns int      `json:"local_runs,omitempty"`
	Requests  int      `json:"requests"`
	Found     int      `json:"params_found"`
	Probed    []string `json:"params_probed,omitempty"`
	Unprobed  []string `json:"params_unprobed,omitempty"`
	Findings  int      `json:"findings"`
	// RequestsUncounted marks a cell whose work was done by an external tool: it
	// sent packets, but how many is not knowable from this process, and printing
	// "0 req" would say it sent nothing. The row says n/a instead.
	RequestsUncounted bool           `json:"requests_uncounted,omitempty"`
	Outcomes          map[string]int `json:"outcomes,omitempty"`
}

// Exercised reports whether a request actually went out for this pair. A refusal
// is not an exercise, and neither is an empty page.
func (c CoverageCell) Exercised() bool {
	switch c.State {
	case CovFound, CovTested, CovPartial:
		return true
	}
	return false
}

// CoverageTarget is one target with its own numbers and its cells.
type CoverageTarget struct {
	Target   string   `json:"target"`
	Runs     int      `json:"runs"`
	Requests int      `json:"requests"`
	Pages    int      `json:"pages"`
	Params   []string `json:"params,omitempty"`
	// Discovered says a discovery run read this target. Zero pages and zero
	// parameters mean different things before that run and after it: before it
	// nobody looked, after it the page offered nothing.
	Discovered bool `json:"discovered"`

	Cells []CoverageCell `json:"cells"`
	// Refusals are target-level refusals: the guard refused the target itself,
	// before any class was involved.
	Refusals []string `json:"refusals,omitempty"`
}

// Coverage is the whole ledger.
type Coverage struct {
	Engagement string           `json:"engagement"`
	Targets    []CoverageTarget `json:"targets"`
	// Opened are the classes this engagement opened, in catalogue order.
	Opened []string `json:"opened_classes"`
	// Closed are the classes the scope never opened. Nothing was tested against
	// them, and that is a scope decision, not a result.
	Closed []string `json:"closed_classes,omitempty"`
	// RefusedInCode are the two classes no grant opens.
	RefusedInCode []string `json:"refused_in_code,omitempty"`

	Cells            int `json:"cells"`
	Exercised        int `json:"cells_exercised"`
	Untested         int `json:"cells_untested"`
	WithFindings     int `json:"cells_with_findings"`
	ExercisedClasses int `json:"classes_exercised"`
	Requests         int `json:"requests"`
	// Summary is the one sentence a client can quote, built from the counts.
	Summary string `json:"summary"`
	// Retests and RetestRequests are the re-checks, kept out of the cells.
	Retests        int `json:"retest_runs"`
	RetestRequests int `json:"retest_requests"`
	// LocalRuns are the runs that were local passes: they ran because the
	// target was local, not because a scope covered it. The report prints this
	// next to the authorised count so a reader never has to guess which is
	// which, and the number grows once any binary can be run.
	LocalRuns int `json:"local_runs"`
	// AuthorisedRuns are the runs a signed scope covered.
	AuthorisedRuns int `json:"authorised_runs"`
	// Flags are places where the log disagrees with itself or with the scope.
	// They are not coverage; they are reasons to trust the numbers less, and
	// they are printed when they exist rather than swallowed.
	Flags []string `json:"flags,omitempty"`
}

// covRun is one tool invocation read back from the log.
type covRun struct {
	Seq      int64
	Tool     string
	Class    string
	Target   string
	URL      string
	Param    string
	Requests int
	Counted  int
	Finished bool
	Local    bool
	Outcome  string
	Exit     *int
	Detail   string
}

func (r *covRun) activity() string {
	if r.Class != "" {
		return r.Class
	}
	return r.Tool
}

// covRefusal is one refusal read back from the log.
type covRefusal struct {
	Seq      int64
	Target   string
	Activity string
	Reason   string
}

// BuildCoverage turns the engagement's records and findings into the ledger. It
// reads nothing else: no model claim, no plan text, no summary.
func BuildCoverage(g *Guard, records []Record, findings []Finding) *Coverage {
	c := &Coverage{}
	var sc *Scope
	if g != nil {
		sc = g.Scope
	}
	if sc != nil {
		c.Engagement = sc.Engagement
	}
	c.Opened, c.Closed, c.RefusedInCode = classSets(sc)

	var (
		runs       []*covRun
		open       []*covRun
		refusals   []covRefusal
		discPages  = map[string][]Discovery{}
		discParam  = map[string][]string{}
		discovered = map[string]bool{}
		targets    = map[string]bool{}
	)
	scopeHosts := map[string]bool{}
	if sc != nil {
		for _, t := range sc.Targets {
			if h, ok := singleHost(t); ok {
				targets[h] = true
				scopeHosts[h] = true
			}
		}
	}

	// One pass over the log, in order. A request line belongs to the run that was
	// open when it was written: the CLI is one process doing one thing at a
	// time, so the run before it is the run that sent it, and a request with no
	// open run is a broken log rather than an unattributed request.
	for _, rec := range records {
		// A retest re-checks a finding that is already in the ledger. Counting
		// its requests in the cell that produced the finding would make the
		// coverage numbers grow every time somebody looks again, so it is
		// counted on its own line instead.
		if rec.Tool == retestTool {
			switch rec.Kind {
			case KindRun:
				c.Retests++
			case KindRequest:
				c.RetestRequests++
			}
			continue
		}
		switch rec.Kind {
		case KindRun:
			r := &covRun{Seq: rec.Seq, Tool: rec.Tool, Class: rec.Class, Target: normTarget(rec.Target), URL: rec.URL, Param: rec.Param, Local: rec.Local}
			if rec.Local {
				c.LocalRuns++
			} else {
				c.AuthorisedRuns++
			}
			if rec.Tool == "sec_proof" {
				classFromArgv(r, rec.Argv)
			}
			runs = append(runs, r)
			open = append(open, r)
			if r.Target != "" {
				targets[r.Target] = true
			}
		case KindRequest:
			if len(open) == 0 {
				c.Flags = append(c.Flags, fmt.Sprintf("request line seq %d has no run before it in %s", rec.Seq, AuditPathFor(".")))
				continue
			}
			cur := open[len(open)-1]
			cur.Counted++
			if h := normTarget(rec.Target); h != "" {
				targets[h] = true
			}
		case KindResult:
			var r *covRun
			if rec.RunSeq > 0 {
				for i := len(runs) - 1; i >= 0; i-- {
					if runs[i].Seq == rec.RunSeq {
						r = runs[i]
						break
					}
				}
			} else {
				// A log written before results carried the run they close: the
				// one process does one thing at a time, so the newest open run of
				// the same tool is the one this result belongs to.
				for i := len(open) - 1; i >= 0; i-- {
					if open[i].Tool == rec.Tool {
						r = open[i]
						break
					}
				}
			}
			if r == nil {
				if rec.Exit != nil && *rec.Exit == -1 {
					refusals = append(refusals, covRefusal{Seq: rec.Seq, Target: normTarget(rec.Target), Activity: rec.Class, Reason: strings.TrimPrefix(rec.Detail, "refused: ")})
					if h := normTarget(rec.Target); h != "" {
						targets[h] = true
					}
				}
				continue
			}
			r.Finished = true
			r.Outcome = rec.Outcome
			r.Exit = rec.Exit
			r.Detail = rec.Detail
			if rec.Requests > 0 {
				r.Requests = rec.Requests
			}
			for i, cand := range open {
				if cand == r {
					open = append(open[:i], open[i+1:]...)
					break
				}
			}
		case KindRefusal:
			refusals = append(refusals, covRefusal{Seq: rec.Seq, Target: normTarget(rec.Target), Activity: rec.Class, Reason: strings.TrimPrefix(rec.Detail, string(rec.Class)+": ")})
			if h := normTarget(rec.Target); h != "" {
				targets[h] = true
			}
		case KindDiscover:
			d := Discovery{URL: rec.URL, Params: make([]Param, 0, len(rec.Params))}
			for _, name := range rec.Params {
				d.Params = append(d.Params, Param{Name: name, Where: ParamQuery})
			}
			h := normTarget(rec.Target)
			discPages[h] = append(discPages[h], d)
			discParam[h] = append(discParam[h], rec.Params...)
			discovered[h] = true
			if h != "" {
				targets[h] = true
			}
		}
	}

	// The requests a run says it spent are the proof's own count; the request
	// lines are the log's. When the two disagree, one of them is wrong and the
	// ledger says so instead of picking the prettier one.
	for _, r := range runs {
		if !r.Finished {
			c.Flags = append(c.Flags, fmt.Sprintf("run seq %d (%s on %s) has no result line: it stopped before it finished", r.Seq, r.activity(), r.Target))
			continue
		}
		if r.Requests > 0 && r.Counted > 0 && r.Requests != r.Counted {
			c.Flags = append(c.Flags, fmt.Sprintf("run seq %d (%s) says it spent %d request(s); the log holds %d request line(s) for it", r.Seq, r.activity(), r.Requests, r.Counted))
		}
		if r.Requests == 0 {
			r.Requests = r.Counted
		}
	}

	// A class the scope never opened has no business having run.
	for _, r := range runs {
		if r.Class == "" {
			continue
		}
		if !containsFold(c.Opened, r.Class) && !containsFold(c.RefusedInCode, r.Class) {
			c.Flags = append(c.Flags, fmt.Sprintf("the log has a run for %s (seq %d) but the scope does not open it", r.Class, r.Seq))
		}
	}

	findingsBy := map[string]int{}
	for _, f := range findings {
		act := ClassOfFinding(f)
		if act == "" {
			act = f.Tool
		}
		findingsBy[normTarget(f.Target)+"\x00"+act]++
	}

	// Activities: the classes the scope opened, then anything the log shows that
	// is not one of them. Closed classes are not columns; they get one line.
	activities := append([]string{}, c.Opened...)
	extra := map[string]bool{}
	for _, r := range runs {
		a := r.activity()
		if a != "" && !containsFold(activities, a) && !extra[a] {
			extra[a] = true
			activities = append(activities, a)
		}
	}
	for _, rf := range refusals {
		if rf.Activity != "" && !containsFold(activities, rf.Activity) && !extra[rf.Activity] {
			extra[rf.Activity] = true
			activities = append(activities, rf.Activity)
		}
	}
	sort.Strings(activities[len(c.Opened):])

	names := make([]string, 0, len(targets))
	for t := range targets {
		names = append(names, t)
	}
	sort.Strings(names)

	for _, t := range names {
		ct := CoverageTarget{Target: t, Params: ParamNames(paramList(discParam[t])), Cells: []CoverageCell{}}
		ct.Pages = len(discPages[t])
		ct.Discovered = discovered[t]
		seenRefusal := map[string]bool{}
		for _, rf := range refusals {
			if rf.Target != t || rf.Activity != "" {
				continue
			}
			if !seenRefusal[rf.Reason] {
				seenRefusal[rf.Reason] = true
				ct.Refusals = append(ct.Refusals, rf.Reason)
			}
		}
		// A host that appears only because the guard refused it is a refusal
		// line, not a row of twelve "never tried" cells: nothing was ever going
		// to run there.
		hostRuns := 0
		for _, r := range runs {
			if r.Target == t {
				hostRuns++
			}
		}
		if !scopeHosts[t] && hostRuns == 0 && ct.Pages == 0 {
			c.Targets = append(c.Targets, ct)
			continue
		}
		for _, a := range activities {
			cell := buildCell(t, a, runs, refusals, findingsBy, ct.Params, len(discPages[t]), ct.Discovered, c.Opened)
			ct.Cells = append(ct.Cells, cell)
			ct.Runs += cell.Runs
			ct.Requests += cell.Requests
			c.Requests += cell.Requests
			// The sentence a client quotes counts classes, because that is what
			// the scope opened. A scan tool's row is in the table and in the gaps
			// list, but "12 classes opened, 2 exercised" must not be moved by
			// counting nmap as a thirteenth.
			if !isProofClass(a) {
				continue
			}
			c.Cells++
			if cell.Exercised() {
				c.Exercised++
			} else {
				c.Untested++
			}
			if cell.Findings > 0 {
				c.WithFindings++
			}
		}
		c.Targets = append(c.Targets, ct)
	}

	// How many opened classes were exercised anywhere. This is the number in the
	// sentence a client quotes, so it is counted, not estimated.
	used := map[string]bool{}
	for _, ct := range c.Targets {
		for _, cell := range ct.Cells {
			if cell.Exercised() && containsFold(c.Opened, cell.Activity) {
				used[strings.ToLower(cell.Activity)] = true
			}
		}
	}
	c.ExercisedClasses = len(used)
	c.Summary = coverageSummary(c)
	return c
}

// buildCell decides one cell from the records that mention that pair.
func buildCell(target, activity string, runs []*covRun, refusals []covRefusal, findings map[string]int, params []string, pages int, discovered bool, opened []string) CoverageCell {
	cell := CoverageCell{Target: target, Activity: activity, Found: len(params)}
	var (
		probed   = map[string]bool{}
		outcomes = map[string]int{}
		unfin    []int64
		budget   bool
		refused  []string
		decided  bool
	)
	for _, r := range runs {
		if r.Target != target || r.activity() != activity {
			continue
		}
		cell.Runs++
		cell.Requests += r.Requests
		if r.Param != "" {
			probed[r.Param] = true
		}
		if !r.Finished {
			unfin = append(unfin, r.Seq)
			continue
		}
		if r.Outcome != "" {
			outcomes[r.Outcome]++
		}
		switch r.Outcome {
		case OutcomeRanOut:
			budget = true
		case OutcomeRefused:
			refused = append(refused, strings.TrimSpace(r.Detail))
		default:
			if r.Outcome != "" {
				// The run reached a verdict of its own. A refusal earlier in the
				// same cell is then a note, not the state: calling the cell
				// "blocked" while its requests went out and came back would say
				// nothing was tested when something was.
				decided = true
			}
		}
		// A scan that failed is not a scan that found nothing.
		if r.Outcome == "" && r.Exit != nil && *r.Exit != 0 {
			refused = append(refused, firstLine(strings.TrimSpace(r.Detail)))
		}
	}
	for _, rf := range refusals {
		if rf.Target == target && rf.Activity == activity {
			refused = append(refused, rf.Reason)
		}
	}
	cell.Probed = sortedKeys(probed)
	for _, p := range params {
		if !probed[p] {
			cell.Unprobed = append(cell.Unprobed, p)
		}
	}
	if len(outcomes) > 0 {
		cell.Outcomes = outcomes
	}
	cell.Findings = findings[target+"\x00"+activity]
	// An external tool's requests are its own: the ledger can see that it ran
	// and what it exited with, not how many packets it sent. A cell that ran
	// such a tool with no request lines says n/a rather than 0.
	if cell.Requests == 0 && cell.Runs > 0 && uncountedRequests(activity) {
		cell.RequestsUncounted = true
	}

	switch {
	// A finding is itself a record: it is the evidence that this pair was
	// exercised, so it stands on its own even if the run line that produced it
	// is missing from the log.
	case cell.Findings > 0:
		cell.State = CovFound
		cell.Reason = fmt.Sprintf("%d finding(s) from %d run(s)", cell.Findings, cell.Runs)
	case cell.Runs > 0 && len(unfin) > 0:
		cell.State = CovPartial
		cell.Reason = fmt.Sprintf("run seq %s has no result line in the log, so what it saw is unknown", joinSeqs(unfin))
	case cell.Runs > 0 && len(refused) > 0 && !decided:
		cell.State = CovBlocked
		cell.Reason = strings.Join(dedupe(refused), "; ")
	case cell.Runs > 0 && budget:
		cell.State = CovPartial
		cell.Reason = "the class spent its request budget before it could decide"
	case cell.Runs > 0 && len(cell.Unprobed) > 0:
		cell.State = CovPartial
		cell.Reason = fmt.Sprintf("%d of %d parameter(s) found on this target were never probed: %s",
			len(cell.Unprobed), cell.Found, strings.Join(cell.Unprobed, ", "))
	case cell.Runs > 0 && len(cell.Probed) == 0 && needsParam(activity) && len(params) > 0:
		cell.State = CovPartial
		cell.Reason = fmt.Sprintf("it ran %d time(s) without naming which parameter it tested", cell.Runs)
	case cell.Runs > 0:
		cell.State = CovTested
		if len(cell.Probed) > 0 {
			cell.Reason = fmt.Sprintf("%d parameter(s) probed, nothing confirmed", len(cell.Probed))
		} else {
			cell.Reason = fmt.Sprintf("%d run(s), nothing confirmed", cell.Runs)
		}
		if len(refused) > 0 {
			cell.Reason += fmt.Sprintf("; an earlier attempt was refused: %s", strings.Join(dedupe(refused), "; "))
		}
	case len(refused) > 0:
		cell.State = CovBlocked
		cell.Reason = strings.Join(dedupe(refused), "; ")
	case isProofClass(activity) && !containsFold(opened, activity):
		cell.State = CovBlocked
		cell.Reason = fmt.Sprintf("the scope does not open %s", activity)
	case pages > 0 && len(params) == 0:
		cell.State = CovNothingToTest
		cell.Reason = fmt.Sprintf("discovery read %d page(s) on this target and found no injectable parameter", pages)
	case pages > 0:
		cell.State = CovSkipped
		cell.Reason = fmt.Sprintf("never tried on this target, and %d parameter(s) were found there and left alone", len(params))
	case !discovered:
		// Nothing was tried and nobody looked for an input either. "No record of
		// any work" hides the one actionable fact: the discovery step never ran.
		cell.State = CovSkipped
		cell.Reason = "no discovery run on this target, so no input was known to send to"
	default:
		cell.State = CovSkipped
		cell.Reason = "no record of any work on this target"
	}
	return cell
}

// uncountedRequests reports whether a tool's request count cannot be known from
// this process. A wrapped scanner sends its own traffic; a proof or a crawl goes
// through our client and every request is a line in the log.
func uncountedRequests(activity string) bool {
	switch activity {
	case "nmap", "nmap_scan", "httpx", "httpx_probe", "ffuf", "ffuf_fuzz", "nuclei", "nuclei_scan", "sec_run":
		return true
	}
	return false
}

func needsParam(activity string) bool { return NeedsParam(activity) }

// isProofClass keeps a tool name (nmap, httpx) out of the rule that only makes
// sense for a payload class: a tool is not something the scope opens or closes.
func isProofClass(activity string) bool { return strings.HasPrefix(activity, "proof.") }

// classSets splits the catalogue into what this engagement opened, what it never
// opened, and what no grant can open.
func classSets(sc *Scope) (opened, closed, refused []string) {
	refused = append(refused, RefusedProofClasses...)
	in := map[string]bool{}
	// A scope that names its classes opens exactly those, and the ledger has to
	// say so: it is read side by side with the run log, and a ledger that counts
	// twelve classes a one-class signature never opened is a lie about the
	// permission.
	if sc != nil && !allowsProofTechnique(sc.Techniques) {
		// The techniques cannot run a proof at all, so no class is open: a
		// ledger that counted twelve of them would describe a permission the
		// scope does not carry.
	} else if sc != nil && len(sc.PayloadClasses) > 0 {
		for _, c := range sc.PayloadClasses {
			if containsFold(RefusedProofClasses, c) {
				continue
			}
			in[strings.ToLower(strings.TrimSpace(c))] = true
		}
	} else {
		for _, c := range OpenProofClasses {
			in[strings.ToLower(c)] = true
		}
		if sc != nil {
			for _, c := range sc.PayloadClasses {
				in[strings.ToLower(strings.TrimSpace(c))] = true
			}
		}
	}
	for _, c := range AllProofClasses() {
		if containsFold(RefusedProofClasses, c) {
			continue
		}
		if in[strings.ToLower(c)] {
			opened = append(opened, c)
		} else {
			closed = append(closed, c)
		}
	}
	return opened, closed, refused
}

// coverageSummary is the sentence a client can quote. It counts, it does not
// describe: every number in it comes from the cells above it.
func coverageSummary(c *Coverage) string {
	if c.Cells == 0 {
		return "مفيش أي فحص مسجّل: مفيش تارجت ومفيش فئة، فمفيش تغطية تتكلم عنها."
	}
	// Targets are counted as the ones the ledger holds cells for: a host that
	// only a refusal names is a refusal, not a target that was covered.
	targets := 0
	for _, t := range c.Targets {
		if len(t.Cells) > 0 {
			targets++
		}
	}
	return fmt.Sprintf("اتجربت %d من %d فئة مفتوحة على %d تارجت: %d زوج (تارجت × فئة) اتنفذ فعلاً، و%d زوج لسه من غير اختبار، والسبب مكتوب مع كل واحد.",
		c.ExercisedClasses, len(c.Opened), targets, c.Exercised, c.Untested)
}

// RenderCoverage is the terminal view of the ledger, for `eino sec coverage`.
func RenderCoverage(c *Coverage) []string {
	if c == nil {
		return []string{"no coverage ledger"}
	}
	out := []string{
		fmt.Sprintf("coverage: %s — %d target(s), %d opened class(es), %d closed",
			orDash(c.Engagement), len(c.Targets), len(c.Opened), len(c.Closed)),
		fmt.Sprintf("cells: %d — exercised %d, untested %d, with findings %d; %d request(s) in all",
			c.Cells, c.Exercised, c.Untested, c.WithFindings, c.Requests),
		"summary: " + c.Summary,
	}
	if c.LocalRuns > 0 {
		out = append(out, fmt.Sprintf("runs: %d covered by a signed scope, %d local pass(es) that no scope covers",
			c.AuthorisedRuns, c.LocalRuns))
	}
	for _, f := range c.Flags {
		out = append(out, "! "+f)
	}
	if c.Retests > 0 {
		out = append(out, fmt.Sprintf("retest: %d run(s), %d request(s) — counted here, not in the cells above", c.Retests, c.RetestRequests))
	}
	for _, t := range c.Targets {
		head := fmt.Sprintf("%s — %d run(s), %d request(s)", t.Target, t.Runs, t.Requests)
		if t.Discovered {
			head += fmt.Sprintf(", %d page(s), %d parameter(s)", t.Pages, len(t.Params))
		} else {
			head += ", no discovery run"
		}
		out = append(out, "", head)
		for _, r := range t.Refusals {
			out = append(out, "  the guard refused this target: "+r)
		}
		for _, cell := range t.Cells {
			out = append(out, fmt.Sprintf("  %-18s %-15s %s", cell.Activity, cell.State, coverageNumbersTerm(cell)))
			if cell.Reason != "" {
				out = append(out, "      "+cell.Reason)
			}
		}
	}
	if len(c.Closed) > 0 {
		out = append(out, "", fmt.Sprintf("closed in this scope (%d), nothing was tested against them: %s",
			len(c.Closed), strings.Join(c.Closed, ", ")))
	}
	if len(c.RefusedInCode) > 0 {
		out = append(out, fmt.Sprintf("refused in code, no grant opens them: %s", strings.Join(c.RefusedInCode, ", ")))
	}
	// One place, one rule: the terminal prints what a person would write, not
	// "1 run(s)".
	return PluralizeLines(out)
}

// coverageNumbersTerm is the terminal's numeric column. The report has its own
// Arabic one; both read the same three counts off the same cell.
func coverageNumbersTerm(cell CoverageCell) string {
	params := "—"
	switch {
	case cell.Found > 0:
		params = fmt.Sprintf("%d/%d", len(cell.Probed), cell.Found)
	case len(cell.Probed) > 0:
		// No discovery run, so there is no denominator. A fraction with a zero
		// under it reads as broken arithmetic; the count on its own does not.
		params = fmt.Sprintf("%d probed", len(cell.Probed))
	}
	req := fmt.Sprintf("%d req", cell.Requests)
	if cell.RequestsUncounted {
		req = "req n/a"
	}
	return fmt.Sprintf("%s · %s params · %d finding(s)", req, params, cell.Findings)
}

// normTarget is the host a record is about, as the ledger keys it. A record
// written by a tool that put the whole URL in the target field names the same
// machine the scope entry names; keying on the raw string would give that
// machine a second row and a bogus "the scope does not open it" flag.
func normTarget(s string) string {
	if h, ok := singleHost(s); ok {
		return h
	}
	return strings.TrimSpace(s)
}

// singleHost returns the host of an entry that names one machine: a scope entry,
// a target field, or a whole URL. A range is not one - a CIDR covers hosts the
// ledger has no record of, and listing it as a target would make every cell under
// it look skipped.
func singleHost(entry string) (string, bool) {
	e := strings.TrimSpace(entry)
	if e == "" {
		return "", false
	}
	if i := strings.Index(e, "://"); i >= 0 {
		e = e[i+3:]
		if j := strings.IndexAny(e, "/?#"); j >= 0 {
			e = e[:j]
		}
	} else {
		if i := strings.Index(e, "/"); i >= 0 {
			// A CIDR is a range; anything else with a slash is a path on one
			// host, and the host is what this returns.
			if _, _, err := net.ParseCIDR(e); err == nil {
				return "", false
			}
			e = e[:i]
		}
		if j := strings.IndexAny(e, "?#"); j >= 0 {
			e = e[:j]
		}
	}
	if i := strings.LastIndex(e, ":"); i > 0 && !strings.Contains(e[i:], "]") {
		if _, err := parsePort(e[i+1:]); err == nil {
			e = e[:i]
		}
	}
	e = strings.Trim(e, "[]")
	if e == "" {
		return "", false
	}
	return e, true
}

func parsePort(s string) (int, error) {
	var n int
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("not a number")
		}
		n = n*10 + int(r-'0')
	}
	return n, nil
}

func paramList(names []string) []Param {
	out := make([]Param, 0, len(names))
	for _, n := range names {
		out = append(out, Param{Name: n})
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func joinSeqs(in []int64) string {
	var b strings.Builder
	for i, n := range in {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%d", n)
	}
	return b.String()
}

// classFromArgv reads a proof run written before the class was its own field.
// It looks for the shape of each value instead of trusting an index: a record
// from an older build puts the class first, and the URL is the only argument
// that carries a scheme.
func classFromArgv(r *covRun, argv []string) {
	for i, a := range argv {
		switch {
		case strings.HasPrefix(a, "proof."):
			if r.Class == "" {
				r.Class = a
			}
		case strings.Contains(a, "://"):
			if r.URL == "" {
				r.URL = a
			}
			if r.Param == "" && i+1 < len(argv) {
				r.Param = argv[i+1]
			}
		}
	}
}
