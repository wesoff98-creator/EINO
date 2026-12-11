package sec

import (
	"fmt"
	"strings"
	"testing"
)

// covGuard is an engagement with two targets and three opened classes. The
// ledger only needs the scope, so the guard is built in memory: a chain would
// add nothing to a test about counting.
func covGuard() *Guard {
	sc := &Scope{
		Engagement:     "acme",
		AuthorizedBy:   "Ahmed",
		Targets:        []string{"10.0.0.5", "shop.acme.example"},
		Techniques:     []string{TechWeb},
		PayloadClasses: []string{ProofEcho, ProofSSTI, ProofStoredXSS},
		Confirmed:      true,
	}
	return &Guard{Scope: sc}
}

// cellOf finds one cell in the ledger.
func cellOf(t *testing.T, c *Coverage, target, activity string) CoverageCell {
	t.Helper()
	for _, ct := range c.Targets {
		if ct.Target != target {
			continue
		}
		for _, cell := range ct.Cells {
			if cell.Activity == activity {
				return cell
			}
		}
	}
	t.Fatalf("the ledger has no cell for %s × %s", target, activity)
	return CoverageCell{}
}

// A class that ran and confirmed nothing is a result. A class that had nothing
// to send is a different result. The ledger exists so the report can say which
// one happened, so the two must not collapse into the same state.
func TestCoverageSeparatesTestedFromNothingToTest(t *testing.T) {
	recs := []Record{
		// shop.acme.example: one parameter was found, and proof.echo was run on it.
		{Seq: 1, Kind: KindDiscover, Tool: "sec_params", Target: "shop.acme.example", URL: "http://shop.acme.example/search?q=1", Params: []string{"q"}},
		{Seq: 2, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", URL: "http://shop.acme.example/search", Param: "q"},
		{Seq: 3, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 4, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 5, Kind: KindResult, RunSeq: 2, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeNoEffect, Requests: 2, Exit: intp(1), Detail: "proof.echo no_effect: the parameter did not come back (2 request(s))"},
		// 10.0.0.5: the page was read and offered nothing at all.
		{Seq: 6, Kind: KindDiscover, Tool: "sec_params", Target: "10.0.0.5", URL: "http://10.0.0.5/", Params: nil},
	}
	c := BuildCoverage(covGuard(), recs, nil)

	ran := cellOf(t, c, "shop.acme.example", ProofEcho)
	if ran.State != CovTested {
		t.Fatalf("a class that ran on its one parameter is %q, want %q (%s)", ran.State, CovTested, ran.Reason)
	}
	if ran.Requests != 2 || len(ran.Probed) != 1 || ran.Probed[0] != "q" {
		t.Fatalf("the cell does not carry the run's numbers: %+v", ran)
	}
	if ran.Findings != 0 {
		t.Fatalf("a proof that confirmed nothing counted %d finding(s)", ran.Findings)
	}
	empty := cellOf(t, c, "10.0.0.5", ProofEcho)
	if empty.State != CovNothingToTest {
		t.Fatalf("a class with no input to send to is %q, want %q", empty.State, CovNothingToTest)
	}
	if empty.Reason == ran.Reason {
		t.Fatalf("both cases carry the same sentence, which is the bug this ledger exists to fix: %q", empty.Reason)
	}
	if !strings.Contains(empty.Reason, "no injectable parameter") {
		t.Fatalf("the empty case does not say what was missing: %q", empty.Reason)
	}
}

// The absence of a record is not a reason. A pair that was never tried before
// anyone ran discovery must say so, because "no record of any work" hides the
// one actionable fact: the discovery step never ran.
func TestCoverageNamesTheMissingDiscoveryRun(t *testing.T) {
	// A proof ran with a parameter named on the command line, and no discovery
	// run ever read the target: the parameter count is known, the denominator is
	// not.
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "10.0.0.5", URL: "http://10.0.0.5/s?q=1", Param: "q"},
		{Seq: 2, Kind: KindRequest, Tool: "sec_proof", Target: "10.0.0.5"},
		{Seq: 3, Kind: KindResult, RunSeq: 1, Tool: "sec_proof", Class: ProofEcho, Target: "10.0.0.5",
			Outcome: OutcomeNoEffect, Requests: 1, Exit: intp(1), Detail: "proof.echo no_effect"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	ran := cellOf(t, c, "10.0.0.5", ProofEcho)
	if ran.State != CovTested {
		t.Fatalf("the class that ran is %q, want %q (%s)", ran.State, CovTested, ran.Reason)
	}
	// The fraction with a zero under it is the defect: 1/0 reads as broken
	// arithmetic on the first number in the section.
	if line := coverageNumbersTerm(ran); strings.Contains(line, "/0") {
		t.Fatalf("the terminal numbers print a fraction over zero: %q", line)
	}
	if line := coverageNumbers(ran); strings.Contains(line, "/0") {
		t.Fatalf("the report numbers print a fraction over zero: %q", line)
	}
	if !strings.Contains(coverageNumbers(ran), "مفيش discovery") {
		t.Fatalf("the report numbers do not say the denominator is missing: %q", coverageNumbers(ran))
	}
	untried := cellOf(t, c, "10.0.0.5", ProofSSTI)
	if untried.State != CovSkipped {
		t.Fatalf("the untried class is %q, want %q", untried.State, CovSkipped)
	}
	if !strings.Contains(untried.Reason, "no discovery run on this target") {
		t.Fatalf("the untried class does not name the missing step: %q", untried.Reason)
	}
	var head string
	for _, line := range RenderCoverage(c) {
		if strings.HasPrefix(line, "10.0.0.5 — ") {
			head = line
		}
	}
	if !strings.Contains(head, "no discovery run") {
		t.Fatalf("the target line claims page and parameter counts before discovery ran: %q", head)
	}
	if strings.Contains(head, "0 page(s)") || strings.Contains(head, "0 parameter(s)") {
		t.Fatalf("the target line prints zeros where the honest answer is that nobody looked: %q", head)
	}
	if md := coverageTargetHeadMD(targetOf(t, c, "10.0.0.5")); !strings.Contains(md, "مفيش discovery") {
		t.Fatalf("the report heading prints a zero parameter count instead of the missing step: %q", md)
	}
}

// Once discovery ran and read the page, the same class says what the page
// offered instead of what nobody did.
func TestCoverageAfterDiscoverySaysWhatThePageOffered(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindDiscover, Tool: "sec_params", Target: "10.0.0.5", URL: "http://10.0.0.5/", Params: nil},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	cell := cellOf(t, c, "10.0.0.5", ProofEcho)
	if cell.State != CovNothingToTest {
		t.Fatalf("the class is %q, want %q", cell.State, CovNothingToTest)
	}
	if !strings.Contains(cell.Reason, "discovery read 1 page(s)") {
		t.Fatalf("the reason does not say the page was read: %q", cell.Reason)
	}
	if head := coverageTargetHeadMD(targetOf(t, c, "10.0.0.5")); !strings.Contains(head, "0 باراميتر على 1 صفحة") {
		t.Fatalf("after discovery the heading must carry the page count: %q", head)
	}
}

// targetOf finds one target in the ledger.
func targetOf(t *testing.T, c *Coverage, name string) CoverageTarget {
	t.Helper()
	for _, ct := range c.Targets {
		if ct.Target == name {
			return ct
		}
	}
	t.Fatalf("the ledger has no target %s", name)
	return CoverageTarget{}
}

// Parameters that were found and never probed are a coverage gap, not a pass.
func TestCoverageNamesTheParametersThatWereLeft(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindDiscover, Tool: "sec_params", Target: "shop.acme.example", URL: "http://shop.acme.example/s", Params: []string{"q", "id", "page", "sort"}},
		{Seq: 2, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", Param: "q"},
		{Seq: 3, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 4, Kind: KindResult, RunSeq: 2, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeNoEffect, Requests: 1, Exit: intp(1), Detail: "proof.echo no_effect: nothing"},
		{Seq: 5, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", Param: "id"},
		{Seq: 6, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 7, Kind: KindResult, RunSeq: 5, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeNoEffect, Requests: 1, Exit: intp(1), Detail: "proof.echo no_effect: nothing"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	cell := cellOf(t, c, "shop.acme.example", ProofEcho)
	if cell.State != CovPartial {
		t.Fatalf("2 of 4 parameters probed is %q, want %q", cell.State, CovPartial)
	}
	if cell.Found != 4 || len(cell.Probed) != 2 {
		t.Fatalf("found %d, probed %d, want 4 and 2", cell.Found, len(cell.Probed))
	}
	if got := strings.Join(cell.Unprobed, ","); got != "page,sort" {
		t.Fatalf("the unprobed parameters are %q, want page,sort", got)
	}
	if !strings.Contains(cell.Reason, "page, sort") {
		t.Fatalf("the reason does not name what was left: %q", cell.Reason)
	}
	if c.Exercised != 1 || c.Untested != c.Cells-1 {
		t.Fatalf("a partial cell counts as exercised: exercised %d, untested %d of %d", c.Exercised, c.Untested, c.Cells)
	}
}

// A refusal is a coverage fact about the class it refused, and it is not the
// same as never having tried.
func TestCoverageMarksARefusedClassBlocked(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindResult, Tool: "sec_proof", Class: ProofSSTI, Target: "shop.acme.example",
			Exit: intp(-1), Detail: "refused: رفض: الفئة proof.ssti مش مفتوحة للـ engagement ده."},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	cell := cellOf(t, c, "shop.acme.example", ProofSSTI)
	if cell.State != CovBlocked {
		t.Fatalf("a refused class is %q, want %q", cell.State, CovBlocked)
	}
	if !strings.Contains(cell.Reason, "proof.ssti") {
		t.Fatalf("the blocked reason does not quote the refusal: %q", cell.Reason)
	}
	if cell.Runs != 0 {
		t.Fatalf("a refusal counted as %d run(s)", cell.Runs)
	}
	if cell.Exercised() {
		t.Fatalf("a refusal counts as exercised")
	}
}

// A scan that failed is not a target with nothing on it.
func TestCoverageMarksAFailedScanBlocked(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "nmap", Target: "10.0.0.5", Technique: TechEnum},
		{Seq: 2, Kind: KindResult, RunSeq: 1, Tool: "nmap", Target: "10.0.0.5", Exit: intp(1),
			Detail: "scan failed: nmap reported a failed scan (exit=\"1\"): the connection timed out"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	cell := cellOf(t, c, "10.0.0.5", "nmap")
	if cell.State != CovBlocked {
		t.Fatalf("a failed scan is %q, want %q", cell.State, CovBlocked)
	}
	if !strings.Contains(cell.Reason, "timed out") {
		t.Fatalf("the reason does not carry the tool's own words: %q", cell.Reason)
	}
	// A tool row is in the table, but the sentence a client quotes counts the
	// classes the scope opened, so nmap cannot move its numbers. The scope names
	// its classes, so the ledger counts exactly those: it is read next to the run
	// log, and a ledger that counted twelve classes a one-class signature never
	// opened would be a lie about the permission.
	if c.Cells != 2*len(c.Opened) {
		t.Fatalf("the ledger counted %d cells, want 2 targets x %d opened classes", c.Cells, len(c.Opened))
	}
	if want := len(covGuard().Scope.PayloadClasses); len(c.Opened) != want {
		t.Fatalf("the ledger counts %d opened classes but the scope names %d: %v", len(c.Opened), want, c.Opened)
	}
}

// Nothing in the log about a pair means nothing was done to it. The ledger says
// so instead of leaving the row out, because a missing row reads as a pass.
func TestCoverageMarksAnUntriedPairSkipped(t *testing.T) {
	c := BuildCoverage(covGuard(), nil, nil)
	if c.Cells != 2*len(c.Opened) {
		t.Fatalf("%d cells, want 2 x %d opened classes", c.Cells, len(c.Opened))
	}
	if c.Exercised != 0 || c.Untested != c.Cells {
		t.Fatalf("exercised %d, untested %d of %d, want 0 and all", c.Exercised, c.Untested, c.Cells)
	}
	cell := cellOf(t, c, "10.0.0.5", ProofEcho)
	if cell.State != CovSkipped {
		t.Fatalf("an untried pair is %q, want %q", cell.State, CovSkipped)
	}
	if !strings.Contains(cell.Reason, "no discovery run on this target") {
		t.Fatalf("the reason does not name the missing discovery step: %q", cell.Reason)
	}
}

// The numbers come from the record fields, not from the sentence a result line
// happens to carry. A log whose detail says nine requests and whose request
// lines number three must report three.
func TestCoverageCountsRequestsFromTheLogNotFromProse(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", Param: "q"},
		{Seq: 2, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 3, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 4, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 5, Kind: KindResult, RunSeq: 1, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeNoEffect, Requests: 3, Exit: intp(1), Detail: "proof.echo no_effect: nothing (9 request(s))"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	cell := cellOf(t, c, "shop.acme.example", ProofEcho)
	if cell.Requests != 3 {
		t.Fatalf("the cell counted %d request(s), want the 3 the log holds", cell.Requests)
	}
	if len(c.Flags) != 0 {
		t.Fatalf("a log that agrees with itself was flagged: %v", c.Flags)
	}
}

// When the count on the result line and the request lines disagree, one of them
// is wrong. The ledger says so rather than picking the prettier number.
func TestCoverageFlagsADisagreeingRequestCount(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", Param: "q"},
		{Seq: 2, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 3, Kind: KindResult, RunSeq: 1, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeNoEffect, Requests: 4, Exit: intp(1), Detail: "proof.echo no_effect: nothing (4 request(s))"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	if len(c.Flags) != 1 {
		t.Fatalf("flags %v, want one for the disagreement", c.Flags)
	}
	if !strings.Contains(c.Flags[0], "spent 4 request(s)") || !strings.Contains(c.Flags[0], "1 request line(s)") {
		t.Fatalf("the flag does not say both numbers: %q", c.Flags[0])
	}
}

// A run with no result line stopped somewhere. What it saw is unknown, which is
// not the same as nothing.
func TestCoverageMarksARunWithNoResultPartial(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", Param: "q"},
		{Seq: 2, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	cell := cellOf(t, c, "shop.acme.example", ProofEcho)
	if cell.State != CovPartial {
		t.Fatalf("an unfinished run is %q, want %q", cell.State, CovPartial)
	}
	if !strings.Contains(cell.Reason, "no result line") {
		t.Fatalf("the reason does not say the run never finished: %q", cell.Reason)
	}
	if len(c.Flags) == 0 {
		t.Fatalf("an unfinished run is not flagged")
	}
}

// The sentence a client quotes has to agree with the cells it summarises.
func TestCoverageSummaryMatchesTheCells(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindDiscover, Tool: "sec_params", Target: "shop.acme.example", URL: "http://shop.acme.example/", Params: []string{"q"}},
		{Seq: 2, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", Param: "q"},
		{Seq: 3, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 4, Kind: KindResult, RunSeq: 2, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeNoEffect, Requests: 1, Exit: intp(1), Detail: "proof.echo no_effect: nothing"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	want := fmt.Sprintf("اتجربت 1 من %d فئة مفتوحة على 2 تارجت: 1 زوج (تارجت × فئة) اتنفذ فعلاً، و%d زوج لسه من غير اختبار",
		len(c.Opened), c.Cells-1)
	if !strings.Contains(c.Summary, want) {
		t.Fatalf("the summary does not match the cells.\n got: %s\nwant: %s", c.Summary, want)
	}
	// And every number in it is the count of something the ledger holds.
	if c.Cells != c.Exercised+c.Untested {
		t.Fatalf("%d cells but %d exercised + %d untested", c.Cells, c.Exercised, c.Untested)
	}
}

// The two classes the code refuses are named as refused, and the classes the
// scope never opened are named as a scope decision: neither is a result.
func TestCoverageNamesClosedAndRefusedClasses(t *testing.T) {
	c := BuildCoverage(covGuard(), nil, nil)
	for _, want := range []string{ProofDoS, ProofDestroy} {
		if !containsFold(c.RefusedInCode, want) {
			t.Fatalf("%s is not named as refused in code", want)
		}
		if containsFold(c.Closed, want) {
			t.Fatalf("%s is listed as merely closed, which reads as a choice", want)
		}
	}
	for _, want := range []string{ProofEcho, ProofSSTI, ProofStoredXSS} {
		if !containsFold(c.Opened, want) {
			t.Fatalf("%s is not listed as opened", want)
		}
	}
	if containsFold(c.Opened, ProofDoS) {
		t.Fatalf("a class no grant opens is listed as opened")
	}
	if !containsFold(c.Closed, ProofTraversal) {
		t.Fatalf("a granted class nobody named is not listed as closed")
	}
}

// A class that ran although the scope does not open it is a guard failure, and
// the ledger says it out loud instead of counting it as normal coverage.
func TestCoverageFlagsARunForAClosedClass(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "sec_proof", Class: ProofShell, Target: "shop.acme.example"},
		{Seq: 2, Kind: KindResult, RunSeq: 1, Tool: "sec_proof", Class: ProofShell, Target: "shop.acme.example",
			Outcome: OutcomeNoEffect, Exit: intp(1), Detail: "proof.shell no_effect: nothing"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	var found string
	for _, f := range c.Flags {
		if strings.Contains(f, ProofShell) {
			found = f
		}
	}
	if found == "" {
		t.Fatalf("a run for a class the scope never opened was not flagged: %v", c.Flags)
	}
	if !strings.Contains(found, "does not open") {
		t.Fatalf("the flag does not say what is wrong: %q", found)
	}
}

// The terminal view is the same ledger, and it names the file a person can open
// to check any number in it.
func TestRenderCoverageShowsTheNumbersAndTheGaps(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindDiscover, Tool: "sec_params", Target: "shop.acme.example", URL: "http://shop.acme.example/", Params: []string{"q", "id"}},
		{Seq: 2, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", Param: "q"},
		{Seq: 3, Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		{Seq: 4, Kind: KindResult, RunSeq: 2, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeNoEffect, Requests: 1, Exit: intp(1), Detail: "proof.echo no_effect: nothing"},
	}
	out := strings.Join(RenderCoverage(BuildCoverage(covGuard(), recs, nil)), "\n")
	for _, want := range []string{
		"shop.acme.example", ProofEcho, "partial", "1/2 params", "proof.echo", "closed in this scope",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("the terminal view does not say %q:\n%s", want, out)
		}
	}
}

// The ledger keys a target by its host. A request record carries the whole URL
// and a run record carries the host and the port; if those became separate rows
// the same machine would be counted twice, and a page's URL would be reported as
// a class the scope never opened.
func TestCoverageKeysATargetByItsHost(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindDiscover, Tool: "sec_params", Target: "shop.acme.example:8443", URL: "https://shop.acme.example:8443/form", Params: []string{"q"}},
		{Seq: 2, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example:8443", Param: "q"},
		{Seq: 3, Kind: KindRequest, Tool: "sec_proof", Target: "https://shop.acme.example:8443/plain?q=x"},
		{Seq: 4, Kind: KindResult, RunSeq: 2, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example:8443",
			Outcome: OutcomeNoEffect, Requests: 1, Exit: intp(1), Detail: "proof.echo no_effect: nothing"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	var hosts []string
	for _, ct := range c.Targets {
		hosts = append(hosts, ct.Target)
	}
	if len(hosts) != 2 || hosts[0] != "10.0.0.5" || hosts[1] != "shop.acme.example" {
		t.Fatalf("targets %v, want the two scope hosts and nothing else", hosts)
	}
	if len(c.Flags) != 0 {
		t.Fatalf("the same host under two spellings was flagged: %v", c.Flags)
	}
	cell := cellOf(t, c, "shop.acme.example", ProofEcho)
	if cell.State != CovTested || cell.Requests != 1 {
		t.Fatalf("the run was not counted against its host: %+v", cell)
	}
}

// A scope whose techniques cannot run a proof opens no class, and the ledger
// says so instead of counting the twelve open ones.
func TestCoverageCountsNoClassesWhenTechniquesCannotRunProofs(t *testing.T) {
	sc := &Scope{
		Engagement: "recon only", AuthorizedBy: "Ahmed", Targets: []string{"10.0.0.5"},
		Techniques: []string{TechRecon}, Confirmed: true, ConfirmedBy: "Ahmed",
	}
	c := BuildCoverage(&Guard{Scope: sc}, nil, nil)
	if len(c.Opened) != 0 {
		t.Fatalf("a recon-only scope counted %d opened classes: %v", len(c.Opened), c.Opened)
	}
	if c.Cells != 0 {
		t.Fatalf("a recon-only scope has %d cells; there is no class to exercise", c.Cells)
	}
}

// A tool that ran and failed did not clear the target: the cell is blocked with
// the reason the tool gave, not "tested" and not silently absent.
func TestCoverageMarksAFailedToolRunBlocked(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "ffuf", Class: TechWeb, Target: "127.0.0.1"},
		{Seq: 1, Kind: KindResult, Tool: "ffuf", Class: TechWeb, Target: "127.0.0.1",
			Exit: intp(1), Detail: "brute failed: exit 1: stat /tmp/w.txt: no such file or directory"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	cell := cellOf(t, c, "127.0.0.1", TechWeb)
	if cell.State != CovBlocked {
		t.Fatalf("a failed tool run is %q, want %q", cell.State, CovBlocked)
	}
	if !strings.Contains(cell.Reason, "no such file") {
		t.Fatalf("the blocked reason does not carry the tool's own words: %q", cell.Reason)
	}
}

// A refusal is only the state of a cell when it is the last thing that happened.
// When the class was refused once, then ran and reached a verdict, the cell is
// that verdict: a row that reads "blocked" next to requests that really went out
// tells a reader nothing was tested while three requests had come back.
func TestCoverageDoesNotCallACellBlockedAfterALaterRunDecided(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", URL: "http://shop.acme.example/search", Param: "q"},
		{Seq: 2, Kind: KindResult, RunSeq: 1, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeRefused, Requests: 0, Detail: "proof: reading session A: the file holds no session value"},
		{Seq: 3, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", URL: "http://shop.acme.example/search", Param: "q"},
		{Seq: 4, Kind: KindResult, RunSeq: 3, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeNoEffect, Requests: 3, Exit: intp(1), Detail: "proof.echo no_effect: the parameter did not come back"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	cell := cellOf(t, c, "shop.acme.example", ProofEcho)
	if cell.State == CovBlocked {
		t.Fatalf("a class that was refused once and then ran is still %q with %d request(s): %s",
			cell.State, cell.Requests, cell.Reason)
	}
	if cell.State != CovTested {
		t.Fatalf("the cell is %q, want %q (%s)", cell.State, CovTested, cell.Reason)
	}
	if !cell.Exercised() {
		t.Fatalf("a cell whose requests went out is not counted as exercised")
	}
	if !strings.Contains(cell.Reason, "refused") {
		t.Fatalf("the refusal dropped out of the sentence instead of becoming a note: %q", cell.Reason)
	}
	if cell.Requests != 3 {
		t.Fatalf("the cell counted %d request(s), want the 3 that really went out", cell.Requests)
	}
}

// The same refusal, with nothing after it, still blocks: the fix must not turn
// an untried cell into a result.
func TestCoverageStillBlocksWhenTheRefusalIsTheLastWord(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example", URL: "http://shop.acme.example/search", Param: "q"},
		{Seq: 2, Kind: KindResult, RunSeq: 1, Tool: "sec_proof", Class: ProofEcho, Target: "shop.acme.example",
			Outcome: OutcomeRefused, Requests: 0, Detail: "proof: reading session A: the file holds no session value"},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	cell := cellOf(t, c, "shop.acme.example", ProofEcho)
	if cell.State != CovBlocked {
		t.Fatalf("a cell whose only outcome was a refusal is %q, want %q (%s)", cell.State, CovBlocked, cell.Reason)
	}
	if cell.Exercised() {
		t.Fatalf("a refused cell counts as exercised")
	}
}

// An external tool's request count cannot be known from here. Printing "0 req"
// next to a scan that sent traffic says it sent nothing, so the row says n/a and
// a proof, whose every request is a line in the log, still prints its number.
func TestAnExternalToolsRequestsAreNotCountedAsZero(t *testing.T) {
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "nmap", Target: "10.0.0.5", Technique: TechEnum},
		{Seq: 2, Kind: KindResult, RunSeq: 1, Tool: "nmap", Target: "10.0.0.5", Exit: intp(0), Detail: "2 open port(s)"},
		{Seq: 3, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "10.0.0.5", URL: "http://10.0.0.5/?q=1", Param: "q"},
		{Seq: 4, Kind: KindRequest, Tool: "sec_proof", Target: "http://10.0.0.5/?q=1"},
		{Seq: 5, Kind: KindResult, RunSeq: 3, Tool: "sec_proof", Class: ProofEcho, Target: "10.0.0.5", Outcome: OutcomeNoEffect, Requests: 1, Exit: intp(1)},
	}
	c := BuildCoverage(covGuard(), recs, nil)
	nmap := cellOf(t, c, "10.0.0.5", "nmap")
	if !nmap.RequestsUncounted {
		t.Fatalf("an external tool's cell claims a request count of %d", nmap.Requests)
	}
	proof := cellOf(t, c, "10.0.0.5", ProofEcho)
	if proof.RequestsUncounted || proof.Requests != 1 {
		t.Fatalf("a proof's requests are in the log and must be counted: %+v", proof)
	}
	rendered := strings.Join(RenderCoverage(c), "\n")
	if !strings.Contains(rendered, "req n/a") {
		t.Fatalf("the ledger does not say the external tool's request count is unknown:\n%s", rendered)
	}
}
