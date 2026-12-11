package sec

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// routeGet answers by URL so a retest test can be the world it needs: the
// baseline, the payload, and the page discovery reads.
type routeGet struct {
	control string
	payload string
	page    string
	status  int
	// controlStatus and payloadStatus let a test send the two halves to
	// different places, which is what a broken page does.
	controlStatus int
	payloadStatus int
	// payloadRedirects is how many hops the client followed. A target that now
	// sends the browser elsewhere ends its chain on a 200, so the status alone
	// cannot tell "same page" from "moved".
	payloadRedirects int
	err              error
	seen             []string
}

func (g *routeGet) Get(ctx context.Context, url string) (HTTPResult, error) {
	g.seen = append(g.seen, url)
	if g.err != nil {
		return HTTPResult{URL: url}, g.err
	}
	switch {
	case strings.Contains(url, "eino"):
		st := g.payloadStatus
		if st == 0 {
			st = 200
		}
		return HTTPResult{URL: url, Status: st, Length: len(g.payload), Body: g.payload, Redirects: g.payloadRedirects}, nil
	case strings.Contains(url, "q="):
		st := g.controlStatus
		if st == 0 {
			st = 200
		}
		return HTTPResult{URL: url, Status: st, Length: len(g.control), Body: g.control}, nil
	default:
		return HTTPResult{URL: url, Status: 200, Length: len(g.page), Body: g.page}, nil
	}
}

func (g *routeGet) GetWith(ctx context.Context, url string, opts GetOptions) (HTTPResult, error) {
	return g.Get(ctx, url)
}

// echoFinding is a finding as it was recorded: the same marker, the same
// baseline, the same status.
func echoFinding() Finding {
	token := "einoabcdef"
	return Finding{
		ID: "F-test01", Title: "reflected input in q", Severity: "high", Confidence: "confirmed",
		Target: "shop.example", Tool: "sec_proof", At: "2026-12-11T07:00:00Z",
		Tags: []string{"class:" + ProofEcho, "param:q"},
		Proof: &ProofRecord{
			Class: ProofEcho, Outcome: OutcomeConfirmed, At: "2026-12-11T07:00:00Z",
			Request:  ProofRequest{Method: "GET", URL: "http://shop.example/s?q=%3C" + token + "%3E", Note: "token " + token + " in q"},
			Response: ProofResponse{Status: 200, Length: 40, Hash: "abc"},
			Control:  ProofRequest{Method: "GET", URL: "http://shop.example/s?q=hello", Note: "baseline, parameter left alone"},
			Replay:   "curl -sS 'http://shop.example/s?q=%3Ceinoabcdef%3E'",
		},
	}
}

func retestGuard() *Guard {
	now := time.Now()
	sc := &Scope{
		Engagement: "acme", AuthorizedBy: "Ahmed", Targets: []string{"shop.example"},
		Techniques: []string{TechWeb}, PayloadClasses: []string{ProofEcho, ProofAuthz}, Confirmed: true,
		ConfirmedBy: "Ahmed",
		StartsAt:    now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:      now.Add(time.Hour).Format(time.RFC3339),
	}
	// The guard is built here field by field instead of through NewGuard: the
	// point of these tests is the retest classification, and a signed
	// authorization record would add nothing to it.
	p, err := parsePattern("shop.example")
	if err != nil {
		panic(err)
	}
	return &Guard{Scope: sc, Now: func() time.Time { return now }, allow: []pattern{p},
		tech: map[string]bool{TechWeb: true}, start: now.Add(-time.Hour), end: now.Add(time.Hour),
		// A fixed answer for the name, so the test does not depend on a resolver.
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}}
}

// The four verdicts are the capability. They have to be produced by the
// evidence, not chosen by the caller.
func TestRetestKeepsTheFourVerdictsApart(t *testing.T) {
	page := `<form><input name="q"></form>`

	t.Run("confirmed", func(t *testing.T) {
		g := &routeGet{control: "you said hello", payload: "you said <einoabcdef>", page: page}
		res, err := RetestFinding(context.Background(), &Prover{Get: g}, retestGuard(), echoFinding())
		if err != nil {
			t.Fatalf("retest failed: %v", err)
		}
		if res.Verdict != RetestConfirmed {
			t.Fatalf("verdict %q, want %q (%s)", res.Verdict, RetestConfirmed, res.Reason)
		}
	})

	t.Run("fixed", func(t *testing.T) {
		g := &routeGet{control: "you said hello", payload: "you said &lt;einoabcdef&gt;", page: page}
		res, err := RetestFinding(context.Background(), &Prover{Get: g}, retestGuard(), echoFinding())
		if err != nil {
			t.Fatalf("retest failed: %v", err)
		}
		if res.Verdict != RetestFixed {
			t.Fatalf("verdict %q, want %q (%s)", res.Verdict, RetestFixed, res.Reason)
		}
	})

	t.Run("not-reproducible when the page is gone", func(t *testing.T) {
		g := &routeGet{control: "gone", controlStatus: 404, page: page}
		res, err := RetestFinding(context.Background(), &Prover{Get: g}, retestGuard(), echoFinding())
		if err != nil {
			t.Fatalf("retest failed: %v", err)
		}
		if res.Verdict != RetestNotReproducible {
			t.Fatalf("verdict %q, want %q (%s)", res.Verdict, RetestNotReproducible, res.Reason)
		}
	})

	t.Run("not-reproducible when the parameter is gone", func(t *testing.T) {
		// A finding recorded on a form field: the baseline carries no query
		// string, and the form that offered the field is gone. The test no
		// longer applies, and that is not a fix.
		f := echoFinding()
		f.Proof.Control.URL = "http://shop.example/post"
		f.Proof.Request.URL = "http://shop.example/post?comment=%3Ceinoabcdef%3E"
		f.Tags = []string{"class:" + ProofEcho, "param:comment"}
		g := &routeGet{control: "no form here", payload: "no form here", page: "<p>nothing</p>"}
		res, err := RetestFinding(context.Background(), &Prover{Get: g}, retestGuard(), f)
		if err != nil {
			t.Fatalf("retest failed: %v", err)
		}
		if res.Verdict != RetestNotReproducible {
			t.Fatalf("verdict %q, want %q (%s)", res.Verdict, RetestNotReproducible, res.Reason)
		}
		if !strings.Contains(res.Reason, "no longer offered by the page") {
			t.Fatalf("the reason does not say the parameter is gone: %q", res.Reason)
		}
	})

	t.Run("changed when the target redirects elsewhere", func(t *testing.T) {
		// The client follows the redirect, so the answer is a 200 again: the
		// only sign that the value no longer lands where it did is the hop count.
		g := &routeGet{control: "you said hello", payload: "you are somewhere else", payloadRedirects: 1, page: page}
		res, err := RetestFinding(context.Background(), &Prover{Get: g}, retestGuard(), echoFinding())
		if err != nil {
			t.Fatalf("retest failed: %v", err)
		}
		if res.Verdict != RetestChanged {
			t.Fatalf("verdict %q, want %q (%s)", res.Verdict, RetestChanged, res.Reason)
		}
		if !strings.Contains(res.Reason, "redirect") {
			t.Fatalf("the reason does not say the target now redirects: %q", res.Reason)
		}
	})

	t.Run("changed when the target answers differently", func(t *testing.T) {
		g := &routeGet{control: "moved", payload: "moved", payloadStatus: 302, page: page}
		res, err := RetestFinding(context.Background(), &Prover{Get: g}, retestGuard(), echoFinding())
		if err != nil {
			t.Fatalf("retest failed: %v", err)
		}
		if res.Verdict != RetestChanged {
			t.Fatalf("verdict %q, want %q (%s)", res.Verdict, RetestChanged, res.Reason)
		}
		if !strings.Contains(res.Reason, "302") {
			t.Fatalf("the reason does not name the new status: %q", res.Reason)
		}
	})
}

// The defect this test exists for: a page that escapes the value properly no
// longer contains the marker, so a parameter check that looks for the marker
// says "the test no longer applies" exactly when the fix is correct. The page
// below has no form at all, which is the target this was found on: the
// parameter lives in the query string and discovery finds it there.
func TestRetestCallsAFixedReflectionFixed(t *testing.T) {
	g := &routeGet{control: "you said hello", payload: "you said &lt;einoabcdef&gt;", page: "no form here"}
	res, err := RetestFinding(context.Background(), &Prover{Get: g}, retestGuard(), echoFinding())
	if err != nil {
		t.Fatalf("retest failed: %v", err)
	}
	if res.Verdict != RetestFixed {
		t.Fatalf("an escaped reflection is %q, want %q (%s)", res.Verdict, RetestFixed, res.Reason)
	}
	// The evidence a reader needs is the escaped value in the body.
	if !strings.Contains(res.Response.Excerpt, "&lt;einoabcdef&gt;") {
		t.Fatalf("the fixed result does not carry the escaped response as evidence: %q", res.Response.Excerpt)
	}
	// And the benign read happened: discovery saw the parameter without the marker.
	var sawBenign bool
	for _, u := range g.seen {
		if strings.Contains(u, "q=hello") {
			sawBenign = true
		}
	}
	if !sawBenign {
		t.Fatalf("the parameter check did not read the page with a plain value: %v", g.seen)
	}
}

// The day's cap is enforced inside the prover, per request: a run that has one
// request left sends one and stops, so the day can never end over its cap.
func TestTheDayCapStopsTheRunAtTheCap(t *testing.T) {
	g := &routeGet{control: "you said hello", payload: "you said <einoabcdef>", page: "no form"}
	p := &Prover{Get: g, DailyLeft: 1}
	rec, _ := p.Prove(context.Background(), ProofEcho, ProofTarget{URL: "http://shop.example/s", Param: "q"})
	if !p.StoppedByDayCap {
		t.Fatalf("the prover did not record that the day cap stopped it")
	}
	if len(g.seen) != 1 {
		t.Fatalf("%d request(s) went out with one left in the day, want 1: %v", len(g.seen), g.seen)
	}
	if rec.BudgetUsed != 1 {
		t.Fatalf("the record says %d request(s), want 1", rec.BudgetUsed)
	}
}

// A retest is a replay: the request it sends carries the marker the finding was
// recorded with, not a fresh one that happens to look similar.
func TestRetestReplaysTheRecordedRequest(t *testing.T) {
	g := &routeGet{control: "you said hello", payload: "you said <einoabcdef>", page: `<form><input name="q"></form>`}
	if _, err := RetestFinding(context.Background(), &Prover{Get: g}, retestGuard(), echoFinding()); err != nil {
		t.Fatalf("retest failed: %v", err)
	}
	var sawPayload bool
	for _, u := range g.seen {
		if strings.Contains(u, "einoabcdef") {
			sawPayload = true
		}
	}
	if !sawPayload {
		t.Fatalf("the retest never sent the recorded marker; it sent %v", g.seen)
	}
}

// The guard applies to a retest exactly as it applies to a proof.
func TestRetestRefusesOutOfScopeBeforeSending(t *testing.T) {
	f := echoFinding()
	f.Proof.Request.URL = "http://evil.example/s?q=%3Ceinoabcdef%3E"
	g := &routeGet{control: "x", payload: "x"}
	if _, err := RetestFinding(context.Background(), &Prover{Get: g}, retestGuard(), f); err == nil {
		t.Fatalf("a retest against an out-of-scope host was allowed")
	}
	if len(g.seen) != 0 {
		t.Fatalf("the refusal sent %d request(s): %v", len(g.seen), g.seen)
	}
}

// A record that cannot be replayed says so instead of guessing a verdict about
// the target.
func TestRetestSaysWhenARecordCannotBeReplayed(t *testing.T) {
	f := echoFinding()
	f.Proof.Class = ProofAuthz
	f.Tags = []string{"class:" + ProofAuthz, "param:q"}
	res, err := RetestFinding(context.Background(), &Prover{Get: &routeGet{}}, retestGuard(), f)
	if err != nil {
		t.Fatalf("retest failed: %v", err)
	}
	if res.Verdict != RetestNotReproducible {
		t.Fatalf("verdict %q, want %q", res.Verdict, RetestNotReproducible)
	}
	if !strings.Contains(res.Reason, "cannot be replayed") {
		t.Fatalf("the reason does not say the record cannot be replayed: %q", res.Reason)
	}
}

// A re-check must not inflate the numbers it is checking: the retest's requests
// are counted on their own line, and the cells stay what the runs produced.
func TestCoverageKeepsRetestsOutOfTheCells(t *testing.T) {
	base := []Record{
		{Seq: 1, Kind: KindDiscover, Tool: "sec_params", Target: "10.0.0.5", URL: "http://10.0.0.5/", Params: []string{"q"}},
		{Seq: 2, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, Target: "10.0.0.5", URL: "http://10.0.0.5/s", Param: "q"},
		{Seq: 3, Kind: KindRequest, Tool: "sec_proof", Target: "10.0.0.5"},
		{Seq: 4, Kind: KindResult, RunSeq: 2, Tool: "sec_proof", Class: ProofEcho, Target: "10.0.0.5", Outcome: OutcomeNoEffect, Requests: 1},
	}
	before := BuildCoverage(covGuard(), base, nil)
	after := BuildCoverage(covGuard(), append(append([]Record{}, base...),
		Record{Seq: 5, Kind: KindRun, Tool: retestTool, Class: ProofEcho, Target: "10.0.0.5", URL: "http://10.0.0.5/s", Param: "q"},
		Record{Seq: 6, Kind: KindRequest, Tool: retestTool, Target: "10.0.0.5"},
		Record{Seq: 7, Kind: KindResult, RunSeq: 5, Tool: retestTool, Class: ProofEcho, Target: "10.0.0.5", Outcome: RetestFixed, Requests: 1},
	), nil)
	if after.Cells != before.Cells || after.Exercised != before.Exercised || after.Untested != before.Untested ||
		after.Requests != before.Requests || after.WithFindings != before.WithFindings {
		t.Fatalf("a retest moved the coverage numbers: before %+v after %+v", before, after)
	}
	if after.Retests != 1 || after.RetestRequests != 1 {
		t.Fatalf("the retest is not counted on its own line: runs %d, requests %d", after.Retests, after.RetestRequests)
	}
	var line string
	for _, l := range RenderCoverage(after) {
		if strings.HasPrefix(l, "retest: ") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("the terminal ledger does not show the retest")
	}
}

// The report's section 13 is built from the retest log: the last result per
// finding, with both dates and the verdict.
func TestReportRetestSection(t *testing.T) {
	rs := []RetestResult{
		{FindingID: "F-1", Class: ProofEcho, Target: "shop.example", Param: "q", Verdict: RetestFixed,
			ReasonCode: ReasonEffectGone, Reason: "the effect is gone", OriginalAt: "2026-12-11T07:00:00Z", RetestedAt: "2026-12-11T09:00:00Z"},
		{FindingID: "F-1", Class: ProofEcho, Target: "shop.example", Param: "q", Verdict: RetestConfirmed,
			ReasonCode: ReasonStillThere, Reason: "still there", OriginalAt: "2026-12-11T07:00:00Z", RetestedAt: "2026-12-11T10:00:00Z"},
		{FindingID: "F-2", Class: ProofRedirect, Target: "shop.example", Param: "next", Verdict: RetestChanged,
			ReasonCode: ReasonStatusChanged, Reason: "the target answers 302 now", Response: ProofResponse{Status: 302}, StatusBefore: 200, OriginalAt: "2026-12-11T07:00:00Z", RetestedAt: "2026-12-11T10:00:00Z"},
	}
	latest := LatestRetests(rs)
	if len(latest) != 2 {
		t.Fatalf("%d latest results, want one per finding", len(latest))
	}
	for _, r := range latest {
		if r.FindingID == "F-1" && r.Verdict != RetestConfirmed {
			t.Fatalf("the section would print the older retest: %q", r.Verdict)
		}
	}
	d := ReportData{Retests: retestsFor(rs, func(s string) string { return s })}
	var b strings.Builder
	renderRetestMD(&b, d.Retests)
	out := b.String()
	for _, want := range []string{"F-1", "F-2", verdictArabic(RetestConfirmed), verdictArabic(RetestChanged)} {
		if !strings.Contains(out, want) {
			t.Fatalf("section 13 is missing %q:\n%s", want, out)
		}
	}
	// The verdicts a client asks about are not softened into each other.
	if verdictArabic(RetestChanged) == verdictArabic(RetestNotReproducible) {
		t.Fatalf("changed and not-reproducible print the same words")
	}
	// The page is Arabic: an English sentence pasted into it is the defect this
	// guards.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "- السبب: ") && strings.ContainsAny(line, "abcdefghijklmnopqrstuvwxyz") {
			t.Fatalf("the Arabic report pastes an English reason: %q", line)
		}
	}
}
