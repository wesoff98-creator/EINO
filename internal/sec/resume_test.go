package sec

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// campaignFixture is an engagement on disk with a four-step approved plan.
func campaignFixture(t *testing.T) (string, *Eng) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &Scope{
		Engagement:   "two days",
		AuthorizedBy: "Ahmed",
		StartsAt:     now.Add(-24 * time.Hour).Format(time.RFC3339),
		EndsAt:       now.Add(72 * time.Hour).Format(time.RFC3339),
		Targets:      []string{"127.0.0.1"},
		Techniques:   []string{TechRecon, TechEnum, TechWeb},
		Confirmed:    true,
		ConfirmedBy:  "Ahmed",
	}
	sc.Authorization = &Authorization{AuthorizedBy: "Ahmed", Method: "typed", SignedAt: now.Add(-24 * time.Hour).Format(time.RFC3339), MaxAgeDays: 90}
	sc.Authorization.ScopeSHA256 = ScopeHash(sc)
	if err := SignScope(dir, sc); err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(sc, "", "  ")
	if err := os.WriteFile(ScopePathFor(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	plan := &Plan{Engagement: "two days", Approved: true, Auto: true, Steps: []PlanStep{
		{ID: 1, Tool: "nmap_scan", Target: "127.0.0.1", Technique: TechEnum},
		{ID: 2, Tool: "httpx_probe", Target: "127.0.0.1", Technique: TechWeb},
		{ID: 3, Tool: "sec_crawl", Target: "127.0.0.1", Technique: TechWeb},
		{ID: 4, Tool: "sec_proof", Target: "127.0.0.1", Technique: TechWeb, ProofClass: ProofEcho},
	}}
	if err := SavePlan(PlanPathFor(dir), plan); err != nil {
		t.Fatal(err)
	}
	eng, err := OpenEng(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	return dir, eng
}

// The day-two test from the plan: three steps ran on day one, the campaign is
// picked up on day two, and resume names the fourth step rather than starting
// over or repeating what is done.
func TestResumeContinuesAfterTheLastStepThatRan(t *testing.T) {
	dir, eng := campaignFixture(t)
	tgt := Target{Host: "127.0.0.1", Raw: "127.0.0.1"}

	for _, tool := range []string{"nmap_scan", "httpx_probe", "sec_crawl"} {
		seq, err := eng.RecordRun(tool, []string{tool, "127.0.0.1"}, tgt, TechWeb)
		if err != nil {
			t.Fatal(err)
		}
		if err := eng.RecordResult(seq, tool, tgt, 0, tool+" finished"); err != nil {
			t.Fatal(err)
		}
	}

	st, err := Resume(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.PlanSteps) != 4 {
		t.Fatalf("the plan has 4 steps, resume reports %d", len(st.PlanSteps))
	}
	for i, s := range st.PlanSteps[:3] {
		if s.State != StepDone {
			t.Fatalf("step %d ran and resume says %q", i+1, s.State)
		}
	}
	if st.PlanSteps[3].State != StepPending {
		t.Fatalf("the fourth step never ran and resume says %q", st.PlanSteps[3].State)
	}
	if st.NextStep == nil || st.NextStep.ID != 4 {
		t.Fatalf("resume does not name the fourth step as next: %+v", st.NextStep)
	}
	if !strings.Contains(st.Progress(), "3 of 4") {
		t.Fatalf("the progress line does not count the finished steps: %q", st.Progress())
	}
	if cmd := st.NextCommand(); !strings.Contains(cmd, "proof") && !strings.Contains(cmd, "step 4") {
		t.Fatalf("the next command does not point at the fourth step: %q", cmd)
	}
}

// A machine that stops mid-run leaves an intent with no result. Resume has to
// show it: a run with no result is not a run that found nothing, and a campaign
// that hides it invites a report that says a step passed when it never finished.
func TestResumeShowsARunThatNeverFinished(t *testing.T) {
	dir, eng := campaignFixture(t)
	tgt := Target{Host: "127.0.0.1", Raw: "127.0.0.1"}
	if _, err := eng.RecordRun("nmap_scan", []string{"nmap_scan", "127.0.0.1"}, tgt, TechEnum); err != nil {
		t.Fatal(err)
	}
	// No result: the process died here.
	st, err := Resume(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Interrupted) != 1 || !strings.Contains(st.Interrupted[0], "no result") {
		t.Fatalf("the unfinished run is not reported: %+v", st.Interrupted)
	}
	if st.PlanSteps[0].State == StepDone {
		t.Fatal("a step whose run never finished is reported as done")
	}
	if st.NextStep == nil || st.NextStep.ID != 1 {
		t.Fatalf("resume should still point at the first step: %+v", st.NextStep)
	}
}

// A failed step is retried on the next day, and the retry is what counts: the
// campaign moves on instead of being stuck on yesterday's failure.
func TestResumeLetsASuccessAfterAFailureWin(t *testing.T) {
	dir, eng := campaignFixture(t)
	tgt := Target{Host: "127.0.0.1", Raw: "127.0.0.1"}
	seq, _ := eng.RecordRun("nmap_scan", []string{"nmap_scan", "127.0.0.1"}, tgt, TechEnum)
	_ = eng.RecordResult(seq, "nmap_scan", tgt, 1, "scan failed: connection timed out")
	seq2, _ := eng.RecordRun("nmap_scan", []string{"nmap_scan", "127.0.0.1"}, tgt, TechEnum)
	_ = eng.RecordResult(seq2, "nmap_scan", tgt, 0, "3 open port(s)")

	st, err := Resume(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if st.PlanSteps[0].State != StepDone {
		t.Fatalf("the step failed then succeeded and resume says %q", st.PlanSteps[0].State)
	}
}

// A note is written into the chain, read back in order, and printed in the
// report under its own heading. It is never counted as a finding.
func TestNoteIsStoredInTheChainAndPrintedInTheReport(t *testing.T) {
	dir, eng := campaignFixture(t)
	if _, err := eng.RecordNote("127.0.0.1", "5000/tcp http", "the login form returns 500 when the password field is empty", "Ahmed"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.RecordNote("", "", "the client said the staging host is the same machine", ""); err != nil {
		t.Fatal(err)
	}
	notes, err := Notes(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 2 {
		t.Fatalf("%d note(s) read back for 2 written", len(notes))
	}
	if notes[0].Service != "5000/tcp http" || !strings.Contains(notes[0].Text, "login form") {
		t.Fatalf("the first note lost its service or text: %+v", notes[0])
	}
	if notes[1].Target != "" || !strings.Contains(notes[1].Text, "staging") {
		t.Fatalf("the engagement-wide note is wrong: %+v", notes[1])
	}

	recs, err := ReadRecords(AuditPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	report := BuildReport(eng.Guard, nil, recs, ReportOptions{Now: time.Now(), Version: "test"})
	md := RenderReport(report)
	if !strings.Contains(md, "## 15. ملاحظات المحلّل") {
		t.Fatal("the report has no analyst notes section")
	}
	if !strings.Contains(md, "login form returns 500") {
		t.Fatal("the note text is not in the report")
	}
	if len(report.Notes) != 2 {
		t.Fatalf("the report data holds %d note(s), want 2", len(report.Notes))
	}
	// A note is not a finding, and it does not move a number.
	if report.Counts["total"] != 0 {
		t.Fatalf("a note was counted as a finding: %+v", report.Counts)
	}
}

// The same issue found twice is one finding with two sightings, not two rows.
// A campaign runs for days, and the same open port shows up every morning. The
// scanners go through AddOrSight for exactly this reason.
func TestTheSameIssueTwiceIsOneFindingWithTwoSightings(t *testing.T) {
	_, eng := campaignFixture(t)
	f := Finding{
		Title: "22/tcp open (ssh)", Severity: "info", Confidence: ConfidenceObserved,
		Target: "127.0.0.1", Port: 22, Service: "ssh", Technique: TechEnum, Tool: "nmap",
		Evidence: Evidence{Tool: "nmap", Argv: []string{"nmap", "-sV"}, Target: "127.0.0.1",
			Raw: "22/tcp open ssh OpenSSH 9.6"},
	}
	first, seen, err := eng.Store.AddOrSight(f, "first")
	if err != nil {
		t.Fatal(err)
	}
	if seen {
		t.Fatal("the first time an issue is seen was recorded as a sighting")
	}
	// The second day's scan: same issue, different audit sequence and argv, so
	// the store cannot recognise it by id alone.
	again := f
	again.Evidence.AuditSeq = 42
	again.Evidence.Argv = []string{"nmap", "-sV", "-Pn"}
	second, seen, err := eng.Store.AddOrSight(again, "seen again by nmap (audit seq 42)")
	if err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Fatal("the same issue on a second day was stored as a new finding")
	}
	if first.ID != second.ID {
		t.Fatalf("the same issue became two findings: %s and %s", first.ID, second.ID)
	}
	all, err := eng.Store.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 {
		t.Fatalf("%d finding(s) stored for the same issue twice", len(all))
	}
	if len(all[0].Sightings) != 1 {
		t.Fatalf("%d sighting(s) on the finding, want 1", len(all[0].Sightings))
	}
	if !strings.Contains(all[0].Sightings[0].Note, "seen again") {
		t.Fatalf("the sighting does not say what it was: %+v", all[0].Sightings[0])
	}
}
