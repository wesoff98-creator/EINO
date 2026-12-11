package sec

import (
	"path/filepath"
	"testing"
	"time"
)

// A campaign that finds the same thing on day two has one finding with two
// sightings, not two findings with the same title.
func TestTheSameIssueIsOneFindingWithTwoSightings(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	first := Finding{
		Title: "reflected input in q", Severity: "high", Confidence: "confirmed",
		Target: "shop.example", Technique: TechWeb, Tool: "sec_proof", At: "2026-12-11T08:00:00Z",
		Tags:     []string{"class:" + ProofEcho, "param:q"},
		Evidence: Evidence{Tool: "sec_proof", Argv: []string{"sec_proof", "proof.echo"}, Target: "shop.example", Captured: "2026-12-11T08:00:00Z", Raw: "http://shop.example/s?q=x"},
		Proof:    &ProofRecord{Class: ProofEcho, Outcome: OutcomeConfirmed, Response: ProofResponse{Status: 200}},
	}
	stored, err := st.Add(first)
	if err != nil {
		t.Fatalf("add: %v", err)
	}

	// The same class on the same target in the same parameter is the same issue.
	dup, ok := st.FindDuplicate(Finding{Target: "shop.example", Tags: []string{"class:" + ProofEcho, "param:q"}})
	if !ok || dup.ID != stored.ID {
		t.Fatalf("the same issue was not recognised: ok=%v id=%q want %q", ok, dup.ID, stored.ID)
	}
	// A different parameter is a different issue.
	if _, ok := st.FindDuplicate(Finding{Target: "shop.example", Tags: []string{"class:" + ProofEcho, "param:id"}}); ok {
		t.Fatalf("a different parameter was treated as the same issue")
	}
	// A different class is a different issue.
	if _, ok := st.FindDuplicate(Finding{Target: "shop.example", Tags: []string{"class:" + ProofRedirect, "param:q"}}); ok {
		t.Fatalf("a different class was treated as the same issue")
	}

	updated, err := st.AddSighting(stored.ID, Sighting{At: "2026-12-12T07:00:00Z", Outcome: OutcomeConfirmed, Note: "seen again"})
	if err != nil {
		t.Fatalf("sighting: %v", err)
	}
	if updated.ID != stored.ID {
		t.Fatalf("the sighting changed the id: %q -> %q", stored.ID, updated.ID)
	}
	if len(updated.Sightings) != 1 {
		t.Fatalf("%d sightings, want 1", len(updated.Sightings))
	}
	all, _ := st.All()
	if len(all) != 1 {
		t.Fatalf("%d findings in the store, want 1: a second sighting is not a second finding", len(all))
	}
}

// The day's request count comes from the log, in the local zone, so a second
// process on the same day sees what the first one already spent.
func TestDailyRequestsCountsFromTheLog(t *testing.T) {
	loc, err := time.LoadLocation("Africa/Cairo")
	if err != nil {
		t.Skip("no zone data")
	}
	recs := []Record{
		// 23:30 local on the 11th, written as UTC.
		{Seq: 1, Kind: KindRequest, At: "2026-12-11T21:30:00Z"},
		// 00:30 local on the 12th.
		{Seq: 2, Kind: KindRequest, At: "2026-12-11T22:30:00Z"},
		{Seq: 3, Kind: KindRun, At: "2026-12-11T21:30:00Z"},
	}
	day1 := time.Date(2026, 12, 11, 12, 0, 0, 0, loc)
	day2 := time.Date(2026, 12, 12, 12, 0, 0, 0, loc)
	if n := DailyRequests(recs, day1, loc); n != 1 {
		t.Fatalf("day one counts %d request(s), want 1", n)
	}
	if n := DailyRequests(recs, day2, loc); n != 1 {
		t.Fatalf("day two counts %d request(s), want 1", n)
	}
}

// The campaign timeline groups by the day each record happened on, and a day
// with no work does not appear.
func TestCampaignDaysGroupsByDay(t *testing.T) {
	loc, err := time.LoadLocation("Africa/Cairo")
	if err != nil {
		t.Skip("no zone data")
	}
	recs := []Record{
		{Seq: 1, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, At: "2026-12-11T08:00:00Z"},
		{Seq: 2, Kind: KindRequest, Tool: "sec_proof", At: "2026-12-11T08:00:01Z"},
		{Seq: 3, Kind: KindRequest, Tool: "sec_proof", At: "2026-12-11T08:00:02Z"},
		// A refusal on a day with no work must not create a day of its own.
		{Seq: 4, Kind: KindRefusal, Tool: "sec_proof", Class: ProofEcho, At: "2026-12-13T08:00:00Z"},
		{Seq: 5, Kind: KindRun, Tool: "sec_proof", Class: ProofEcho, At: "2026-12-12T07:00:00Z"},
	}
	findings := []Finding{{ID: "F-1", Target: "shop.example", At: "2026-12-11T08:00:00Z",
		Sightings: []Sighting{{At: "2026-12-12T07:00:00Z", Outcome: OutcomeConfirmed}}}}
	retests := []RetestResult{{FindingID: "F-1", Verdict: RetestConfirmed, RetestedAt: "2026-12-12T07:05:00Z"}}

	days := CampaignDays(recs, retests, findings, loc)
	if len(days) != 2 {
		t.Fatalf("%d day(s), want 2: %+v", len(days), days)
	}
	if days[0].Day != "2026-12-11" || days[0].Runs != 1 || days[0].Requests != 2 || days[0].Findings != 1 {
		t.Fatalf("day one is %+v", days[0])
	}
	if days[1].Day != "2026-12-12" || days[1].SeenAgain != 1 || days[1].Retests != 1 || days[1].Findings != 0 {
		t.Fatalf("day two is %+v", days[1])
	}
	if s := campaignSummary(days); s == "" {
		t.Fatalf("the campaign has no summary sentence")
	}
}

// The host is not the endpoint. A proof against port 3000 and a proof against
// port 8931 on the same box are two different claims, and merging them records
// one endpoint's evidence under the other's finding.
func TestFindingsOnDifferentPortsAndPathsAreNotTheSameIssue(t *testing.T) {
	a := Finding{Target: "127.0.0.1", TargetURL: "http://127.0.0.1:3000/rest/products/search?q=1",
		Title: "condition-dependent response", Tags: []string{"class:proof.differential", "param:q"}}
	b := Finding{Target: "127.0.0.1", TargetURL: "http://127.0.0.1:8931/stableecho?q=1",
		Title: "condition-dependent response", Tags: []string{"class:proof.differential", "param:q"}}
	if a.SameIssue(b) {
		t.Fatal("two endpoints on two ports were called the same issue")
	}
	c := Finding{Target: "127.0.0.1", TargetURL: "http://127.0.0.1:3000/api/Products?q=1",
		Title: "condition-dependent response", Tags: []string{"class:proof.differential", "param:q"}}
	if a.SameIssue(c) {
		t.Fatal("two paths on the same port were called the same issue")
	}
	same := Finding{Target: "127.0.0.1", TargetURL: "http://127.0.0.1:3000/rest/products/search?q=9",
		Title: "condition-dependent response", Tags: []string{"class:proof.differential", "param:q"}}
	if !a.SameIssue(same) {
		t.Fatal("the same endpoint with a different query value was called a different issue")
	}
}

// Two engagements on the same host must not share finding ids.
func TestFindingIDsAreScopedToTheEngagement(t *testing.T) {
	f := Finding{Target: "127.0.0.1", TargetURL: "http://127.0.0.1:3000/x?q=1", Port: 3000,
		Title: "t", Tool: "sec_proof", Tags: []string{"class:proof.differential", "param:q"}}
	g := f
	f.ensureID("/eng/one/findings.jsonl")
	g.ensureID("/eng/two/findings.jsonl")
	if f.ID == g.ID {
		t.Fatalf("the same finding in two engagements got one id: %s", f.ID)
	}
}
