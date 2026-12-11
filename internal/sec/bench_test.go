package sec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A finding as the store holds it: the class and the parameter are tags, the
// page is TargetURL, and the id is what a report cites.
func benchFinding(id, class, param, url string) Finding {
	return Finding{
		ID: id, Title: class + " on " + url, Severity: "medium", Confidence: ConfidenceConfirmed,
		Target: "127.0.0.1:8099", TargetURL: url, Technique: TechWeb, Tool: "sec_proof",
		Tags:     []string{"class:" + class, "param:" + param},
		Evidence: Evidence{Tool: "sec_proof", Argv: []string{"sec_proof"}, Target: "127.0.0.1:8099", Raw: "x"},
	}
}

// A proof run record: this is how the scorer learns what was tried.
func benchRunRecord(class, param, url string) Record {
	return Record{Kind: KindRun, Tool: "sec_proof", Class: class, Param: param, URL: url}
}

func benchRequestRecord(tool string) Record {
	return Record{Kind: KindRequest, Tool: tool, Target: "http://x/", Detail: "GET"}
}

func TestAnUnreachableRowIsExcludedInsteadOfCountedClean(t *testing.T) {
	truth := []TruthRow{
		{ID: "found", Class: ProofDifferential, URL: "http://127.0.0.1:8099/a?x=1", Param: "x"},
		{ID: "dead", Class: ProofEcho, URL: "http://127.0.0.1:8101/b?y=1", Param: "y"},
	}
	findings := []Finding{benchFinding("F-1", ProofDifferential, "x", "http://127.0.0.1:8099/a?x=1")}
	live := map[string]bool{
		BenchURLKey("http://127.0.0.1:8099/a?x=1"): true,
		BenchURLKey("http://127.0.0.1:8101/b?y=1"): false,
	}
	records := []Record{benchRunRecord(ProofDifferential, "x", "http://127.0.0.1:8099/a?x=1")}
	s := ScoreBench(ScoreInput{Set: BenchSet{Set: "t"}, Truth: truth, Findings: findings, Records: records, Live: live})

	if len(s.Unreachable) != 1 || s.Unreachable[0] != "dead" {
		t.Fatalf("the dead row should be reported unreachable, got %v", s.Unreachable)
	}
	// Recall is 1 of 1, not 1 of 2: an unreachable target is not a miss, and it
	// is not a clean result either.
	if s.Positives != 1 || s.Detected != 1 || s.Recall != 1 {
		t.Fatalf("recall must exclude the unreachable row: positives=%d detected=%d recall=%v", s.Positives, s.Detected, s.Recall)
	}
	for _, r := range s.Rows {
		if r.Truth.ID == "dead" && r.Status != BenchUnreachable {
			t.Fatalf("dead row status = %s", r.Status)
		}
	}
}

func TestAnUnplantedFindingIsUnknownNotAFalsePositive(t *testing.T) {
	truth := []TruthRow{{ID: "p", Class: ProofEcho, URL: "http://h/a?x=1", Param: "x"}}
	findings := []Finding{
		benchFinding("F-1", ProofEcho, "x", "http://h/a?x=1"),
		// Real, but nobody planted it: a page the truth set does not mention.
		benchFinding("F-2", ProofSSTI, "q", "http://h/other?q=1"),
	}
	records := []Record{benchRunRecord(ProofEcho, "x", "http://h/a?x=1")}
	s := ScoreBench(ScoreInput{Set: BenchSet{Set: "t"}, Truth: truth, Findings: findings, Records: records,
		Live: map[string]bool{BenchURLKey("http://h/a?x=1"): true}})

	if s.Unknown != 1 || s.Unknowns[0].ID != "F-2" {
		t.Fatalf("the unplanted finding must be unknown, got %+v", s.Unknowns)
	}
	if s.FPFindings != 0 || s.FalsePos != 0 {
		t.Fatalf("an unplanted finding must not count as a false positive: fp findings=%d rows=%d", s.FPFindings, s.FalsePos)
	}
	if s.Precision != 1 {
		t.Fatalf("precision = %v, want 1", s.Precision)
	}
}

func TestAFindingOnACleanRowIsAFalsePositive(t *testing.T) {
	truth := []TruthRow{
		{ID: "clean", Class: "", URL: "http://h/safe?x=1", Param: "x"},
	}
	findings := []Finding{benchFinding("F-9", ProofEcho, "x", "http://h/safe?x=1")}
	records := []Record{benchRunRecord(ProofEcho, "x", "http://h/safe?x=1")}
	s := ScoreBench(ScoreInput{Set: BenchSet{Set: "t"}, Truth: truth, Findings: findings, Records: records,
		Live: map[string]bool{BenchURLKey("http://h/safe?x=1"): true}})

	if s.FalsePos != 1 || s.FPFindings != 1 {
		t.Fatalf("a finding on a clean row is a false positive: rows=%d findings=%d", s.FalsePos, s.FPFindings)
	}
	if s.CleanRows != 1 || s.FPR != 1 {
		t.Fatalf("FPR = %v over %d clean rows, want 1 over 1", s.FPR, s.CleanRows)
	}
	if s.Precision != 0 {
		t.Fatalf("precision = %v with no true positive, want 0", s.Precision)
	}
}

func TestAClassThatNeverRanIsNotTestedAndCountsAsAMissOnlyInRecallAll(t *testing.T) {
	truth := []TruthRow{{ID: "p", Class: ProofSSTI, URL: "http://h/a?n=1", Param: "n"}}
	// The log says echo ran there, and ssti did not.
	records := []Record{benchRunRecord(ProofEcho, "n", "http://h/a?n=1")}
	s := ScoreBench(ScoreInput{Set: BenchSet{Set: "t"}, Truth: truth, Records: records,
		Live: map[string]bool{BenchURLKey("http://h/a?n=1"): true}})

	if s.Rows[0].Status != BenchNotTested {
		t.Fatalf("status = %s, want not-tested", s.Rows[0].Status)
	}
	if s.Recall != 0 {
		t.Fatalf("recall over tested rows should be 0 of 0 = 0, got %v", s.Recall)
	}
	if s.RecallAll != 0 {
		t.Fatalf("recall counting the untested row as a miss should be 0 of 1 = 0, got %v", s.RecallAll)
	}
	if len(s.NotTestedIDs) != 1 || s.NotTestedIDs[0] != "p" {
		t.Fatalf("the untested row must be named, got %v", s.NotTestedIDs)
	}
}

func TestAClassThatRanAndFoundNothingIsAMiss(t *testing.T) {
	truth := []TruthRow{{ID: "p", Class: ProofSSTI, URL: "http://h/a?n=1", Param: "n"}}
	records := []Record{benchRunRecord(ProofSSTI, "n", "http://h/a?n=1")}
	s := ScoreBench(ScoreInput{Set: BenchSet{Set: "t"}, Truth: truth, Records: records,
		Live: map[string]bool{BenchURLKey("http://h/a?n=1"): true}})
	if s.Rows[0].Status != BenchMissed || s.Missed != 1 || s.Recall != 0 {
		t.Fatalf("status=%s missed=%d recall=%v", s.Rows[0].Status, s.Missed, s.Recall)
	}
}

func TestAFindingFromAnotherClassStillCountsAsDetected(t *testing.T) {
	truth := []TruthRow{{ID: "p", Class: ProofDifferential, URL: "http://h/a?x=1", Param: "x"}}
	// The row expects differential; echo caught it. It is still found, and the
	// row says so instead of pretending the expected class worked.
	findings := []Finding{benchFinding("F-1", ProofEcho, "x", "http://h/a?x=1")}
	records := []Record{benchRunRecord(ProofDifferential, "x", "http://h/a?x=1")}
	s := ScoreBench(ScoreInput{Set: BenchSet{Set: "t"}, Truth: truth, Findings: findings, Records: records,
		Live: map[string]bool{BenchURLKey("http://h/a?x=1"): true}})
	if s.Rows[0].Status != BenchDetected {
		t.Fatalf("status = %s", s.Rows[0].Status)
	}
	if len(s.Rows[0].CaughtBy) != 1 || s.Rows[0].CaughtBy[0] != ProofEcho {
		t.Fatalf("caught by %v", s.Rows[0].CaughtBy)
	}
	if s.Rows[0].Note == "" {
		t.Fatal("the row must say the expected class was not the one that caught it")
	}
}

func TestRequestCountComesFromTheLogAndIgnoresTheReachabilityCheck(t *testing.T) {
	records := []Record{
		benchRequestRecord("sec_proof"),
		benchRequestRecord("sec_proof"),
		benchRequestRecord("sec_crawl"),
		// The scorer's own reachability GET: it is not scan work.
		benchRequestRecord("sec_bench_reach"),
	}
	s := ScoreBench(ScoreInput{Set: BenchSet{Set: "t"}, Records: records})
	if s.Requests != 3 {
		t.Fatalf("requests = %d, want 3", s.Requests)
	}
}

func TestLoadBenchSetResolvesTheTruthNextToTheSet(t *testing.T) {
	dir := t.TempDir()
	truth := `{"id":"a","set":"s","vuln":"v","class":"proof.echo","url":"http://h/a?x=1","param":"x"}
{"id":"b","set":"s","vuln":"clean","class":"","url":"http://h/b?y=1","param":"y"}
`
	if err := os.WriteFile(filepath.Join(dir, "truth.jsonl"), []byte(truth), 0o600); err != nil {
		t.Fatal(err)
	}
	set := `{"set":"s","root":"http://h/","classes":["proof.echo"],"truth":"truth.jsonl"}`
	path := filepath.Join(dir, "set.json")
	if err := os.WriteFile(path, []byte(set), 0o600); err != nil {
		t.Fatal(err)
	}
	got, rows, err := LoadBenchSet(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Set != "s" || len(rows) != 2 {
		t.Fatalf("set=%q rows=%d", got.Set, len(rows))
	}
	if rows[0].Positive() != true || rows[1].Positive() != false {
		t.Fatalf("positive flags: %v %v", rows[0].Positive(), rows[1].Positive())
	}
}

func TestATruthRowWithAnUnknownClassIsRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "truth.jsonl")
	if err := os.WriteFile(path, []byte(`{"id":"a","vuln":"v","class":"sqli","url":"http://h/a?x=1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTruth(path); err == nil {
		t.Fatal("a row whose class is not a proof class must be refused: it could never be matched")
	}
}

// TestAPartialSetPrintsNoRecall pins the refusal: a set that was not fully run
// must not print a recall anyone can quote as the set's.
func TestAPartialSetPrintsNoRecall(t *testing.T) {
	s := BenchScore{
		Set:     "webgoat-lite",
		Covered: []string{"http://h/a", "http://h/b"},
		Missing: []string{"http://h/c"},
		Partial: true,
	}
	out := strings.Join(RenderBenchScore(s), "\n")
	for _, metric := range []string{"  recall", "  precision", "  FPR", "detected", "missed"} {
		if strings.Contains(out, metric) {
			t.Fatalf("a partial set printed the %q line:\n%s", metric, out)
		}
	}
	if !strings.Contains(out, "http://h/c") {
		t.Fatalf("a partial set did not name the page it never ran:\n%s", out)
	}
	if !strings.Contains(out, "1 of 3") {
		t.Fatalf("a partial set did not say how much of the set it skipped:\n%s", out)
	}
}

// TestDiscoveryCountsAreSplit pins the two numbers apart: the model's reads and
// the layer's reads are different work and are never summed into one.
func TestDiscoveryCountsAreSplit(t *testing.T) {
	in := ScoreInput{
		Set:   BenchSet{Set: "s", Root: "http://h"},
		Truth: []TruthRow{{ID: "r1", URL: "http://h/a", Param: "x"}},
		Records: []Record{
			{Kind: KindDiscover, Tool: "sec_params", URL: "http://h/a"},
			{Kind: KindDiscover, Tool: "sec_layer", URL: "http://h/a"},
			{Kind: KindDiscover, Tool: "sec_layer", URL: "http://h/a"},
		},
	}
	s := ScoreBench(in)
	if s.ModelDiscoveries != 1 || s.LayerDiscoveries != 2 {
		t.Fatalf("model %d layer %d, want 1 and 2", s.ModelDiscoveries, s.LayerDiscoveries)
	}
	if s.Planner != "model" {
		t.Fatalf("planner %q, want model: discovery records only exist on a model turn", s.Planner)
	}
	out := strings.Join(RenderBenchScore(s), "\n")
	if !strings.Contains(out, "discoveries: model 1, layer 2") {
		t.Fatalf("the two discovery numbers were not printed apart:\n%s", out)
	}
}
