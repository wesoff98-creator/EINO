package sec

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// reportFixture is a confirmed engagement with two findings: one confirmed,
// one only likely, plus a run, a refusal and an approval in the log.
func reportFixture(t *testing.T) (*Guard, []Finding, []Record, ReportOptions) {
	t.Helper()
	sc := &Scope{
		Engagement:     "acme",
		AuthorizedBy:   "Ahmed",
		StartsAt:       "2026-12-01T00:00:00Z",
		EndsAt:         "2026-12-31T00:00:00Z",
		Targets:        []string{"shop.acme.example"},
		Techniques:     []string{"web"},
		PayloadClasses: []string{ProofStoredXSS},
		Confirmed:      true,
		ConfirmedBy:    "Ahmed",
		ConfirmedAt:    "2026-12-01T09:00:00Z",
	}
	sc.Authorization = &Authorization{AuthorizedBy: "Ahmed", Method: "typed", SignedAt: "2026-12-01T08:00:00Z", MaxAgeDays: 90}
	sc.Authorization.ScopeSHA256 = ScopeHash(sc)
	// The record this guard is bound to, fixed here: this guard is built in
	// memory with no chain behind it, and the golden file has to be the same on
	// every run.
	sc.Record = &ScopeBinding{RecordSeq: 1, RecordHMAC: strings.Repeat("ab", 32)}
	g := &Guard{Scope: sc}

	fs := []Finding{
		{
			ID: "F-1111", Title: "stored xss in the comment box", Severity: "high",
			Confidence: ConfidenceConfirmed, Target: "shop.acme.example", Technique: "web", Tool: "sec_proof",
			Tags: []string{"class:" + ProofStoredXSS, "param:comment"}, At: "2026-12-01T10:00:00Z",
			Detail: "the marker posted in comment came back unescaped",
			Evidence: Evidence{Tool: "sec_proof", Argv: []string{"proof.storedxss", "http://shop.acme.example/post"},
				Target: "shop.acme.example", Raw: "the marker posted in comment came back unescaped on /profile twice", Captured: "2026-12-01T10:00:00Z"},
			Proof: &ProofRecord{
				Class: ProofStoredXSS, Outcome: OutcomeConfirmed,
				Request:  ProofRequest{Method: "POST", URL: "http://shop.acme.example/post"},
				Control:  ProofRequest{Method: "GET", URL: "http://shop.acme.example/profile"},
				Response: ProofResponse{Status: 200, Excerpt: `your comments: <eino1> shown raw`},
				Observed: "the marker came back unescaped on /profile twice",
				Replay:   "curl -sSi -d 'comment=<eino1>' http://shop.acme.example/post",
			},
		},
		{
			ID: "F-2222", Title: "open redirect on next", Severity: "medium",
			Confidence: ConfidenceLikely, Target: "shop.acme.example", Technique: "web", Tool: "sec_proof",
			Tags: []string{"class:" + ProofRedirect, "param:next"}, At: "2026-12-01T10:05:00Z",
			Evidence: Evidence{Tool: "sec_proof", Argv: []string{"proof.redirect"}, Target: "shop.acme.example",
				Raw: "the Location header carried the foreign origin", Captured: "2026-12-01T10:05:00Z"},
			Proof: &ProofRecord{
				Class: ProofRedirect, Outcome: OutcomeLikely,
				Request:  ProofRequest{Method: "GET", URL: "http://shop.acme.example/go?next=https%3A%2F%2Feino-canary.example%2Fabc"},
				Control:  ProofRequest{Method: "GET", URL: "http://shop.acme.example/go?next=%2Fhome"},
				Response: ProofResponse{Status: 302, Headers: map[string]string{"Location": "https://eino-canary.example/abc"}},
				Observed: "the parameter next decided the Location",
			},
		},
	}
	recs := []Record{
		{Seq: 1, At: "2026-12-01T10:00:00Z", Kind: KindRun, Tool: "sec_proof", Target: "shop.acme.example",
			Technique: "web", Argv: []string{"proof.storedxss", "http://shop.acme.example/post"}},
		{Seq: 2, At: "2026-12-01T10:00:02Z", Kind: KindResult, Tool: "sec_proof", Target: "shop.acme.example",
			Exit: intp(0), Detail: "proof.storedxss confirmed: the marker came back unescaped"},
		{Seq: 3, At: "2026-12-01T10:01:00Z", Kind: KindRefusal, Target: "10.0.0.9",
			Technique: "web", Detail: "out_of_scope: 10.0.0.9 is not in the scope file"},
		{Seq: 4, At: "2026-12-01T10:02:00Z", Kind: KindApproval, Detail: "approved plan: test the comment box"},
		{Seq: 5, At: "2026-12-01T10:03:00Z", Kind: KindToolVer, Tool: "nmap", Detail: "nmap 7.94"},
	}
	opt := ReportOptions{Version: "0.1.0", BuildDate: "2026-12-01", Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), TZ: time.UTC}
	return g, fs, recs, opt
}

func intp(i int) *int { return &i }

var updateGolden = flag.Bool("update-golden", false, "rewrite the report golden file")

func TestReportKeepsConfirmedAndLikelyApart(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	if d.Counts["confirmed"] != 1 || d.Counts["likely"] != 1 || d.Counts["total"] != 2 {
		t.Fatalf("counts %v, want 1 confirmed, 1 likely, 2 total", d.Counts)
	}
	if len(d.Confirmed) != 1 || d.Confirmed[0].ID != "F-1111" {
		t.Fatalf("confirmed list: %+v", d.Confirmed)
	}
	if len(d.Unconfirmed) != 1 || d.Unconfirmed[0].ID != "F-2222" {
		t.Fatalf("unconfirmed list: %+v", d.Unconfirmed)
	}
	body := RenderReport(d)
	// The two lists are separate sections, and the confirmed one comes first.
	iConf, iUnconf := strings.Index(body, "## 3. النتائج المؤكدة"), strings.Index(body, "## 4. نتائج غير مؤكدة")
	if iConf < 0 || iUnconf < 0 || iConf > iUnconf {
		t.Fatalf("the confirmed and unconfirmed sections are not separate and ordered")
	}
	if !strings.Contains(body[iConf:iUnconf], "F-1111") {
		t.Fatalf("the confirmed finding is not in the confirmed section")
	}
	if strings.Contains(body[iConf:iUnconf], "F-2222") {
		t.Fatalf("a likely finding was printed among the confirmed ones")
	}
}

func TestReportCarriesCWEAndRemedyForAConfirmedFinding(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	f := d.Confirmed[0]
	if f.CWE != "CWE-79" {
		t.Fatalf("cwe %q, want CWE-79 for a stored xss", f.CWE)
	}
	if f.Remedy == "" || f.CWELink != "https://cwe.mitre.org/data/definitions/79.html" {
		t.Fatalf("no remedy or link: %+v", f)
	}
	if f.Control == "" || f.Replay == "" || f.Evidence == "" {
		t.Fatalf("the finding is missing its request, control or evidence: %+v", f)
	}
}

func TestReportNeverClaimsANonDestructiveScan(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	body := RenderReport(BuildReport(g, fs, recs, opt))
	// The sentence the old plan printed is no longer true, so it must not appear
	// in any form, in either language.
	for _, banned := range []string{
		"non-destructive", "non destructive", "no exploitation was performed",
		"فحص غير مدمّر", "مفيش استغلال اتعمل", "لم يتم استغلال",
	} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(banned)) {
			t.Fatalf("the report still claims %q", banned)
		}
	}
	// What replaces it: what ran, what each finding carries, and the two classes
	// the code refuses.
	for _, want := range []string{"إيه اللي اتعمل فعلاً", "proof.dos", "proof.destroy", "الطلب اللي اتقارن بيه", ProofStoredXSS} {
		if !strings.Contains(body, want) {
			t.Fatalf("the report does not say %q", want)
		}
	}
}

func TestReportNamesTheScopeAndItsHash(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	if d.Scope.Hash != ScopeHash(g.Scope) {
		t.Fatalf("scope hash %q, want %q", d.Scope.Hash, ScopeHash(g.Scope))
	}
	body := RenderReport(d)
	for _, want := range []string{d.Scope.Hash, "Ahmed", "shop.acme.example", "2026-12-01 08:00:00 +00:00"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the report does not carry %q", want)
		}
	}
}

func TestReportEmptyEngagementSaysWhatWasTested(t *testing.T) {
	g, _, recs, opt := reportFixture(t)
	d := BuildReport(g, nil, recs, opt)
	body := RenderReport(d)
	if d.Counts["total"] != 0 {
		t.Fatalf("an empty engagement counted %d findings", d.Counts["total"])
	}
	if !strings.Contains(body, "مفيش نتائج في اللي اتفحص") {
		t.Fatalf("an empty report does not say plainly that nothing was found")
	}
	// "No findings" without "in what" is the lie a scanner tells: the coverage
	// line has to be there even with nothing found.
	iEmpty := strings.Index(body, "مفيش نتائج في اللي اتفحص")
	iCoverage := strings.Index(body, "## 9. التغطية")
	if iCoverage < 0 || iEmpty > iCoverage {
		t.Fatalf("the coverage section is missing or comes before the empty line")
	}
	if !strings.Contains(body[iCoverage:], "shop.acme.example") {
		t.Fatalf("the coverage section does not name what was tested")
	}
	if !strings.Contains(body, "10.0.0.9") {
		t.Fatalf("the report hides a refusal instead of listing it")
	}
}

func TestReportDoesNotListAFindingTwice(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	dup := append([]Finding{}, fs...)
	dup = append(dup, fs[0]) // the same id, twice
	dup = append(dup, Finding{
		ID: "F-3333", Title: "stored xss in the comment box", Severity: "high",
		Confidence: ConfidenceLikely, Target: "shop.acme.example", Technique: "web", Tool: "sec_proof",
		Tags: []string{"class:" + ProofStoredXSS}, At: "2026-12-01T11:00:00Z",
		Evidence: Evidence{Tool: "sec_proof", Argv: []string{"x"}, Target: "shop.acme.example", Raw: "same thing again"},
	})
	d := BuildReport(g, dup, recs, opt)
	if d.Counts["total"] != 2 {
		t.Fatalf("counted %d findings, want 2 after de-duplication: %+v", d.Counts["total"], d.Confirmed)
	}
	body := RenderReport(d)
	// One block per finding, and the second copy of the same title does not get
	// its own block.
	if n := strings.Count(body, "### F-1111"); n != 1 {
		t.Fatalf("the confirmed finding has %d blocks, want 1", n)
	}
	if strings.Contains(body, "### F-3333") {
		t.Fatalf("the duplicate title got its own block")
	}
	if n := strings.Count(body, "| F-1111") + strings.Count(body, "| shop.acme.example | stored xss"); n > 1 {
		t.Fatalf("the ranked table lists the same finding %d times", n)
	}
}

func TestWriteReportWritesMarkdownAndJSON(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	dir := t.TempDir()
	md, js, err := WriteReport(dir, d, opt.Now)
	if err != nil {
		t.Fatalf("writing the report: %v", err)
	}
	if !strings.HasSuffix(md, "report-20261201-120000.md") {
		t.Fatalf("markdown path %q does not carry the timestamp", md)
	}
	if filepath.Dir(md) != filepath.Join(dir, "reports") {
		t.Fatalf("the report is not under reports/: %q", md)
	}
	b, err := os.ReadFile(md)
	if err != nil || !strings.Contains(string(b), "# تقرير اختبار اختراق: acme") {
		t.Fatalf("the markdown does not open with the title: %v", err)
	}
	if fi, err := os.Stat(md); err == nil && fi.Mode().Perm() != 0o600 {
		t.Fatalf("the report is %v, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(js)
	if err != nil {
		t.Fatalf("reading the json: %v", err)
	}
	var back ReportData
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("the json does not parse: %v", err)
	}
	if back.Counts["total"] != d.Counts["total"] || len(back.Confirmed) != 1 {
		t.Fatalf("the json and the markdown disagree: %+v", back.Counts)
	}
}

func TestReportRunAppendixPairsEachCommandWithItsExit(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	if len(d.Runs) != 1 {
		t.Fatalf("%d run(s), want 1", len(d.Runs))
	}
	r := d.Runs[0]
	if !r.Finished || r.Exit == nil || *r.Exit != 0 {
		t.Fatalf("the run was not paired with its result: %+v", r)
	}
	if !strings.Contains(r.Command, "proof.storedxss") {
		t.Fatalf("the run does not carry the command: %q", r.Command)
	}
	if len(d.Refusals) != 1 || !strings.Contains(d.Refusals[0].Reason, "out_of_scope") {
		t.Fatalf("the refusal is missing its reason: %+v", d.Refusals)
	}
	if len(d.Approvals) != 1 || len(d.ToolVersions) != 1 || !strings.Contains(d.ToolVersions[0], "7.94") {
		t.Fatalf("approvals %v, tool versions %v", d.Approvals, d.ToolVersions)
	}
}

// TestReportGolden pins the whole document. A change to the shape is a change a
// person has to accept, not something that slips through: run with
// -update-golden to write the new one and read the diff.
// A campaign that meets a finding again and sees nothing must say so in the
// finding block: silence kept the finding live with no sign it had been checked.
func TestReportShowsWhenTheLastAttemptSawNothing(t *testing.T) {
	f := ReportFinding{
		ID: "F-1", Title: "reflected input in q", Severity: "HIGH", Confidence: "confirmed",
		Target: "shop.example", At: "2026-12-11 10:00:00 +02:00", MatchedAt: "http://shop.example/s?q=x",
		Class: ProofEcho, Seen: 2, LastAt: "2026-12-13 09:00:00 +02:00", LastOutcome: OutcomeNotObserved,
	}
	var b strings.Builder
	renderFindingBlock(&b, f)
	out := b.String()
	if !strings.Contains(out, "آخر محاولة ملقتش الأثر") {
		t.Fatalf("the finding block does not say the last attempt saw nothing:\n%s", out)
	}
	if !strings.Contains(out, "إعادة الاختبار هي اللي تحدد") {
		t.Fatalf("the finding block does not say a retest classifies it:\n%s", out)
	}
	if !strings.Contains(out, "اتشاف 2 مرة") {
		t.Fatalf("the finding block does not say how many times it was seen:\n%s", out)
	}
}

func TestReportGolden(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	body := RenderReport(BuildReport(g, fs, recs, opt))
	path := filepath.Join("testdata", "report-golden.md")
	if *updateGolden {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the golden file: %v", err)
	}
	if string(want) != body {
		t.Fatalf("the report changed shape.\n--- want ---\n%s\n--- got ---\n%s", want, body)
	}
}

func TestReportEvidenceShowsTheDecisiveResponseLines(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	var redir ReportFinding
	for _, f := range d.Unconfirmed {
		if f.Class == ProofRedirect {
			redir = f
		}
	}
	if redir.ID == "" {
		t.Fatalf("the redirect finding is missing")
	}
	block := strings.Join(redir.EvidenceLines, "\n")
	if !strings.Contains(block, "GET http://shop.acme.example/go?next=") {
		t.Fatalf("the evidence does not show the request: %q", block)
	}
	if !strings.Contains(block, "HTTP 302") || !strings.Contains(block, "Location: https://eino-canary.example/abc") {
		t.Fatalf("a redirect evidence block has to show the status and the Location line: %q", block)
	}
	var xss ReportFinding
	for _, f := range d.Confirmed {
		if f.Class == ProofStoredXSS {
			xss = f
		}
	}
	if !strings.Contains(strings.Join(xss.EvidenceLines, "\n"), "<eino1>") {
		t.Fatalf("a reflection evidence block has to show the line carrying the value: %v", xss.EvidenceLines)
	}
}

func TestReportLocatesTheFindingWithTheFullURLAndParam(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	var redir ReportFinding
	for _, f := range d.Unconfirmed {
		if f.Class == ProofRedirect {
			redir = f
		}
	}
	if redir.MatchedAt != "http://shop.acme.example/go?next=" {
		t.Fatalf("matched_at %q, want the full url with the parameter", redir.MatchedAt)
	}
	if redir.Target != "shop.acme.example" {
		t.Fatalf("target changed to %q; it stays the host", redir.Target)
	}
}

func TestReportSaysWhatHappenedInArabic(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	var redir ReportFinding
	for _, f := range d.Unconfirmed {
		if f.Class == ProofRedirect {
			redir = f
		}
	}
	if !strings.Contains(redir.Observed, "الـ parameter next") {
		t.Fatalf("the observed sentence is not Arabic with the parameter kept: %q", redir.Observed)
	}
	if !strings.Contains(redir.Observed, "https://eino-canary.example/abc") || !strings.Contains(redir.Observed, "302") {
		t.Fatalf("the arabic sentence dropped the tokens: %q", redir.Observed)
	}
	if strings.Contains(redir.Observed, "decided the Location") {
		t.Fatalf("the report still prints the english sentence")
	}
	body := RenderReport(d)
	i := strings.Index(body, "أعلى المخاطر")
	if i < 0 || !strings.Contains(body[i:i+900], "الـ parameter") {
		t.Fatalf("the top risks block is not in Arabic")
	}
}

func TestReportCountsTheAuditRecordsItRead(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	if d.AuditRecords != len(recs) {
		t.Fatalf("audit record count %d, want %d", d.AuditRecords, len(recs))
	}
	body := RenderReport(d)
	if !strings.Contains(body, "5 سجل") {
		t.Fatalf("section 5 does not say how many records the chain holds")
	}
}

// The coverage section is built from the log, not from the findings. A class
// that ran against a parameter and confirmed nothing has no finding, so a
// coverage section read off the findings would not know it ran at all - and
// that is the case the section exists for.
func TestReportCoverageShowsAClassThatRanAndFoundNothing(t *testing.T) {
	g, _, recs, opt := reportFixture(t)
	recs = append(recs,
		Record{Seq: 90, At: "2026-12-01T11:00:00Z", Kind: KindDiscover, Tool: "sec_params",
			Target: "shop.acme.example", URL: "http://shop.acme.example/search?q=1", Params: []string{"q", "page"}},
		Record{Seq: 91, At: "2026-12-01T11:00:01Z", Kind: KindRun, Tool: "sec_proof",
			Class: ProofEcho, Target: "shop.acme.example", URL: "http://shop.acme.example/search", Param: "q"},
		Record{Seq: 92, At: "2026-12-01T11:00:02Z", Kind: KindRequest, Tool: "sec_proof", Target: "shop.acme.example"},
		Record{Seq: 93, At: "2026-12-01T11:00:03Z", Kind: KindResult, RunSeq: 91, Tool: "sec_proof",
			Class: ProofEcho, Target: "shop.acme.example", Outcome: OutcomeNoEffect, Requests: 1, Exit: intp(1),
			Detail: "proof.echo no_effect: the parameter did not come back (1 request(s))"},
	)
	d := BuildReport(g, nil, recs, opt)
	body := RenderReport(d)
	i := strings.Index(body, "## 9. التغطية")
	if i < 0 {
		t.Fatalf("there is no coverage section")
	}
	section := body[i:]
	if j := strings.Index(section, "## 10."); j > 0 {
		section = section[:j]
	}
	// The class that ran is in the table with its numbers, and the class that
	// had nothing to test is in the gap list with its own reason.
	for _, want := range []string{ProofEcho, "اتجربت", "طلبات 1", "باراميترات 1/2"} {
		if !strings.Contains(section, want) {
			t.Fatalf("the coverage section does not say %q:\n%s", want, section)
		}
	}
	if !strings.Contains(section, "ناقصة") || !strings.Contains(section, "page") {
		t.Fatalf("the parameter that was found and never probed is not reported:\n%s", section)
	}
	// The sentence a client quotes, and the count behind it.
	if !strings.Contains(section, "زوج (تارجت × فئة) اتنفذ فعلاً") {
		t.Fatalf("the coverage section carries no quotable sentence:\n%s", section)
	}
}

// Every number in the coverage table comes from the ledger, and the ledger is in
// the JSON export, so a reader can check the page against the data.
func TestReportJSONCarriesTheCoverageLedger(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	if d.Coverage.Ledger == nil {
		t.Fatalf("the report data carries no ledger")
	}
	if d.Coverage.Ledger.Cells != d.Coverage.Ledger.Exercised+d.Coverage.Ledger.Untested {
		t.Fatalf("the ledger's own counts do not add up: %+v", d.Coverage.Ledger)
	}
	if d.Coverage.Summary == "" || d.Coverage.Summary != d.Coverage.Ledger.Summary {
		t.Fatalf("the report summary and the ledger summary disagree")
	}
	raw, err := ReportJSON(d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"ledger"`) || !strings.Contains(string(raw), `"summary"`) {
		t.Fatalf("the JSON export does not carry the ledger")
	}
}
