package sec

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// A bench is a measurement against known answers. The engagement's own records
// say what ran; the ground truth says what was there to find. This file is the
// join between them, and it exists so that "we found six issues" becomes
// "of the eleven that were planted, we found six, we raised one thing that was
// not there, and we never reached two".
//
// Two rules are built into the code rather than into the prose, because a
// benchmark that can be gamed is worse than no benchmark:
//
//   - A target the tool could not reach is reported as unreachable and left out
//     of precision and recall. Counting an unreachable page as a clean result
//     is how a scanner reports a perfect score on a dead network.
//   - A finding that matches no ground-truth row is reported as unknown, not as
//     a false positive. The truth set is what we planted; it is not a claim that
//     nothing else was there, and calling an unplanted finding wrong would
//     punish the tool for being right.
//
// What is left as a false positive is a finding on a row that is labelled clean:
// an endpoint that was built not to have the bug, and answered as if it had it.

// TruthRow is one line of ground truth: a page, the parameter that carries the
// bug, the class that should catch it, and the lesson it mirrors when it comes
// from a lesson surface. Class is empty on a clean row.
type TruthRow struct {
	// Control marks a row that is known clean. It is scored as a clean row even
	// when it names the class that must not fire there.
	Control bool   `json:"control,omitempty"`
	ID      string `json:"id"`
	Set     string `json:"set"`
	Lesson  string `json:"lesson,omitempty"`
	// Vuln is what the row is, in one line, for the report's own readers.
	Vuln string `json:"vuln"`
	// Class is the proof class that should catch this. Empty means the page is
	// known clean: it is there to catch a tool that fires on everything.
	Class    string `json:"class"`
	URL      string `json:"url"`
	Param    string `json:"param,omitempty"`
	Severity string `json:"severity,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Positive says whether this row is something to find.
// Positive says this row is a planted bug. Control says it is the opposite: a
// page and parameter known to be clean, whose only job is to catch a tool that
// reports everything. A row is one or the other, never both: a control row that
// also carried a class was counted as a positive, which left the false positive
// rate with no rows to be a rate over.
func (r TruthRow) Positive() bool { return strings.TrimSpace(r.Class) != "" && !r.Control }

// BenchSet is the file that says what to run: where the set starts, how far the
// crawl may go, which classes to try, and where the ground truth lives.
type BenchSet struct {
	Set      string   `json:"set"`
	Root     string   `json:"root"`
	MaxPages int      `json:"max_pages,omitempty"`
	Depth    int      `json:"depth,omitempty"`
	Classes  []string `json:"classes"`
	Truth    string   `json:"truth"`
	// TraversalPayload and TraversalCanary are the fixture proof.traversal
	// needs: a file planted on the target and the token inside it. They are
	// set-level, not per-row, so the bench sends the same payload at every
	// parameter it finds and only the vulnerable one answers with the token.
	TraversalPayload string `json:"traversal_payload,omitempty"`
	TraversalCanary  string `json:"traversal_canary,omitempty"`
	// Seeds are pages to start from, in addition to the crawl. A target whose
	// links only exist in JavaScript cannot be walked, but a pentester with a
	// proxy log, an API spec or a URL list starts from URLs. Each seed is
	// checked against the scope like any other URL and each request is counted.
	Seeds []string `json:"seeds,omitempty"`
	// WriteReadURL is where a write class reads its value back from, when the
	// page it wrote to does not render it. Empty means read back from the page
	// that was written to.
	WriteReadURL string `json:"write_read_url,omitempty"`
	// Notes is for the reader: what this set is, and what it is not.
	Notes string `json:"notes,omitempty"`
}

// LoadBenchSet reads a set file and the truth file it points at. A relative
// truth path is resolved against the set file's own directory, so a set and its
// truth travel together.
func LoadBenchSet(path string) (BenchSet, []TruthRow, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return BenchSet{}, nil, fmt.Errorf("bench: %w", err)
	}
	var set BenchSet
	if err := json.Unmarshal(raw, &set); err != nil {
		return BenchSet{}, nil, fmt.Errorf("bench: %s: %w", path, err)
	}
	if strings.TrimSpace(set.Root) == "" {
		return BenchSet{}, nil, fmt.Errorf("bench: %s has no root", path)
	}
	if len(set.Classes) == 0 {
		return BenchSet{}, nil, fmt.Errorf("bench: %s names no classes to try", path)
	}
	truthPath := set.Truth
	if truthPath == "" {
		return BenchSet{}, nil, fmt.Errorf("bench: %s has no truth file", path)
	}
	if !filepath.IsAbs(truthPath) {
		truthPath = filepath.Join(filepath.Dir(path), truthPath)
	}
	rows, err := LoadTruth(truthPath)
	if err != nil {
		return BenchSet{}, nil, err
	}
	if set.Set == "" {
		set.Set = filepath.Base(filepath.Dir(truthPath))
	}
	return set, rows, nil
}

// LoadTruth reads a ground-truth file: one JSON object per line.
func LoadTruth(path string) ([]TruthRow, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("bench: %w", err)
	}
	defer fh.Close()
	var rows []TruthRow
	seen := map[string]bool{}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "//") {
			continue
		}
		var r TruthRow
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			return nil, fmt.Errorf("bench: %s line %d: %w", path, line, err)
		}
		if r.ID == "" {
			return nil, fmt.Errorf("bench: %s line %d: no id", path, line)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("bench: %s line %d: duplicate id %q", path, line, r.ID)
		}
		seen[r.ID] = true
		if strings.TrimSpace(r.URL) == "" {
			return nil, fmt.Errorf("bench: %s line %d: no url", path, line)
		}
		if r.Positive() && !strings.HasPrefix(r.Class, "proof.") {
			return nil, fmt.Errorf("bench: %s line %d: class %q is not a proof class", path, line, r.Class)
		}
		rows = append(rows, r)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("bench: %s: %w", path, err)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("bench: %s has no rows", path)
	}
	return rows, nil
}

// BenchURLKey is what two URLs for the same page have in common: host, port and
// path. The query is dropped on purpose, because a proof rewrites it: the page
// that carries the parameter is the same page whatever value was in it.
func BenchURLKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// A bare host is a target, not a URL.
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	host := strings.ToLower(u.Host)
	path := u.Path
	if path == "" {
		path = "/"
	}
	return host + path
}

// BenchHost is the host and port a row lives on, which is what the coverage
// ledger names its cells by.
func BenchHost(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	return strings.ToLower(u.Host)
}

// The statuses a scored row can end in.
const (
	// BenchDetected: the tool raised the issue the row says is there.
	BenchDetected = "detected"
	// BenchMissed: the class ran on that page and parameter and found nothing.
	BenchMissed = "missed"
	// BenchNotTested: the class that should have caught it never ran there, so
	// this row cannot say anything about detection either way.
	BenchNotTested = "not-tested"
	// BenchClean: a row labelled clean, and nothing was raised on it.
	BenchClean = "clean"
	// BenchFalsePositive: a row labelled clean, and something was raised.
	BenchFalsePositive = "false-positive"
	// BenchUnreachable: the page did not answer, so the row is out of the
	// measurement entirely.
	BenchUnreachable = "unreachable"
)

// BenchCell is one coverage cell, carried into the score so every row can be
// followed back to the ledger that counted it.
type BenchCell struct {
	Target   string `json:"target"`
	Activity string `json:"activity"`
	State    string `json:"state"`
	Runs     int    `json:"runs"`
	Requests int    `json:"requests"`
	// Uncounted marks a cell whose requests came from an external tool.
	Uncounted bool `json:"requests_uncounted,omitempty"`
}

func (c BenchCell) String() string {
	req := fmt.Sprintf("%d req", c.Requests)
	if c.Uncounted {
		req = "req n/a"
	}
	return fmt.Sprintf("%s %s: %s, %d run(s), %s", c.Target, c.Activity, c.State, c.Runs, req)
}

// BenchRow is one ground-truth row, scored.
type BenchRow struct {
	Truth    TruthRow `json:"truth"`
	Status   string   `json:"status"`
	CaughtBy []string `json:"caught_by,omitempty"`
	Findings []string `json:"findings,omitempty"`
	// TriedClasses is what actually ran against this row's page and parameter.
	TriedClasses []string `json:"tried_classes,omitempty"`
	// DiscoveredBy is "model", "layer" or empty when the page was never read.
	DiscoveredBy string `json:"discovered_by,omitempty"`
	// Seeded marks a row whose page came from the set's seed list rather than
	// from crawling: "found it" and "was told where to look" are different
	// claims and the report must not merge them.
	Seeded bool `json:"seeded,omitempty"`
	// Spec marks a row whose page was named by a published OpenAPI or Swagger
	// document. Crawled, seeded and spec-discovered are three different claims
	// and the report keeps them apart.
	Spec  bool        `json:"spec_discovered,omitempty"`
	Cells []BenchCell `json:"coverage_cells,omitempty"`
	Note  string      `json:"note,omitempty"`
}

// BenchUnknown is a finding that matched no ground-truth row.
type BenchUnknown struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Class    string `json:"class"`
	Param    string `json:"param"`
	URL      string `json:"url"`
	Severity string `json:"severity"`
}

// BenchScore is the whole measurement.
type BenchScore struct {
	Set     string  `json:"set"`
	Root    string  `json:"root"`
	Started string  `json:"started_at"`
	Planner string  `json:"planner"`
	Model   string  `json:"model,omitempty"`
	Seconds float64 `json:"wall_seconds"`

	// Requests is every HTTP request the run recorded, counted from the log's
	// request lines, not from a counter the run kept for itself.
	Requests int `json:"requests"`

	TruthRows  int `json:"truth_rows"`
	SeededRows int `json:"seeded_rows"`
	// SpecRows counts the rows whose page came from a published document.
	SpecRows   int `json:"spec_rows"`
	Positives  int `json:"positives"`
	Detected   int `json:"detected"`
	Missed     int `json:"missed"`
	NotTested  int `json:"not_tested"`
	CleanRows  int `json:"clean_rows"`
	CleanOK    int `json:"clean_untouched"`
	FalsePos   int `json:"false_positive_rows"`
	TPFindings int `json:"true_positive_findings"`
	FPFindings int `json:"false_positive_findings"`
	Unknown    int `json:"unknown_findings"`

	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	// RecallAll counts a row the tool never tested as a miss. Recall on its own
	// only counts rows the class actually ran against, so a tool that tests
	// nothing cannot look perfect by never trying.
	RecallAll float64 `json:"recall_counting_untested_as_missed"`
	FPR       float64 `json:"false_positive_rate"`

	Rows     []BenchRow     `json:"rows"`
	Unknowns []BenchUnknown `json:"unknown,omitempty"`
	// Partial says the set was not finished: the sweep still had pages that
	// were never run when this score was taken. A partial score names what is
	// missing, because a resumed sweep that reports a full-set number is the
	// same failure as a silent exit.
	Partial bool     `json:"partial,omitempty"`
	Missing []string `json:"missing_pages,omitempty"`
	// Covered are the pages the sweep actually ran. With Set and Missing they
	// say exactly what a number was computed over.
	Covered []string `json:"covered_pages,omitempty"`
	// ModelDiscoveries and LayerDiscoveries count who read the pages: the model
	// through sec_params, the layer through sec_layer when the model produced
	// nothing. One number cannot say how much of the coverage the layer bought.
	ModelDiscoveries int `json:"model_discoveries"`
	LayerDiscoveries int `json:"layer_discoveries"`
	// Unreachable and NotTestedIDs name the rows left out of the numbers, so
	// the exclusion is visible instead of being a smaller denominator nobody
	// can see.
	Unreachable  []string `json:"unreachable,omitempty"`
	NotTestedIDs []string `json:"not_tested_ids,omitempty"`
}

// ScoreInput is everything the score is computed from: the ground truth, what
// the engagement stored, and what the log says ran.
type ScoreInput struct {
	Set      BenchSet
	Truth    []TruthRow
	Findings []Finding
	Records  []Record
	Cells    []CoverageCell
	// Live says which pages answered a plain GET. It is measured by the caller
	// after the run and never used to choose a parameter or a class.
	Live    map[string]bool
	Started string
	Planner string
	Model   string
	Seconds float64
}

type scoredFinding struct {
	f     Finding
	class string
	param string
	key   string
	used  bool
}

func tagValue(tags []string, prefix string) string {
	for _, t := range tags {
		if strings.HasPrefix(t, prefix) {
			return strings.TrimPrefix(t, prefix)
		}
	}
	return ""
}

// ScoreBench joins the ground truth to what was found. It is a pure function of
// its inputs so a test can hand it a small world and check the arithmetic.
func ScoreBench(in ScoreInput) BenchScore {
	s := BenchScore{
		Set: in.Set.Set, Root: in.Set.Root, Started: in.Started, Planner: in.Planner,
		Model: in.Model, Seconds: in.Seconds, TruthRows: len(in.Truth),
	}
	// Requests are counted from the log, and only the ones this run's tools
	// sent: the reachability check the scorer itself does is not scan work.
	for _, rec := range in.Records {
		if rec.Kind != KindRequest {
			continue
		}
		switch rec.Tool {
		case "sec_proof", "sec_crawl", "sec_params", "sec_scan", "sec_spec":
			s.Requests++
		}
	}

	// What ran, from the log: a proof run record names its class, its URL and
	// its parameter, so the tried set is the log rather than the planner's own
	// opinion of what it did.
	// Who read each page, from the discovery records: sec_params is the model,
	// sec_layer is the weak-model layer reading because the model produced
	// nothing.
	discoveredBy := map[string]string{}
	for _, rec := range in.Records {
		if rec.Kind != KindDiscover || rec.URL == "" {
			continue
		}
		k := BenchURLKey(rec.URL)
		switch rec.Tool {
		case "sec_layer":
			discoveredBy[k] = "layer"
			s.LayerDiscoveries++
		case "sec_params":
			if discoveredBy[k] == "" {
				discoveredBy[k] = "model"
			}
			s.ModelDiscoveries++
		}
	}
	// sec_params and sec_layer records only exist when a model drove the turn,
	// so discovery records settle the label even when the caller left the
	// default "scripted".
	if s.Planner == "" || (s.Planner == "scripted" && (s.ModelDiscoveries > 0 || s.LayerDiscoveries > 0)) {
		s.Planner = "model"
	}
	tried := map[string][]string{}
	for _, rec := range in.Records {
		if rec.Kind != KindRun || rec.Class == "" || rec.URL == "" {
			continue
		}
		k := BenchURLKey(rec.URL) + "|" + rec.Param
		tried[k] = append(tried[k], rec.Class)
	}

	var fs []*scoredFinding
	for _, f := range in.Findings {
		key := BenchURLKey(f.TargetURL)
		if key == "" {
			key = BenchURLKey(f.Target)
		}
		fs = append(fs, &scoredFinding{f: f, class: tagValue(f.Tags, "class:"), param: tagValue(f.Tags, "param:"), key: key})
	}

	live := in.Live
	specKeys := map[string]bool{}
	for _, rec := range in.Records {
		if rec.Kind == KindDiscover && rec.Tool == "sec_spec" && rec.URL != "" {
			specKeys[BenchURLKey(rec.URL)] = true
		}
	}
	seedKeys := make(map[string]bool, len(in.Set.Seeds))
	for _, seed := range in.Set.Seeds {
		seedKeys[BenchURLKey(seed)] = true
	}
	for _, row := range in.Truth {
		key := BenchURLKey(row.URL)
		host := BenchHost(row.URL)
		br := BenchRow{Truth: row, TriedClasses: tried[key+"|"+row.Param], DiscoveredBy: discoveredBy[key], Seeded: seedKeys[key]}
		if br.Seeded {
			s.SeededRows++
		}
		if specKeys[key] {
			br.Spec = true
			s.SpecRows++
		}
		for _, c := range in.Cells {
			if benchSameHost(c.Target, host) {
				br.Cells = append(br.Cells, BenchCell{Target: c.Target, Activity: c.Activity, State: c.State,
					Runs: c.Runs, Requests: c.Requests, Uncounted: c.RequestsUncounted})
			}
		}
		var matched []*scoredFinding
		for _, sf := range fs {
			if sf.key != key {
				continue
			}
			if sf.param != row.Param {
				continue
			}
			matched = append(matched, sf)
		}
		reachable, checked := live[key]
		switch {
		case checked && !reachable:
			br.Status = BenchUnreachable
			br.Note = "the page did not answer a plain GET, so this row is out of the measurement"
			s.Unreachable = append(s.Unreachable, row.ID)
		case row.Positive():
			if len(matched) > 0 {
				br.Status = BenchDetected
				for _, sf := range matched {
					sf.used = true
					br.Findings = append(br.Findings, sf.f.ID)
					if !containsStr(br.CaughtBy, sf.class) {
						br.CaughtBy = append(br.CaughtBy, sf.class)
					}
				}
				sort.Strings(br.CaughtBy)
				if !containsStr(br.CaughtBy, row.Class) {
					br.Note = fmt.Sprintf("caught by %s, not by the class this row expects (%s)", strings.Join(br.CaughtBy, ", "), row.Class)
				}
			} else if !containsStr(br.TriedClasses, row.Class) {
				br.Status = BenchNotTested
				if len(br.TriedClasses) == 0 {
					br.Note = "no class ran on this page and parameter"
				} else {
					br.Note = fmt.Sprintf("%s never ran here; what ran was %s", row.Class, strings.Join(br.TriedClasses, ", "))
				}
				s.NotTested++
				s.NotTestedIDs = append(s.NotTestedIDs, row.ID)
			} else {
				br.Status = BenchMissed
				br.Note = fmt.Sprintf("%s ran and observed nothing", row.Class)
			}
			s.Positives++
			switch br.Status {
			case BenchDetected:
				s.Detected++
			case BenchMissed:
				s.Missed++
			}
		default:
			s.CleanRows++
			// A control row makes one claim: the class it names must not fire
			// on this page and parameter. Two things are filtered out here. A
			// finding that already answered a planted row is one answer, not
			// two: claiming it again as a false positive counted the same
			// finding as a true positive and a false positive at once, which is
			// how one SQLi finding made the false positive rate 0.500. And a
			// finding of another class is not what this row is about.
			var onRow []*scoredFinding
			for _, sf := range matched {
				if sf.used {
					continue
				}
				// A control row that names a class claims only that class; a row
				// that names none claims that nothing at all should fire here.
				if row.Class != "" && sf.class != row.Class {
					continue
				}
				onRow = append(onRow, sf)
			}
			if len(onRow) > 0 {
				br.Status = BenchFalsePositive
				for _, sf := range onRow {
					sf.used = true
					br.Findings = append(br.Findings, sf.f.ID)
					if !containsStr(br.CaughtBy, sf.class) {
						br.CaughtBy = append(br.CaughtBy, sf.class)
					}
				}
				sort.Strings(br.CaughtBy)
				s.FalsePos++
				br.Note = "labelled clean, and the tool raised " + strings.Join(br.CaughtBy, ", ")
			} else {
				br.Status = BenchClean
				s.CleanOK++
			}
		}
		s.Rows = append(s.Rows, br)
	}

	// Findings nobody planted are unknown, not wrong.
	for _, sf := range fs {
		if sf.used {
			continue
		}
		s.Unknowns = append(s.Unknowns, BenchUnknown{ID: sf.f.ID, Title: sf.f.Title, Class: sf.class,
			Param: sf.param, URL: sf.f.TargetURL, Severity: sf.f.Severity})
	}
	s.Unknown = len(s.Unknowns)

	// Precision counts findings, because that is the claim a report makes: of
	// the things we said, how many were there. Recall counts rows, because the
	// question there is how much of what was planted was found.
	for _, br := range s.Rows {
		if br.Truth.Positive() {
			s.TPFindings += len(br.Findings)
		} else if br.Status == BenchFalsePositive {
			s.FPFindings += len(br.Findings)
		}
	}
	if d := s.TPFindings + s.FPFindings; d > 0 {
		s.Precision = float64(s.TPFindings) / float64(d)
	}
	tested := s.Positives - s.NotTested
	if tested > 0 {
		s.Recall = float64(s.Detected) / float64(tested)
	}
	if s.Positives > 0 {
		s.RecallAll = float64(s.Detected) / float64(s.Positives)
	}
	if s.CleanRows > 0 {
		s.FPR = float64(s.FPFindings) / float64(s.CleanRows)
	}
	sort.SliceStable(s.Rows, func(i, j int) bool { return s.Rows[i].Truth.ID < s.Rows[j].Truth.ID })
	return s
}

func containsStr(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// sameHost compares a ledger target with a row's host, with and without the
// port, because the ledger keeps whichever form the run recorded.
func benchSameHost(cellTarget, rowHost string) bool {
	if cellTarget == rowHost {
		return true
	}
	if i := strings.LastIndex(rowHost, ":"); i > 0 {
		return cellTarget == rowHost[:i]
	}
	return false
}

// RenderBenchScore prints the score as the lines a person reads: one line per
// truth row, then the numbers and what they were computed from.
func RenderBenchScore(s BenchScore) []string {
	var out []string
	if s.Partial {
		// A partial set does not print a recall: the number would be quoted as
		// if the set had been run.
		out = append(out, fmt.Sprintf("bench %s: PARTIAL, %d of %d page(s) never run", s.Set, len(s.Missing), len(s.Missing)+len(s.Covered)))
		for _, m := range s.Missing {
			out = append(out, "  never run: "+m)
		}
		out = append(out, "  no recall or precision is printed over a set that was not fully run")
		return out
	}
	out = append(out, fmt.Sprintf("bench %s: %d truth row(s) on %s", s.Set, s.TruthRows, s.Root))
	out = append(out, fmt.Sprintf("  planner %s%s, %d request(s), %.1fs",
		s.Planner, modelSuffix(s.Model), s.Requests, s.Seconds))
	out = append(out, fmt.Sprintf("  discoveries: model %d, layer %d", s.ModelDiscoveries, s.LayerDiscoveries))
	out = append(out, "")
	for _, r := range s.Rows {
		line := fmt.Sprintf("  %-28s %-14s", r.Truth.ID, r.Status)
		if r.DiscoveredBy != "" {
			line += fmt.Sprintf(" [read by %s]", r.DiscoveredBy)
		}
		if r.Seeded {
			line += " [seeded]"
		}
		if r.Spec {
			line += " [spec]"
		}
		if r.Truth.Positive() {
			line += fmt.Sprintf(" class %-20s param %-14s", r.Truth.Class, benchOrDash(r.Truth.Param))
		} else {
			line += fmt.Sprintf(" %-32s param %-14s", "(clean row)", benchOrDash(r.Truth.Param))
		}
		if len(r.CaughtBy) > 0 {
			line += " by " + strings.Join(r.CaughtBy, ",")
		}
		out = append(out, line)
		if r.Note != "" {
			out = append(out, "      "+r.Note)
		}
		if len(r.Findings) > 0 {
			out = append(out, "      findings: "+strings.Join(r.Findings, " "))
		}
	}
	if len(s.Unknowns) > 0 {
		out = append(out, "", "  found, but not planted (reported as unknown, not as a false positive):")
		for _, u := range s.Unknowns {
			out = append(out, fmt.Sprintf("    %s %s %s on %s (%s)", u.ID, u.Class, u.Param, u.URL, u.Severity))
		}
	}
	if len(s.Unreachable) > 0 {
		out = append(out, "", "  excluded, the page did not answer: "+strings.Join(s.Unreachable, ", "))
	}
	if len(s.NotTestedIDs) > 0 {
		out = append(out, "  excluded from recall, the class never ran: "+strings.Join(s.NotTestedIDs, ", "))
	}
	out = append(out, "")
	// A precision of 0 when nothing was raised is not a zero: it is a question
	// with no answer, and printing 0.000 would read as "everything it said was
	// wrong" when it said nothing.
	if s.TPFindings+s.FPFindings == 0 {
		out = append(out, "  precision n/a (nothing was raised, so there is nothing to be right or wrong about)")
	} else {
		out = append(out, fmt.Sprintf("  precision %.3f (%d true-positive finding(s) / %d raised on planted rows)",
			s.Precision, s.TPFindings, s.TPFindings+s.FPFindings))
	}
	out = append(out, fmt.Sprintf("  recall    %.3f (%d of %d row(s) the class actually ran against)",
		s.Recall, s.Detected, s.Positives-s.NotTested))
	out = append(out, fmt.Sprintf("  recall*   %.3f (%d of %d row(s), counting the %d never tested as missed)",
		s.RecallAll, s.Detected, s.Positives, s.NotTested))
	out = append(out, fmt.Sprintf("  FPR       %.3f (%d finding(s) on %d clean row(s))",
		s.FPR, s.FPFindings, s.CleanRows))
	out = append(out, fmt.Sprintf("  unknown   %d finding(s) matched no truth row", s.Unknown))
	if s.Partial {
		out = append(out, "")
		out = append(out, fmt.Sprintf("  PARTIAL SET: %d page(s) were never run, so these numbers are not the set's:", len(s.Missing)))
		for _, m := range s.Missing {
			out = append(out, "    never run: "+m)
		}
	}
	return out
}

func modelSuffix(model string) string {
	if strings.TrimSpace(model) == "" {
		return ""
	}
	return " (" + model + ")"
}

func benchOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
