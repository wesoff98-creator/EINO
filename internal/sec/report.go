package sec

import (
	"encoding/json"
	"fmt"
	"github.com/wesoff98-creator/eino/internal/redact"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ReportVersion and ReportBuildDate name the build that wrote a report. The
// command layer sets them once at start-up; a report that cannot name its own
// build cannot be reproduced.
var (
	ReportVersion   = "unknown"
	ReportBuildDate = ""
)

// ShortHash is the first twelve characters of a hash, for a line that has to
// stay readable on a phone.
func ShortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

// ReportOptions is what the report needs from the command layer: which build
// produced it and what "now" is. Everything else comes from the engagement.
type ReportOptions struct {
	Version   string
	BuildDate string
	Now       time.Time
	// TZ is the zone the times are printed in. The operator reads the report on
	// a phone in his own zone, so a run at 21:05 local does not print as 18:05.
	TZ *time.Location
	// Retests is the retest log, read by the caller. The report prints the last
	// result per finding and nothing invented.
	Retests []RetestResult
}

// ReportRetest is one finding re-checked, as the report prints it.
type ReportRetest struct {
	FindingID  string `json:"finding_id"`
	Class      string `json:"class"`
	Target     string `json:"target"`
	Param      string `json:"param,omitempty"`
	Verdict    string `json:"verdict"`
	Reason     string `json:"reason"`
	ReasonCode string `json:"reason_code,omitempty"`
	// StatusBefore and RedirectsBefore are what the finding recorded.
	StatusBefore    int           `json:"status_before,omitempty"`
	RedirectsBefore int           `json:"redirects_before,omitempty"`
	OriginalAt      string        `json:"original_at,omitempty"`
	RetestedAt      string        `json:"retested_at"`
	Request         ProofRequest  `json:"request"`
	Response        ProofResponse `json:"response"`
	Replay          string        `json:"replay,omitempty"`
}

// ReportFinding is one finding as the report prints it.
type ReportFinding struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Target     string `json:"target"`
	MatchedAt  string `json:"matched_at"`
	Class      string `json:"class,omitempty"`
	CWE        string `json:"cwe,omitempty"`
	CWEName    string `json:"cwe_name,omitempty"`
	CWELink    string `json:"cwe_link,omitempty"`
	// Seen is how many times the campaign met this issue, and LastAt/LastOutcome
	// are the last meeting. A finding whose last attempt saw nothing says so
	// instead of staying live with no sign that it was checked again.
	Seen        int    `json:"seen,omitempty"`
	LastAt      string `json:"last_at,omitempty"`
	LastOutcome string `json:"last_outcome,omitempty"`
	Remedy      string `json:"remedy,omitempty"`
	Evidence    string `json:"evidence"`
	// EvidenceLines is the evidence block as it is printed: the request, the
	// status line, and the one header or line that decides the claim. A report
	// that asserts without showing is a report the client argues down.
	EvidenceLines []string `json:"evidence_lines,omitempty"`
	Observed      string   `json:"observed,omitempty"`
	Control       string   `json:"control,omitempty"`
	Replay        string   `json:"replay,omitempty"`
	At            string   `json:"at"`
	References    []string `json:"references,omitempty"`
}

// ReportRun is one command the engagement ran, with its result.
type ReportRun struct {
	Seq int64 `json:"seq"`
	// Kind is the record kind, so a reader of the report can tell a canary
	// plant from an ordinary run without parsing a sentence.
	Kind     string `json:"kind,omitempty"`
	Command  string `json:"command"`
	Target   string `json:"target,omitempty"`
	At       string `json:"at"`
	Exit     *int   `json:"exit,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Finished bool   `json:"finished"`
}

// ReportRefusal is one thing the guard or a tool refused, and why.
type ReportRefusal struct {
	Seq     int64  `json:"seq"`
	Target  string `json:"target,omitempty"`
	At      string `json:"at"`
	Reason  string `json:"reason"`
	Attempt int    `json:"attempt,omitempty"`
}

// ReportScope is the authorization as text, with the hash that binds it.
type ReportScope struct {
	Engagement     string   `json:"engagement"`
	Targets        []string `json:"targets"`
	Techniques     []string `json:"techniques"`
	PayloadClasses []string `json:"payload_classes,omitempty"`
	Ports          string   `json:"ports,omitempty"`
	StartsAt       string   `json:"starts_at,omitempty"`
	EndsAt         string   `json:"ends_at,omitempty"`
	Hash           string   `json:"hash"`
	AuthorizedBy   string   `json:"authorized_by,omitempty"`
	Method         string   `json:"method,omitempty"`
	SignedAt       string   `json:"signed_at,omitempty"`
	ConfirmedBy    string   `json:"confirmed_by,omitempty"`
	ConfirmedAt    string   `json:"confirmed_at,omitempty"`
	// AuthzMAC is the digest of the authorization record in force, and
	// AuthzSeq is its number in authorization.jsonl. The report cites both so a
	// reader can find the record that was verified, and AuthzNote says in one
	// sentence what that digest does and does not prove.
	AuthzMAC  string `json:"authz_mac,omitempty"`
	AuthzSeq  int    `json:"authz_seq,omitempty"`
	AuthzNote string `json:"authz_note,omitempty"`
	// AuthzCount is how many records the chain holds and AuthzFirstAt is when
	// the oldest one was signed. They are printed next to the digest so a client
	// holding an older report can see that the history got shorter: a chain can
	// be deleted and re-confirmed, and the length is the only thing that shows
	// it happened.
	AuthzCount   int    `json:"authz_count,omitempty"`
	AuthzFirstAt string `json:"authz_first_at,omitempty"`
}

// ReportCoverage is what was tested and what was blocked, so "no findings" is
// never printed without "in what". Ledger is the whole thing, counted from the
// log; the short lists beside it are derived from the ledger so the two cannot
// disagree.
type ReportCoverage struct {
	Ledger        *Coverage `json:"ledger,omitempty"`
	Summary       string    `json:"summary,omitempty"`
	TargetsTested []string  `json:"targets_tested"`
	// LocalRuns and AuthorisedRuns split the runs by what allowed them: a local
	// pass ran because the target was local, an authorised run because a signed
	// scope covered it. A report that merged the two would overstate what was
	// signed, and once any binary can run the local count grows.
	LocalRuns      int      `json:"local_runs"`
	AuthorisedRuns int      `json:"authorised_runs"`
	ClassesRun     []string `json:"classes_run"`
	Blocked        []string `json:"blocked,omitempty"`
	Limitations    []string `json:"limitations"`
}

// ReportData is the report as data. The Markdown is rendered from it, and the
// JSON export is this struct, so the two cannot drift apart.
type ReportData struct {
	GeneratedAt  string          `json:"generated_at"`
	EinoVersion  string          `json:"eino_version"`
	BuildDate    string          `json:"build_date,omitempty"`
	Engagement   string          `json:"engagement"`
	Counts       map[string]int  `json:"counts"`
	Confirmed    []ReportFinding `json:"confirmed"`
	Unconfirmed  []ReportFinding `json:"unconfirmed"`
	Runs         []ReportRun     `json:"runs"`
	Refusals     []ReportRefusal `json:"refusals"`
	Approvals    []string        `json:"approvals"`
	ToolVersions []string        `json:"tool_versions"`
	Scope        ReportScope     `json:"scope"`
	Coverage     ReportCoverage  `json:"coverage"`
	// Retests is the last retest of every finding that has one, in finding
	// order. A report with no retest says so in words instead of printing an
	// empty table.
	Retests []ReportRetest `json:"retests,omitempty"`
	// Campaign is the engagement by local day: what ran, how many requests, what
	// was found and what was retested. A client reads a campaign as a timeline.
	Campaign        []ReportDay `json:"campaign,omitempty"`
	CampaignSummary string      `json:"campaign_summary,omitempty"`
	// Notes are the analyst's own words, kept in their own section. A scanner
	// report and a person's report differ by exactly this: what somebody who
	// was looking at the target noticed.
	Notes        []Note `json:"analyst_notes,omitempty"`
	AuditHead    string `json:"audit_head,omitempty"`
	AuditRecords int    `json:"audit_records"`
}

// BuildReport turns the engagement into report data. It never invents a value:
// a field with nothing behind it is empty and the renderer says so.
func BuildReport(g *Guard, findings []Finding, records []Record, opt ReportOptions) ReportData {
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	tz := opt.TZ
	if tz == nil {
		tz = now.Location()
	}
	at := func(s string) string { return localTime(s, tz) }

	d := ReportData{
		GeneratedAt: now.In(tz).Format("2006-01-02 15:04:05 -07:00"),
		EinoVersion: opt.Version,
		BuildDate:   opt.BuildDate,
		Counts:      map[string]int{},
		Retests:     retestsFor(opt.Retests, at),
	}
	if d.EinoVersion == "" {
		d.EinoVersion = "unknown"
	}
	if g != nil && g.Scope != nil {
		sc := g.Scope
		d.Engagement = sc.Engagement
		d.Scope = ReportScope{
			Engagement:     sc.Engagement,
			Targets:        append([]string{}, sc.Targets...),
			Techniques:     append([]string{}, sc.Techniques...),
			PayloadClasses: append([]string{}, sc.PayloadClasses...),
			Ports:          sc.Ports,
			StartsAt:       at(sc.StartsAt),
			EndsAt:         at(sc.EndsAt),
			Hash:           ScopeHash(sc),
			ConfirmedBy:    sc.ConfirmedBy,
			ConfirmedAt:    at(sc.ConfirmedAt),
		}
		if a := sc.Authorization; a != nil {
			d.Scope.AuthorizedBy = a.AuthorizedBy
			d.Scope.Method = a.Method
			d.Scope.SignedAt = at(a.SignedAt)
			if sc.Record != nil {
				d.Scope.AuthzMAC = sc.Record.RecordHMAC
				d.Scope.AuthzSeq = sc.Record.RecordSeq
			}
			d.Scope.AuthzCount = g.AuthzCount
			if g.AuthzFirstAt != "" {
				d.Scope.AuthzFirstAt = at(g.AuthzFirstAt)
			}
			// The sentence travels with the digest it describes: a report that
			// cites a digest without saying what it proves invites the reader to
			// assume a signature it never had.
			d.Scope.AuthzNote = AuthzNote
		}
	}

	// One finding per id and one per target+title: a retest updates a finding,
	// and a report that lists it twice is a report nobody trusts.
	seenID := map[string]bool{}
	seenKey := map[string]bool{}
	var kept []Finding
	for _, f := range Rank(findings) {
		key := strings.ToLower(f.Target) + "|" + strings.ToLower(f.Title)
		if f.ID != "" && seenID[f.ID] {
			continue
		}
		if seenKey[key] {
			continue
		}
		seenID[f.ID] = true
		seenKey[key] = true
		kept = append(kept, f)
	}

	for _, f := range kept {
		rf := reportFinding(f, at)
		switch strings.ToLower(f.Confidence) {
		case ConfidenceConfirmed:
			d.Confirmed = append(d.Confirmed, rf)
		default:
			d.Unconfirmed = append(d.Unconfirmed, rf)
		}
	}
	d.Counts["confirmed"] = len(d.Confirmed)
	d.Counts["likely"] = 0
	d.Counts["observed"] = 0
	d.Counts["unverified"] = 0
	for _, f := range d.Unconfirmed {
		d.Counts[strings.ToLower(f.Confidence)]++
	}
	d.Counts["total"] = len(kept)

	// Runs, refusals, approvals and tool versions, in log order.
	open := map[int64]int{}
	for _, rec := range records {
		switch rec.Kind {
		case KindRun:
			rr := ReportRun{Seq: rec.Seq, Kind: rec.Kind, Command: commandLine(rec), Target: rec.Target, At: at(rec.At)}
			d.Runs = append(d.Runs, rr)
			open[rec.Seq] = len(d.Runs) - 1
		case KindResult:
			// The result belongs to the latest unfinished run of the same tool.
			for i := len(d.Runs) - 1; i >= 0; i-- {
				if d.Runs[i].Tool() == rec.Tool && !d.Runs[i].Finished {
					d.Runs[i].Finished = true
					d.Runs[i].Exit = rec.Exit
					d.Runs[i].Detail = rec.Detail
					break
				}
			}
		case KindRefusal:
			d.Refusals = append(d.Refusals, ReportRefusal{Seq: rec.Seq, Target: rec.Target, At: at(rec.At), Reason: rec.Detail})
		case KindApproval:
			d.Approvals = append(d.Approvals, at(rec.At)+"  "+rec.Detail)
		case KindToolVer:
			line := rec.Tool
			if rec.Detail != "" {
				line = rec.Tool + " " + rec.Detail
			}
			d.ToolVersions = append(d.ToolVersions, line)
		}
	}

	// Coverage comes from the ledger, which counts runs.jsonl and
	// findings.jsonl and nothing else. It used to be read off the findings,
	// which made a class that ran and found nothing invisible: the one case the
	// coverage section exists for.
	// The campaign timeline is counted from the same records the coverage ledger
	// reads, grouped by the local day each one happened on.
	d.Campaign = CampaignDays(records, opt.Retests, kept, tz)
	d.CampaignSummary = campaignSummary(d.Campaign)

	// The analyst notes are read from the same log, in the order they were
	// written, so a note cannot be added to a report after the fact.
	for _, rec := range records {
		if rec.Kind != KindNote {
			continue
		}
		d.Notes = append(d.Notes, NoteFromRecord(rec))
	}

	led := BuildCoverage(g, records, kept)
	d.Coverage.Ledger = led
	d.Coverage.Summary = led.Summary
	d.Coverage.LocalRuns = led.LocalRuns
	d.Coverage.AuthorisedRuns = led.AuthorisedRuns
	for _, t := range led.Targets {
		if t.Runs > 0 {
			d.Coverage.TargetsTested = append(d.Coverage.TargetsTested, t.Target)
		}
		for _, cell := range t.Cells {
			if cell.Runs > 0 && !containsFold(d.Coverage.ClassesRun, cell.Activity) {
				d.Coverage.ClassesRun = append(d.Coverage.ClassesRun, cell.Activity)
			}
			if cell.State == CovBlocked && cell.Reason != "" {
				d.Coverage.Blocked = append(d.Coverage.Blocked, t.Target+" × "+cell.Activity+": "+cell.Reason)
			}
		}
		for _, r := range t.Refusals {
			d.Coverage.Blocked = append(d.Coverage.Blocked, t.Target+": "+r)
		}
	}
	sort.Strings(d.Coverage.TargetsTested)
	sort.Strings(d.Coverage.ClassesRun)
	d.Coverage.Limitations = limitations(d)
	d.AuditRecords = len(records)
	if n := len(records); n > 0 {
		d.AuditHead = records[n-1].Hash
	}

	return d
}

// Tool is the tool a run record names, read back from the command line.
func (r ReportRun) Tool() string {
	if i := strings.IndexByte(r.Command, ' '); i > 0 {
		return r.Command[:i]
	}
	return r.Command
}

func commandLine(rec Record) string {
	if len(rec.Argv) == 0 {
		return rec.Tool
	}
	// The recorded argv often starts with the tool name again (sec_proof
	// sec_proof ...). Printing it twice makes the appendix look broken.
	argv := rec.Argv
	if len(argv) > 0 && argv[0] == rec.Tool {
		argv = argv[1:]
	}
	return strings.TrimSpace(rec.Tool + " " + strings.Join(argv, " "))
}

// limitations is the honest list of what this engagement could not see. It is
// built from what the log says, plus the fixed facts of running on a phone.
// canaryCounts reads the writes the tool made on a target out of the log: how
// many it planted, how many it removed, and how many are still there. A report
// that hides a file it left behind is a report nobody can act on.
func canaryCounts(runs []ReportRun) (plants, cleanups, leftovers int) {
	for _, r := range runs {
		switch r.Kind {
		case KindCanaryPlant:
			plants++
		case KindCanaryCleanup:
			if strings.Contains(r.Detail, "leftover") {
				leftovers++
			} else {
				cleanups++
			}
		}
	}
	return plants, cleanups, leftovers
}

func limitations(d ReportData) []string {
	out := []string{
		"فحص connect مش SYN: على Termux من غير root مفيش raw sockets، فبعض المنافذ المفلترة بتظهر مقفولة.",
		"مفيش شغل على طبقة الشبكة أو ARP: الأداة بتشتغل على HTTP/HTTPS بس.",
		"أي مسار اتغطّى بأداة واحدة بس (scanner أو proof) ومحدش أكّده تاني، متعامل معاه على إنه احتمال مش يقين.",
	}
	if plants, cleanups, leftovers := canaryCounts(d.Runs); plants > 0 {
		line := fmt.Sprintf("the tool wrote a canary file to the target %d time(s) to prove traversal, and removed it %d time(s).", plants, cleanups)
		if leftovers > 0 {
			line += fmt.Sprintf(" %d file(s) are still on the target: the cleanup failed and the path is in the log.", leftovers)
		}
		out = append(out, line)
	}
	if len(d.Refusals) > 0 {
		out = append(out, fmt.Sprintf("فيه %d محاولة اترفضت، وكلها في ملحق الرفض بالسبب: الحارس مش بيسكت عن حاجة.", len(d.Refusals)))
	}
	if len(d.ToolVersions) == 0 {
		out = append(out, "مفيش أداة خارجية اتشغلت في الـ engagement ده (كل الشغل بروفات HTTP جوه الأداة)، فمفيش إصدارات أدوات تتكتب.")
	}
	return out
}

func reportFinding(f Finding, at func(string) string) ReportFinding {
	rf := ReportFinding{
		ID:         f.ID,
		Title:      f.Title,
		Severity:   strings.ToUpper(f.Severity),
		Confidence: f.Confidence,
		Target:     f.Target,
		At:         at(f.At),
		Evidence:   reportFirstLine(f.Evidence.Raw),
		Seen:       1 + len(f.Sightings),
	}
	if n := len(f.Sightings); n > 0 {
		rf.LastAt = at(f.Sightings[n-1].At)
		rf.LastOutcome = f.Sightings[n-1].Outcome
	}
	if f.Port > 0 {
		rf.Target = fmt.Sprintf("%s:%d", f.Target, f.Port)
	}
	rf.MatchedAt = f.Target
	if c := ClassOfFinding(f); c != "" {
		rf.Class = c
		// The stored title is the tool's own line ("proof.echo proved on ...").
		// A report reads better, and says the same thing, with the weakness
		// named and the parameter it was proved in.
		if human, ok := TitleFor(c); ok {
			where := ""
			for _, t := range f.Tags {
				if strings.HasPrefix(t, "param:") {
					where = " in " + strings.TrimPrefix(t, "param:")
				}
			}
			rf.Title = human + where
		}
		if rem, ok := RemedyFor(c); ok {
			rf.CWE = rem.CWE
			rf.CWEName = rem.Name
			rf.CWELink = CWELink(rem.CWE)
			rf.Remedy = rem.Fix
			rf.References = append(rf.References, rem.References...)
		}
	}
	if rf.CWELink != "" {
		rf.References = append([]string{rf.CWELink}, rf.References...)
	}
	if p := f.Proof; p != nil {
		rf.EvidenceLines = evidenceLines(p)
		rf.Evidence = strings.Join(rf.EvidenceLines, "\n")
		if ar := observedArabic(p, paramOf(f)); ar != "" {
			rf.Observed = ar
		} else if p.Observed != "" {
			rf.Observed = p.Observed
		}
		if p.Replay != "" {
			rf.Replay = p.Replay
		}
		if p.Control.URL != "" {
			rf.Control = fmt.Sprintf("%s %s", p.Control.Method, p.Control.URL)
		}
		if rf.Evidence == "" && p.Response.Excerpt != "" {
			rf.Evidence = reportFirstLine(p.Response.Excerpt)
		}
		// The full URL with the affected parameter: the host alone leaves two
		// findings on one box indistinguishable, and the client unable to find
		// the line to fix.
		if full := affectedURL(p, paramOf(f)); full != "" {
			rf.MatchedAt = full
		}
	}
	if rf.Evidence == "" {
		rf.Evidence = reportFirstLine(f.Detail)
	}
	return rf
}

func reportFirstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i > 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// localTime prints a stored UTC timestamp in the operator's zone. A value that
// does not parse is printed as it is, so nothing is hidden by formatting.
func localTime(s string, tz *time.Location) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.In(tz).Format("2006-01-02 15:04:05 -07:00")
}

// RenderReport is the Markdown. It is written for a phone screen: short lines,
// tables only where a table is clearer than prose.
func RenderReport(d ReportData) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	w("# تقرير اختبار اختراق: %s\n\n", orDash(d.Engagement))
	w("اتكتب: %s\n\n", d.GeneratedAt)
	w("EINO %s", d.EinoVersion)
	if d.BuildDate != "" {
		w(" (بناء %s)", d.BuildDate)
	}
	w("\n\n")

	// 1. Executive summary.
	w("## 1. الملخص التنفيذي\n\n")
	w("- نتائج مؤكدة: **%d**\n", d.Counts["confirmed"])
	w("- نتائج محتملة (likely): **%d**\n", d.Counts["likely"])
	w("- ملاحظات مشاهدة (observed) أو غير متحققة: **%d**\n", d.Counts["observed"]+d.Counts["unverified"])
	w("- الإجمالي: **%d**\n\n", d.Counts["total"])
	if len(d.Confirmed)+len(d.Unconfirmed) == 0 {
		w("مفيش نتائج في اللي اتفحص. الحاجات اللي اتفحصت واللي اتمنع مكتوبة تحت في التغطية، " +
			"عشان \"مفيش نتائج\" لوحدها من غير \"في إيه\" مش نتيجة.\n\n")
	} else {
		top := append([]ReportFinding{}, d.Confirmed...)
		top = append(top, d.Unconfirmed...)
		if len(top) > 5 {
			top = top[:5]
		}
		w("أعلى المخاطر:\n\n")
		for i, f := range top {
			w("%d. **%s** (%s، %s) على %s: %s\n", i+1, f.Title, f.Severity, f.Confidence, f.Target, f.Observed)
		}
		w("\n")
	}

	// 2. Ranked table.
	w("## 2. جدول مرتب\n\n")
	if len(d.Confirmed)+len(d.Unconfirmed) == 0 {
		w("مفيش صفوف: مفيش نتائج في اللي اتفحص.\n\n")
	} else {
		w("| # | الشدة | الثقة | التارجت | العنوان | المصدر |\n|---|---|---|---|---|---|\n")
		n := 0
		for _, f := range append(append([]ReportFinding{}, d.Confirmed...), d.Unconfirmed...) {
			n++
			w("| %d | %s | %s | %s | %s | %s |\n", n, f.Severity, f.Confidence, f.Target, f.Title, orDash(f.Class))
		}
		w("\n")
	}

	// 3. Confirmed, one block each.
	w("## 3. النتائج المؤكدة\n\n")
	if len(d.Confirmed) == 0 {
		w("مفيش نتيجة مؤكدة في الـ engagement ده.\n\n")
	} else {
		for _, f := range d.Confirmed {
			renderFindingBlock(&b, f)
		}
	}

	// 4. Unconfirmed, kept apart.
	w("## 4. نتائج غير مؤكدة (منفصلة عن المؤكدة، ومتقريش معاها)\n\n")
	if len(d.Unconfirmed) == 0 {
		w("مفيش.\n\n")
	} else {
		for _, f := range d.Unconfirmed {
			renderFindingBlock(&b, f)
		}
	}

	// 5. What actually happened. This section replaces the old sentence that
	// claimed a non-destructive scan with no exploitation.
	w("## 5. إيه اللي اتعمل فعلاً\n\n")
	w("التقرير ده مبني على اختبار اتشغّل فعلاً على النطاق المصرّح، والأرقام اللي فوق من سجل التشغيل مش من كلام.\n\n")
	if len(d.Coverage.ClassesRun) > 0 {
		w("- الفئات اللي اشتغلت: %s\n", strings.Join(d.Coverage.ClassesRun, ", "))
	} else {
		w("- مفيش فئة بروف اشتغلت في الـ engagement ده.\n")
	}
	w("- كل نتيجة في التقرير معاها الطلب اللي اتبعت، والطلب اللي اتقارن بيه، والأثر اللي اتشاف. " +
		"النتيجة اللي مفيهاش التلاتة مش مؤكدة، ومكتوبة في القسم 4 مش هنا.\n")
	w("- فئتين مرفوضتين في الكود ومفيش تصريح بيفتحهم: الإغراق (proof.dos) والتخريب (proof.destroy). " +
		"أي محاولة ليهم بترجع الرفض المكتوب، ومش بتنفّذ حاجة.\n")
	w("- الشغل كله كان جوه النطاق المصرّح، وهاش النطاق %s.\n", orDash(shortHash(d.Scope.Hash)))
	w("- أوامر التشغيل والرفض كلها في ملحق التشغيل: %d سجل في السلسلة، وآخر هاش %s. الملحق بيوري أوامر الأدوات بس؛ "+
		"طلبات البروف كل واحد ليه سجل لوحده في نفس السلسلة.\n\n", d.AuditRecords, orDash(ShortHash(d.AuditHead)))

	// 6. Run appendix.
	w("## 6. ملحق التشغيل\n\n")
	if len(d.Runs) == 0 {
		w("مفيش أوامر مسجلة.\n\n")
	} else {
		w("| seq | الأمر | التارجت | اتشغّل | exit | النتيجة |\n|---|---|---|---|---|---|\n")
		for _, r := range d.Runs {
			exit := "—"
			if r.Exit != nil {
				exit = fmt.Sprint(*r.Exit)
			}
			w("| %d | %s | %s | %s | %s | %s |\n", r.Seq, esc(r.Command), orDash(r.Target), r.At, exit, esc(trunc(r.Detail, 90)))
		}
		w("\n")
	}

	// 7. Refusals.
	w("## 7. الرفض وأسبابه\n\n")
	if len(d.Refusals) == 0 {
		w("مفيش حاجة اترفضت في الـ engagement ده.\n\n")
	} else {
		for _, r := range d.Refusals {
			w("- seq %d، %s، %s: %s\n", r.Seq, r.At, orDash(r.Target), r.Reason)
		}
		w("\n")
	}

	// 8. Scope and authorization.
	w("## 8. النطاق والتصريح\n\n")
	w("- الـ engagement: %s\n", orDash(d.Scope.Engagement))
	w("- التارجتس: %s\n", orDash(strings.Join(d.Scope.Targets, ", ")))
	w("- التقنيات المسموحة: %s\n", orDash(strings.Join(d.Scope.Techniques, ", ")))
	w("- فئات البروف المفتوحة: %s\n", orDash(strings.Join(d.Scope.PayloadClasses, ", ")))
	if d.Scope.Ports != "" {
		w("- المنافذ: %s\n", d.Scope.Ports)
	}
	w("- النافذة: %s إلى %s\n", orDash(d.Scope.StartsAt), orDash(d.Scope.EndsAt))
	w("- هاش النطاق: `%s`\n", orDash(d.Scope.Hash))
	w("- التصريح: %s، طريقة التصريح %s، بتاريخ %s\n", orDash(d.Scope.AuthorizedBy), orDash(d.Scope.Method), orDash(d.Scope.SignedAt))
	if d.Scope.AuthzMAC != "" {
		w("- هاش التصريح (HMAC): `%s`\n", d.Scope.AuthzMAC)
		if d.Scope.AuthzSeq > 0 {
			w("- سجل التصريح: رقم %d", d.Scope.AuthzSeq)
			if d.Scope.AuthzCount > 0 {
				w(" من %d", d.Scope.AuthzCount)
				if d.Scope.AuthzFirstAt != "" {
					w("، وأول سجل في السلسلة بتاريخ %s", d.Scope.AuthzFirstAt)
				}
			}
			w(" في `authorization.jsonl`\n")
		}
		if d.Scope.AuthzCount > 0 {
			w("- طول السلسلة: %d سجل. رقم أقل من رقم في تقرير أقدم معناه إن السجل اتقص بعد كده، حتى لو اللي فضل سليم.\n", d.Scope.AuthzCount)
		}
	}
	w("- أكّد النطاق: %s بتاريخ %s\n\n", orDash(d.Scope.ConfirmedBy), orDash(d.Scope.ConfirmedAt))
	if d.Scope.AuthzNote != "" {
		w("%s\n\n", d.Scope.AuthzNote)
	}

	// 9. Coverage, from the ledger: what was exercised, with what numbers, and
	// what was not and why. "No findings" never appears without this section.
	w("## 9. التغطية: إيه اللي اتفحص وإيه اللي لأ\n\n")
	renderCoverageMD(&b, d.Coverage)
	w("\n")

	// 10. Limitations.
	w("## 10. الحدود\n\n")
	for _, l := range d.Coverage.Limitations {
		w("- %s\n", l)
	}
	w("\n")

	// 11. Approvals.
	w("## 11. تاريخ الموافقات\n\n")
	if len(d.Approvals) == 0 {
		w("مفيش موافقة مسجلة غير تصريح النطاق اللي فوق.\n\n")
	} else {
		for _, a := range d.Approvals {
			w("- %s\n", a)
		}
		w("\n")
	}

	// 12. Tools.
	w("## 12. الأدوات وإصداراتها\n\n")
	if len(d.ToolVersions) == 0 {
		w("مفيش أداة خارجية اتشغلت، فمفيش إصدار تتكتب. البروفات كلها جوه الأداة نفسها.\n\n")
	} else {
		for _, t := range d.ToolVersions {
			w("- %s\n", t)
		}
		w("\n")
	}

	// 13. Retest.
	w("## 13. إعادة الاختبار\n\n")
	renderRetestMD(&b, d.Retests)
	w("\n")

	// 14. Campaign.
	w("## 14. الحملة يوم بيوم\n\n")
	renderCampaignMD(&b, d.Campaign, d.CampaignSummary)
	w("\n")

	// 15. Analyst notes.
	w("## 15. ملاحظات المحلّل\n\n")
	if len(d.Notes) == 0 {
		w("مفيش ملاحظات مكتوبة على الـ engagement ده. القسم ده بيتكتب بس لما حد يكتب حاجة بنفسه، مش بيتولد من الأداة.\n")
		return redact.Redact(b.String())
	}
	w("دي ملاحظات اتكتبت بإيد حد، مش استنتاج من السكانر، ومربوطة بالتارجت أو الخدمة اللي اتكتبت عليها.\n\n")
	for _, n := range d.Notes {
		where := n.Target
		if n.Service != "" {
			where += " (" + n.Service + ")"
		}
		if where == "" {
			where = "الengagement"
		}
		mark := "human note"
		if n.Origin == NoteOriginModel {
			mark = "model note"
		}
		w("- **%s** · %s · %s · seq %d\n  %s\n", n.At, where, mark, n.Seq, n.Text)
	}
	// The report door: whatever a target or a tool put into a finding, an
	// evidence field or a note is redacted once, on the way out.
	return redact.Redact(b.String())
}

// renderCampaignMD writes section 14: one row per day the engagement did
// anything, with the numbers counted from the log for that day.
func renderCampaignMD(b *strings.Builder, days []ReportDay, summary string) {
	w := func(format string, args ...any) { fmt.Fprintf(b, format, args...) }
	if len(days) == 0 {
		w("مفيش أي يوم فيه شغل مسجّل في الـ engagement ده، فمفيش حملة تتكتب.\n")
		return
	}
	w("%s\n\n", summary)
	w("| اليوم | تشغيل | طلبات | فئات اتجربت | نتائج جديدة | اتشافت تاني | إعادة اختبار |\n")
	w("|---|---|---|---|---|---|---|\n")
	for _, d := range days {
		w("| %s | %d | %d | %d | %d | %d | %d |\n",
			d.Day, d.Runs, d.Requests, len(d.Classes), d.Findings, d.SeenAgain, d.Retests)
	}
	w("\n")
	for _, d := range days {
		if len(d.Classes) == 0 {
			continue
		}
		w("- %s: %s\n", d.Day, strings.Join(d.Classes, ", "))
	}
}

// renderRetestMD writes section 13: per finding, what it was, when it was
// found, when it was checked again, what the check said, and the evidence it
// said it from. A report with no retest says that in one sentence.
func renderRetestMD(b *strings.Builder, rs []ReportRetest) {
	w := func(format string, args ...any) { fmt.Fprintf(b, format, args...) }
	if len(rs) == 0 {
		w("مفيش إعادة اختبار في الـ engagement ده: مفيش ولا نتيجة اتفحصت تاني بعد ما اتسجلت، فالسكشن ده فاضي عن قصد.\n")
		return
	}
	w("%s\n\n", retestSummaryMD(rs))
	for _, r := range rs {
		w("### %s — %s\n\n", r.FindingID, verdictArabic(r.Verdict))
		w("- الفئة: `%s`\n", r.Class)
		w("- التارجت: %s\n", r.Target)
		if r.Param != "" {
			w("- الباراميتر: %s\n", r.Param)
		}
		w("- اتسجلت: %s\n", r.OriginalAt)
		w("- اتعاد اختبارها: %s\n", r.RetestedAt)
		w("- الحكم: **%s**\n", verdictArabic(r.Verdict))
		w("- السبب: %s\n", retestReasonArabic(r))
		if r.Request.URL != "" {
			w("\n**الطلب اللي اتبع:** `%s`\n", r.Request.URL)
		}
		if r.Response.Status != 0 {
			w("\n**الرد:** %d، %d بايت، هاش `%s`\n", r.Response.Status, r.Response.Length, ShortHash(r.Response.Hash))
		}
		if r.Response.Excerpt != "" {
			w("\n```\n%s\n```\n", r.Response.Excerpt)
		}
		if r.Replay != "" {
			w("\n**إعادة التشغيل:** `%s`\n", r.Replay)
		}
		w("\n")
	}
}

// retestSummaryMD is the one line above the section.
func retestSummaryMD(rs []ReportRetest) string {
	n := map[string]int{}
	for _, r := range rs {
		n[r.Verdict]++
	}
	return fmt.Sprintf("اتفحصت %d نتيجة تاني: %d لسه موجودة، %d اتصلحت، %d اتغيرت ومحتاجة حد يبص، و%d الاختبار نفسه ما اتنفذش.",
		len(rs), n[RetestConfirmed], n[RetestFixed], n[RetestChanged], n[RetestNotReproducible])
}

// retestReasonArabic says why a retest reached its verdict, in Arabic. The
// record keeps an English sentence for the terminal; an Arabic page pastes
// neither that sentence nor a translation of a translation.
func retestReasonArabic(r ReportRetest) string {
	switch r.ReasonCode {
	case ReasonStillThere:
		return "نفس الطلب اللي اتسجل بيه الأثر لسه بيرجع نفس الأثر، فالنتيجة زي ما هي."
	case ReasonEffectGone:
		return fmt.Sprintf("الأثر اختفى، والصفحة لسه بترد %d، وقراءة الصفحة بقيمة عادية لسه بتلاقي الباراميتر %s عليها. الشرطين اتحققوا، فده إصلاح، والدليل هو الرد اللي فيه التوكن متشفّر.", r.Response.Status, r.Param)
	case ReasonPageGone:
		return fmt.Sprintf("الصفحة مش موجودة: نفس الطلب بقى يرد %d، فالاختبار ما اتنفذش.", r.Response.Status)
	case ReasonTargetFailing:
		return fmt.Sprintf("التارجت نفسه بيرد خطأ %d، فالاختبار ما اتنفذش.", r.Response.Status)
	case ReasonBaselineFailed:
		return "التارجت مردّش على الطلب الأصلي خالص، فالاختبار ما اتنفذش."
	case ReasonParamGone:
		return fmt.Sprintf("الباراميتر %s مش موجود على الصفحة خلاص، فالاختبار ده مش منطبق عليها دلوقتي.", r.Param)
	case ReasonRedirectChanged:
		return fmt.Sprintf("الصفحة بقت تحوّل المتصفح لمكان تاني (%d تحويل بدل %d وقت التسجيل)، فالقيمة مش بتوصل لنفس المكان. ده تغيير محتاج حد يبص عليه.", r.Response.Redirects, r.RedirectsBefore)
	case ReasonStatusChanged:
		return fmt.Sprintf("التارجت بقى يرد %d بدل %d، والفئة مش تقدر تسمي ده إصلاح ولا تأكيد.", r.Response.Status, r.StatusBefore)
	case ReasonCannotReplay:
		return "السجل مش شايل اللي الفئة دي محتاجاه، فالاختبار ما ينفعش يتكرر."
	case ReasonTestDidNotRun:
		return "الاختبار نفسه ما اتنفذش، وده مش إصلاح."
	case ReasonAnswerChanged:
		return "الرد اتغير بشكل الفئة مش تقدر تسميه إصلاح ولا تأكيد. ده محتاج حد يبص عليه."
	}
	return r.Reason
}

// verdictArabic is the one phrase a client reads for a verdict. Changed and
// not-reproducible are not softened: one needs a person, the other means the
// test did not run.
func verdictArabic(v string) string {
	switch v {
	case RetestConfirmed:
		return "لسه موجود"
	case RetestFixed:
		return "اتصلح"
	case RetestChanged:
		return "اتغير — محتاج حد يبص"
	case RetestNotReproducible:
		return "مش اتجرب — الاختبار ما اتنفذش"
	}
	return v
}

// paramOf reads the parameter a finding was proved in.
func paramOf(f Finding) string {
	for _, t := range f.Tags {
		if strings.HasPrefix(t, "param:") {
			return strings.TrimPrefix(t, "param:")
		}
	}
	return ""
}

// affectedURL is the request URL with its query replaced by the parameter that
// carried the payload, so the reader knows exactly which line to open.
func affectedURL(p *ProofRecord, param string) string {
	raw := p.Request.URL
	if raw == "" {
		raw = p.Control.URL
	}
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if param != "" {
		u.RawQuery = param + "="
	}
	return u.String()
}

// evidenceLines is what the evidence block prints: the request that went out,
// the status line, and the header or the line of the answer that decides the
// claim. Trimmed to what matters, never the whole body.
func evidenceLines(p *ProofRecord) []string {
	var out []string
	if p.Request.URL != "" {
		method := p.Request.Method
		if method == "" {
			method = "GET"
		}
		out = append(out, method+" "+p.Request.URL)
	}
	if p.Response.Status > 0 {
		out = append(out, fmt.Sprintf("HTTP %d", p.Response.Status))
	}
	if loc := p.Response.Headers["Location"]; loc != "" {
		out = append(out, "Location: "+loc)
	}
	if acao := p.Response.Headers["Access-Control-Allow-Origin"]; acao != "" {
		out = append(out, "Access-Control-Allow-Origin: "+acao)
		if cred := p.Response.Headers["Access-Control-Allow-Credentials"]; cred != "" {
			out = append(out, "Access-Control-Allow-Credentials: "+cred)
		}
	}
	if ex := strings.TrimSpace(p.Response.Excerpt); ex != "" && len(out) < 4 {
		out = append(out, trunc(strings.ReplaceAll(ex, "\n", " "), 160))
	}
	if len(out) == 0 {
		if ex := strings.TrimSpace(p.Observed); ex != "" {
			out = append(out, ex)
		}
	}
	return out
}

func renderFindingBlock(b *strings.Builder, f ReportFinding) {
	fmt.Fprintf(b, "### %s — %s\n\n", f.ID, f.Title)
	fmt.Fprintf(b, "- الشدة: **%s**، الثقة: **%s**\n", f.Severity, f.Confidence)
	fmt.Fprintf(b, "- التارجت: %s\n", f.Target)
	fmt.Fprintf(b, "- matched_at: %s\n", orDash(f.MatchedAt))
	if f.Class != "" {
		fmt.Fprintf(b, "- الفئة: `%s`\n", f.Class)
	}
	fmt.Fprintf(b, "- اتشاف: %s\n", orDash(f.At))
	if f.Seen > 1 {
		fmt.Fprintf(b, "- اتشاف %d مرة، آخرها: %s\n", f.Seen, orDash(f.LastAt))
	}
	if f.LastOutcome == OutcomeNotObserved {
		fmt.Fprintf(b, "- **آخر محاولة ملقتش الأثر** (%s). ده مش حكم: إعادة الاختبار هي اللي تحدد إذا كان اتصلح ولا الاختبار ما اتنفذش.\n", orDash(f.LastAt))
	}
	fmt.Fprintf(b, "\n**الدليل:**\n\n```\n%s\n```\n\n", orDash(f.Evidence))
	if f.Control != "" {
		fmt.Fprintf(b, "**الطلب اللي اتقارن بيه:** `%s`\n\n", f.Control)
	}
	if f.Observed != "" {
		fmt.Fprintf(b, "**الأثر اللي اتشاف:** %s\n\n", f.Observed)
	}
	if f.Replay != "" {
		fmt.Fprintf(b, "**إعادة التشغيل:**\n\n```\n%s\n```\n\n", f.Replay)
	}
	if f.CWE != "" {
		fmt.Fprintf(b, "**CWE:** %s — %s\n\n", f.CWE, f.CWEName)
	} else {
		fmt.Fprintf(b, "**CWE:** مش متسجل للفئة دي في خريطة الإصلاح، فمتخمناهوش.\n\n")
	}
	if f.Remedy != "" {
		fmt.Fprintf(b, "**الإصلاح المقترح:** %s\n\n", f.Remedy)
	}
	if len(f.References) > 0 {
		fmt.Fprintf(b, "**مراجع:**\n\n")
		for _, r := range f.References {
			fmt.Fprintf(b, "- %s\n", r)
		}
		fmt.Fprintf(b, "\n")
	}
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func esc(s string) string { return strings.ReplaceAll(s, "|", "\\|") }

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ReportJSON is the same report as data, for export.
func ReportJSON(d ReportData) ([]byte, error) {
	return json.MarshalIndent(d, "", "  ")
}

// ReportPaths is where a report goes for a given time.
func ReportPaths(dir string, now time.Time) (string, string) {
	base := "report-" + now.Format("20060102-150405")
	d := filepath.Join(dir, "reports")
	return filepath.Join(d, base+".md"), filepath.Join(d, base+".json")
}

// WriteReport writes the Markdown and the JSON next to each other and returns
// both paths. The files are written 0600: a report names a client's weaknesses.
func WriteReport(dir string, d ReportData, now time.Time) (string, string, error) {
	md, js := ReportPaths(dir, now)
	if err := os.MkdirAll(filepath.Dir(md), 0o700); err != nil {
		return "", "", err
	}
	body := RenderReport(d)
	if err := os.WriteFile(md, []byte(body), 0o600); err != nil {
		return "", "", err
	}
	raw, err := ReportJSON(d)
	if err != nil {
		return md, "", err
	}
	if err := os.WriteFile(js, raw, 0o600); err != nil {
		return md, js, err
	}
	return md, js, nil
}

// retestsFor keeps the last retest of every finding, in finding order, with
// the times printed in the operator's zone.
func retestsFor(all []RetestResult, at func(string) string) []ReportRetest {
	latest := LatestRetests(all)
	out := make([]ReportRetest, 0, len(latest))
	for _, r := range latest {
		out = append(out, ReportRetest{
			FindingID: r.FindingID, Class: r.Class, Target: r.Target, Param: r.Param,
			Verdict: r.Verdict, Reason: r.Reason, ReasonCode: r.ReasonCode,
			StatusBefore: r.StatusBefore, RedirectsBefore: r.RedirectsBefore,
			OriginalAt: at(r.OriginalAt), RetestedAt: at(r.RetestedAt),
			Request: r.Request, Response: r.Response, Replay: r.Replay,
		})
	}
	return out
}

// ReportSummary is the one-line answer a caller prints after writing: how many
// findings, and where the file is.
func ReportSummary(d ReportData) string {
	return fmt.Sprintf("%s: %d confirmed, %d likely, %d observed or unverified",
		Plural(d.Counts["total"], "finding", "findings"),
		d.Counts["confirmed"], d.Counts["likely"], d.Counts["observed"]+d.Counts["unverified"])
}

// stateArabic is the one word the coverage table shows for a state. The state
// codes are the machine's; a client reads a word.
func stateArabic(state string) string {
	switch state {
	case CovFound:
		return "لقيت"
	case CovTested:
		return "اتجربت"
	case CovPartial:
		return "ناقصة"
	case CovNothingToTest:
		return "مفيش مدخل"
	case CovBlocked:
		return "اتمنعت"
	case CovSkipped:
		return "ما اتجربتش"
	}
	return state
}

// coverageNumbers is the numeric cell of the coverage table: requests,
// parameters probed of the ones found, and findings. It is one cell because a
// phone cannot hold three more columns, and the three short phrases wrap between
// themselves instead of splitting a word.
func coverageNumbers(c CoverageCell) string {
	params := "—"
	switch {
	case c.Found > 0:
		params = fmt.Sprintf("%d/%d", len(c.Probed), c.Found)
	case len(c.Probed) > 0:
		// No discovery run, so there is no denominator. A client reads 1/0 as
		// broken arithmetic, and it is the first number in the section.
		params = fmt.Sprintf("%d (مفيش discovery)", len(c.Probed))
	}
	return fmt.Sprintf("طلبات %d · باراميترات %s · نتائج %d", c.Requests, params, c.Findings)
}

// reasonArabic is the report's sentence for a cell that was not fully
// exercised. It is built from the same fields the machine reason is built from,
// so the two can disagree in language but not in fact. Where the reason is
// something the log said itself - a refusal, a failed scan - it is quoted as
// written, because a client reading a paraphrase of a tool's error is reading
// the tool's author's opinion instead of the tool's output.
func reasonArabic(cell CoverageCell, t CoverageTarget) string {
	pages := t.Pages
	switch {
	case cell.State == CovBlocked && strings.HasPrefix(cell.Reason, "the scope does not open"):
		return "اتمنعت: النطاق مش بيفتح الفئة دي، فمفيش أي طلب اتبعت لها."
	case cell.State == CovBlocked && cell.Reason != "":
		return "اتمنعت: " + cell.Reason
	case cell.State == CovNothingToTest:
		return fmt.Sprintf("مفيش مدخل يتجرب: %d صفحة اتقريت وملقيتش أي باراميتر.", pages)
	case cell.State == CovPartial && len(cell.Unprobed) > 0:
		return fmt.Sprintf("ناقصة: %d من %d باراميتر اتلاقوا وما اتجربوش (%s).",
			len(cell.Unprobed), cell.Found, strings.Join(cell.Unprobed, ", "))
	case cell.State == CovPartial && strings.Contains(cell.Reason, "no result line"):
		return "ناقصة: تشغيل مسجّل من غير سطر نتيجة في السجل، فاللي شافه مش معروف."
	case cell.State == CovPartial && strings.Contains(cell.Reason, "budget"):
		return "ناقصة: الفئة صرفت ميزانية الطلبات بتاعتها قبل ما تحدد."
	case cell.State == CovPartial:
		return "ناقصة: " + cell.Reason
	case cell.State == CovSkipped && !t.Discovered:
		// The absence of a record is not a reason. The reader needs the missing
		// step: nobody ran parameter discovery on this target.
		return "مافيش discovery اتشغل على التارجت ده، فمفيش مدخل معروف يتجرب."
	case cell.State == CovSkipped && pages > 0:
		return fmt.Sprintf("ما اتجربتش، وفيه %d باراميتر اتلاقى على التارجت وسيب.", cell.Found)
	}
	return "مفيش أي سجل شغل على التارجت ده أصلاً."
}

// CoverageGap is one group of (target, activity) pairs that were not fully
// exercised, with the reason they share. A pair's reason is attached to it by
// being in the group, so a client can read the gap and the class it is about in
// one line instead of twenty-four identical ones.
type CoverageGap struct {
	Target  string
	Classes []string
	Reason  string
}

// coverageGaps groups every pair that was not fully exercised by its reason, in
// the order the targets and cells were built. A target-level refusal has no
// class and is reported on its own line.
func coverageGaps(led *Coverage) []CoverageGap {
	var out []CoverageGap
	for _, t := range led.Targets {
		for _, r := range t.Refusals {
			out = append(out, CoverageGap{Target: t.Target, Reason: "الحارس رفض التارجت نفسه: " + r})
		}
		idx := map[string]int{}
		for _, cell := range t.Cells {
			if cell.State == CovTested || cell.State == CovFound {
				continue
			}
			reason := reasonArabic(cell, t)
			if i, ok := idx[reason]; ok {
				out[i].Classes = append(out[i].Classes, cell.Activity)
				continue
			}
			idx[reason] = len(out)
			out = append(out, CoverageGap{Target: t.Target, Classes: []string{cell.Activity}, Reason: reason})
		}
	}
	return out
}

// coverageTargetHeadMD is the line above a target's table. A target nobody ran
// discovery on has no page count and no parameter count: printing zeros there
// reads as "looked and found nothing", which is the opposite of what happened.
func coverageTargetHeadMD(t CoverageTarget) string {
	if t.Discovered {
		return fmt.Sprintf("%s — %d تشغيل، %d طلب، %d باراميتر على %d صفحة",
			t.Target, t.Runs, t.Requests, len(t.Params), t.Pages)
	}
	return fmt.Sprintf("%s — %d تشغيل، %d طلب، مفيش discovery", t.Target, t.Runs, t.Requests)
}

// renderCoverageMD writes section 9: the quotable sentence, one table per
// target, then every pair that was left with its reason.
func renderCoverageMD(b *strings.Builder, cov ReportCoverage) {
	w := func(format string, args ...any) { fmt.Fprintf(b, format, args...) }
	led := cov.Ledger
	if led == nil || led.Cells == 0 {
		w("مفيش أي فحص مسجّل في الـ engagement ده، فمفيش تغطية تتكلم عنها.\n\n")
		return
	}
	w("%s\n\n", led.Summary)
	// What allowed each run, printed before any table: a local pass is not
	// covered by anything anybody signed, and a report that blends the two
	// overstates the authorisation.
	if led.LocalRuns > 0 || led.AuthorisedRuns > 0 {
		w("التشغيلات: **%d** مشمولة بنطاق متوقّع ومُصرَّح، و**%d** تشغيل محلي (تارجت محلي، من غير نطاق موقّع).\n\n",
			led.AuthorisedRuns, led.LocalRuns)
		if led.LocalRuns > 0 {
			w("التشغيل المحلي مش تغطية موقّعة: حد شغّل الأداة على تارجت محلي، وده متسجل في السجل كـ `local_pass`. لو التقرير ده فيه تارجت عام، السطر ده بيقولك إن الأرقام اللي فوق مش كلها من تصريح.\n\n")
		}
	}
	for _, t := range led.Targets {
		if len(t.Cells) == 0 {
			// A host the guard refused is in the gap list below with its reason;
			// an empty table under it would say nothing.
			continue
		}
		w("### %s\n\n", coverageTargetHeadMD(t))
		var skipped []string
		rows := 0
		for _, cell := range t.Cells {
			if cell.State == CovSkipped {
				skipped = append(skipped, cell.Activity)
				continue
			}
			if rows == 0 {
				w("| الفئة | الحالة | الأرقام |\n|---|---|---|\n")
			}
			rows++
			w("| %s | %s | %s |\n", cell.Activity, stateArabic(cell.State), coverageNumbers(cell))
		}
		if rows > 0 {
			w("\n")
		}
		if len(skipped) > 0 {
			w("%d فئة ما اتجربتش على التارجت ده خالص: %s. كلها في القايمة اللي تحت بالسبب.\n\n",
				len(skipped), strings.Join(skipped, ", "))
		}
		if rows == 0 && len(skipped) == 0 {
			w("مفيش أي فئة مفتوحة تتكلم عنها على التارجت ده.\n\n")
		}
	}
	w("### اللي لسه من غير اختبار، والسبب\n\n")
	if gaps := coverageGaps(led); len(gaps) == 0 {
		w("مفيش: كل زوج (تارجت × فئة) اتنفذ على كل المدخلات اللي اتلقت.\n\n")
	} else {
		for _, g := range gaps {
			if len(g.Classes) == 0 {
				w("- %s — %s\n", g.Target, g.Reason)
				continue
			}
			w("- %s × %d فئة (%s) — %s\n", g.Target, len(g.Classes), strings.Join(g.Classes, ", "), g.Reason)
		}
	}
	if len(led.Closed) > 0 {
		w("- فئات مقفولة في النطاق (%d)، ومفيش أي فحص عليها: %s. ده قرار نطاق مش نتيجة فحص.\n",
			len(led.Closed), strings.Join(led.Closed, ", "))
	}
	if len(led.RefusedInCode) > 0 {
		w("- مرفوضة في الكود، ومفيش تصريح بيفتحها: %s.\n", strings.Join(led.RefusedInCode, ", "))
	}
	for _, f := range led.Flags {
		w("- تحذير على السجل: %s\n", f)
	}
	w("\n")
}
