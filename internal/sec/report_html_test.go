package sec

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func htmlFixture(t *testing.T) (ReportData, string) {
	t.Helper()
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	return d, RenderReportHTML(d)
}

// A report that calls a CDN announces its own existence and fails to open with
// no connection: nothing may be fetched from anywhere.
func TestReportHTMLIsSelfContained(t *testing.T) {
	_, page := htmlFixture(t)
	for _, banned := range []string{"<script", "<link", "@import", "url(http", "<img", "<iframe"} {
		if strings.Contains(strings.ToLower(page), banned) {
			t.Fatalf("the page carries %q, so it is not self-contained", banned)
		}
	}
	// Any absolute reference would have to be fetched; the only links are the
	// table of contents anchors.
	for _, m := range regexp.MustCompile(`(?:src|href)="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		if !strings.HasPrefix(m[1], "#") {
			t.Fatalf("the page references %q, which it would have to fetch", m[1])
		}
	}
}

// Bidi moves the ?, the & and the trailing slash in a URL that is not isolated,
// and turns a copyable command into a wrong one. Every technical string is
// wrapped, and the code blocks are isolated as a whole.
func TestReportHTMLIsolatesEveryTechnicalString(t *testing.T) {
	d, page := htmlFixture(t)
	if !strings.Contains(page, `<html lang="ar" dir="rtl">`) {
		t.Fatalf("the page is not marked right to left")
	}
	if strings.Count(page, `dir="ltr"`) < 8 {
		t.Fatalf("only %d ltr isolations in the page", strings.Count(page, `dir="ltr"`))
	}
	// The URL with its parameter, the control request and the replay command all
	// sit inside an isolated element, next to a left-aligned one.
	for _, want := range []string{
		`dir="ltr">http://shop.acme.example/go?next=</dd>`,
		`<pre class="ltr ev" dir="ltr">GET http://shop.acme.example/go?next=`,
		`<pre class="ltr cmd" dir="ltr">curl -sSi -d`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("no isolated element for %q", want)
		}
	}
	_ = d
}

// The evidence is a quote, not markup: a page that echoes <script> must not
// become a script tag in the report.
func TestReportHTMLEscapesTheEvidence(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	fs[0].Proof.Response.Excerpt = `your comments: <script>alert(1)</script>`
	d := BuildReport(g, fs, recs, opt)
	page := RenderReportHTML(d)
	if strings.Contains(page, "<script") {
		t.Fatalf("the evidence was not escaped and became markup")
	}
	if !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("the escaped evidence is not shown as text")
	}
}

func TestReportHTMLHasATableOfContentsWithAnchors(t *testing.T) {
	d, page := htmlFixture(t)
	for _, f := range append(append([]ReportFinding{}, d.Confirmed...), d.Unconfirmed...) {
		anchor := `href="#f-` + f.ID + `"`
		if !strings.Contains(page, anchor) {
			t.Fatalf("the table of contents has no entry for %s", f.ID)
		}
		if !strings.Contains(page, `id="f-`+f.ID+`"`) {
			t.Fatalf("there is no element to jump to for %s", f.ID)
		}
	}
	for _, id := range []string{"s1", "s2", "s3", "s5", "s8", "s12"} {
		if !strings.Contains(page, `href="#`+id+`"`) || !strings.Contains(page, `id="`+id+`"`) {
			t.Fatalf("section %s is missing from the table of contents or the body", id)
		}
	}
}

// A printed copy has to name its own chain on every page, and a finding must
// start on its own page instead of being orphaned at the bottom of one.
func TestReportHTMLCarriesThePrintRules(t *testing.T) {
	d, page := htmlFixture(t)
	for _, want := range []string{
		"@page", "size:A4", "page-break-before:always", "break-before:page",
		"page-break-after:avoid", "footer.sig { position:fixed; bottom:0; left:0; right:0; }",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("the print stylesheet is missing %q", want)
		}
	}
	foot := page[strings.Index(page, `<footer class="sig">`):]
	if !strings.Contains(foot, ShortHash(d.Scope.Hash)) || !strings.Contains(foot, ShortHash(d.AuditHead)) {
		t.Fatalf("the footer does not carry the scope hash and the audit head")
	}
}

// The coverage table is taller than an A4 page. Keeping it whole pushed it to
// the next page and left half a page blank under the section heading, so the
// coverage table is the one table allowed to break, and its head repeats. The
// rule that keeps every other table whole has to stay.
func TestReportHTMLLetsTheCoverageTableBreakBetweenPages(t *testing.T) {
	_, page := htmlFixture(t)
	pr := page[strings.Index(page, "@media print"):]
	for _, want := range []string{
		"table.cov { page-break-inside:auto; break-inside:auto; }",
		"table.cov thead { display:table-header-group; }",
		"table.cov tr { page-break-inside:avoid; break-inside:avoid; }",
		"table, pre, article.finding dl { page-break-inside:avoid; break-inside:avoid; }",
	} {
		if !strings.Contains(pr, want) {
			t.Fatalf("the print stylesheet is missing %q", want)
		}
	}
}

func TestWriteReportHTMLWritesOneFileNextToTheOthers(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	d := BuildReport(g, fs, recs, opt)
	dir := t.TempDir()
	md, _, err := WriteReport(dir, d, opt.Now)
	if err != nil {
		t.Fatal(err)
	}
	path, err := WriteReportHTML(dir, d, opt.Now)
	if err != nil {
		t.Fatal(err)
	}
	if path != strings.TrimSuffix(md, ".md")+".html" {
		t.Fatalf("the html is not named after the markdown: %q vs %q", path, md)
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "<!DOCTYPE html>") {
		t.Fatalf("the html file is not there: %v", err)
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm() != 0o600 {
		t.Fatalf("the html is %v, want 0600", fi.Mode().Perm())
	}
	if filepath.Dir(path) != filepath.Join(dir, "reports") {
		t.Fatalf("the html is not under reports/: %q", path)
	}
}

// A URL inside an Arabic sentence is isolated and kept in one piece: bidi moves
// the ? and the /, and a break at a hyphen hands the reader half a URL.
func TestReportHTMLKeepsURLsInsideSentencesWhole(t *testing.T) {
	_, page := htmlFixture(t)
	want := `<span class="ltr url" dir="ltr">https://eino-canary.example/abc</span>`
	if !strings.Contains(page, want) {
		t.Fatalf("the url inside the observed sentence is not isolated: %q", want)
	}
	if !strings.Contains(page, ".url { white-space:nowrap; }") {
		t.Fatalf("the url rule that keeps it in one piece is missing")
	}
}

// A phone is 390 wide. The run appendix holds unbreakable command text, so a
// table that cannot shrink widens the whole document and, in a right-to-left
// page, pushes the report off the right edge.
func TestReportHTMLFitsANarrowScreen(t *testing.T) {
	_, page := htmlFixture(t)
	for _, want := range []string{
		".url { white-space:normal; overflow-wrap:anywhere; }",
		"@media (max-width:640px) {",
		".tscroll { overflow-x:auto; }",
	} {
		if !strings.Contains(page, want) {
			i := strings.Index(page, "th, td {")
			t.Fatalf("the narrow-screen rule is missing: %q\nfound: %q", want, page[i:i+160])
		}
	}
}

// anywhere on a table cell does not make six columns fit a phone, it cuts every
// word in them: التار / جت, conf / irme / d, 127. / 0.0. / 1. Arabic prose
// breaks between words; only ascii tokens that would otherwise overflow get
// anywhere.
func TestReportHTMLLeavesArabicProseBreakingBetweenWords(t *testing.T) {
	_, page := htmlFixture(t)
	if !strings.Contains(page, "vertical-align:top; overflow-wrap:break-word; }") {
		t.Fatalf("table cells do not break between words")
	}
	if strings.Contains(page, "th, td { border:1px solid var(--line); padding:6px 8px; text-align:right; vertical-align:top; overflow-wrap:anywhere; }") {
		t.Fatalf("table cells still break words anywhere")
	}
}

// A severity badge is one word and a host, an address or a class name is one
// token. Neither may be split: HIGH stacked as HI / G / H inside its pill, or
// proof.redirect as proof. / redir / ect, is not readable and not a table.
func TestReportHTMLNeverBreaksABadgeOrAToken(t *testing.T) {
	_, page := htmlFixture(t)
	for _, want := range []string{
		"color:#fff; white-space:nowrap; }",
		".tok { white-space:nowrap; }",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("the rule that keeps a badge or a token whole is missing: %q", want)
		}
	}
	// The ranked row's own cells: the confidence, the target and the class.
	for _, want := range []string{
		`<td class="ltr tok" dir="ltr">confirmed</td>`,
		`<td class="ltr tok c-target" dir="ltr">`,
		`<td class="ltr tok c-class" dir="ltr">`,
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("a single-token cell is not marked as one token: %q", want)
		}
	}
}

// A 64-character digest has no break in it. Left alone it runs off a phone
// screen, and a hash a reader cannot read is a hash that cannot be checked.
func TestReportHTMLWrapsTheHashesOnAPhone(t *testing.T) {
	_, page := htmlFixture(t)
	if !strings.Contains(page, ".hash { overflow-wrap:anywhere; }") {
		t.Fatalf("the hash rule is missing, so a digest runs off the page")
	}
	if n := strings.Count(page, `class="ltr hash" dir="ltr"`); n < 2 {
		t.Fatalf("%d hash rows are marked as wrappable, want the scope hash and the record digest", n)
	}
	// The digest the record carries is printed in full, not shortened: the
	// report is where a reader checks it.
	if !strings.Contains(page, "هاش التصريح (HMAC)") {
		t.Fatalf("the page does not print the record digest")
	}
}

// Six columns in 375px is the wrong layout, not a wrapping problem. The ranked
// table keeps the overview and the target and class columns drop out; both are
// still written out in full in the finding body.
func TestReportHTMLDropsTheTokenColumnsOnAPhone(t *testing.T) {
	_, page := htmlFixture(t)
	if !strings.Contains(page, ".c-target, .c-class { display:none; }") {
		t.Fatalf("the ranked table keeps six columns on a phone")
	}
	// Every header of the ranked table, in order: four stay, two drop.
	head := `<thead><tr><th>#</th><th>الشدة</th><th>الثقة</th><th class="c-target">التارجت</th><th>العنوان</th><th class="c-class">المصدر</th></tr></thead>`
	if !strings.Contains(page, head) {
		t.Fatalf("the ranked table headers changed: %q", head)
	}
	// The target and the class are still in the finding body, so dropping the
	// columns loses nothing.
	if !strings.Contains(page, `<dt>التارجت</dt><dd class="ltr" dir="ltr">`) {
		t.Fatalf("the target is no longer in the finding body")
	}
	if !strings.Contains(page, `<span class="cls ltr" dir="ltr">`) {
		t.Fatalf("the class is no longer in the finding body")
	}
	// Every table scrolls inside its own box instead of widening the page: the
	// ranked table, the run appendix, and the coverage table per target.
	if tables, boxes := strings.Count(page, "<table"), strings.Count(page, `<div class="tscroll">`); tables == 0 || tables != boxes {
		t.Fatalf("%d table(s) but %d scroll box(es): a table outside one widens the page", tables, boxes)
	}
}

// The replay command is the one thing a client copies. On screen it must not
// wrap, because a copy would carry the newline into the command.
func TestReportHTMLKeepsCommandsOnOneLineOnScreen(t *testing.T) {
	_, page := htmlFixture(t)
	if !strings.Contains(page, "pre.ltr { unicode-bidi:isolate; white-space:pre; overflow-x:auto;") {
		t.Fatalf("the code block still wraps on screen")
	}
	if !strings.Contains(page, "pre.ltr { white-space:pre-wrap; word-break:break-word; }") {
		t.Fatalf("print does not wrap the code block, so a long line would be clipped")
	}
}

// A Latin reference inside an Arabic list belongs to the Arabic column: it
// keeps its direction and hugs the right edge.
func TestReportHTMLReferencesHugTheRightEdge(t *testing.T) {
	_, page := htmlFixture(t)
	if !strings.Contains(page, ".refs li { text-align:right; }") {
		t.Fatalf("references are left aligned in a right-to-left page")
	}
}

// The footer costs a phone 40px permanently if it is fixed. Static on screen,
// fixed only where it has to repeat.
func TestReportHTMLFooterIsStaticOnScreenAndFixedInPrint(t *testing.T) {
	_, page := htmlFixture(t)
	if !strings.Contains(page, "footer.sig { position:static;") {
		t.Fatalf("the footer is fixed on screen")
	}
	// A page torn out of the middle has to name its own chain, so the footer
	// repeats on every printed page - and the page reserves the strip for it,
	// or it prints on top of the last rows.
	pr := page[strings.Index(page, "@media print"):]
	if !strings.Contains(pr, "footer.sig { position:fixed; bottom:0; left:0; right:0; }") {
		t.Fatalf("the printed footer does not repeat on every page")
	}
	if !strings.Contains(pr, "margin:16mm 13mm 22mm;") {
		t.Fatalf("the printed page reserves no strip for the running footer")
	}
}

// The evidence block is for reading and the replay command is for copying, so
// they cannot share one rule: evidence wraps, the command stays on one line.
func TestReportHTMLEvidenceWrapsAndTheReplayCommandDoesNot(t *testing.T) {
	_, page := htmlFixture(t)
	if !strings.Contains(page, "pre.ev { white-space:pre-wrap; overflow-wrap:anywhere; }") {
		t.Fatalf("the evidence block does not wrap")
	}
	if !strings.Contains(page, "pre.cmd { white-space:pre; overflow-x:auto; }") {
		t.Fatalf("the replay command is not held on one line for a copy")
	}
	if !strings.Contains(page, `<pre class="ltr ev" dir="ltr">`) {
		t.Fatalf("the evidence block does not carry the wrapping class")
	}
	if !strings.Contains(page, `<pre class="ltr cmd" dir="ltr">`) {
		t.Fatalf("the replay command does not carry its own class")
	}
}

// In an ltr list item inside an rtl list the bullet lands on the far left while
// the text hugs the right: one item reads as two. A reference is one url, so
// the marker goes.
func TestReportHTMLReferencesCarryNoOrphanedMarker(t *testing.T) {
	_, page := htmlFixture(t)
	if !strings.Contains(page, "ul.refs { list-style:none; padding-inline-start:0; }") {
		t.Fatalf("the reference list still draws a marker away from its text")
	}
}

// Six columns of timestamps and commands squeezed into 375px clip the date to
// ")3 +02:00". On a phone each run is a labelled card instead.
func TestReportHTMLRunAppendixBecomesCardsOnAPhone(t *testing.T) {
	_, page := htmlFixture(t)
	pr := page[strings.Index(page, "@media (max-width:640px)"):]
	for _, want := range []string{
		"table.runs thead { display:none; }",
		"table.runs td::before { content:attr(data-label);",
		"table.runs td.tok { white-space:normal; overflow-wrap:anywhere; }",
	} {
		if !strings.Contains(pr, want) {
			t.Fatalf("the narrow-screen rules are missing %q", want)
		}
	}
	for _, label := range []string{`data-label="seq"`, `data-label="اتشغّل"`, `data-label="النتيجة"`} {
		if !strings.Contains(page, label) {
			t.Fatalf("a run cell is missing %s, so its card has no label", label)
		}
	}
}

// A fraction with a zero under it is not a number a client can read, and it is
// the first number in the coverage section.
func TestReportHTMLEverPrintsAFractionOverZero(t *testing.T) {
	d, page := htmlFixture(t)
	_ = d
	sec := page[strings.Index(page, `<section id="s9">`):]
	if strings.Contains(sec, "/0<") || strings.Contains(sec, "/0 ") {
		t.Fatalf("section 9 prints a fraction over zero")
	}
}

// The control label carries no English parenthetical: inside an Arabic line the
// parentheses and the colon reorder around the Latin run.
func TestReportHTMLLabelsTheControlWithoutAnEnglishParenthetical(t *testing.T) {
	_, page := htmlFixture(t)
	if strings.Contains(page, "(control)") {
		t.Fatalf("the control label still carries the English parenthetical")
	}
	if !strings.Contains(page, "<strong>الطلب اللي اتقارن بيه:</strong>") {
		t.Fatalf("the control label is missing")
	}
}

// The coverage table has to survive a phone: three short columns, the class name
// as one token that never breaks, and the numbers written as words that wrap
// between themselves instead of a 90-character string that has to be chopped.
func TestReportHTMLCoverageTableSurvivesAPhone(t *testing.T) {
	g, fs, recs, opt := reportFixture(t)
	recs = append(recs,
		Record{Seq: 90, At: "2026-12-01T11:00:00Z", Kind: KindDiscover, Tool: "sec_params",
			Target: "shop.acme.example", URL: "http://shop.acme.example/search?q=1", Params: []string{"q"}},
		Record{Seq: 91, At: "2026-12-01T11:00:01Z", Kind: KindRun, Tool: "sec_proof",
			Class: ProofEcho, Target: "shop.acme.example", Param: "q"},
		Record{Seq: 92, At: "2026-12-01T11:00:02Z", Kind: KindResult, RunSeq: 91, Tool: "sec_proof",
			Class: ProofEcho, Target: "shop.acme.example", Outcome: OutcomeNoEffect, Requests: 1, Exit: intp(1),
			Detail: "proof.echo no_effect: nothing (1 request(s))"},
	)
	page := RenderReportHTML(BuildReport(g, fs, recs, opt))
	head := `<thead><tr><th>الفئة</th><th>الحالة</th><th>الأرقام</th></tr></thead>`
	if !strings.Contains(page, head) {
		t.Fatalf("the coverage table headers changed: %q", head)
	}
	if !strings.Contains(page, `<td class="ltr tok" dir="ltr">`+ProofEcho+`</td>`) {
		t.Fatalf("the class name is not an unbreakable token in its own cell")
	}
	if !strings.Contains(page, `<td class="cov-nums">طلبات 1 · باراميترات <span class="ltr" dir="ltr">1/1</span> · نتائج 0</td>`) {
		t.Fatalf("the numbers cell is not the three short phrases the phone can wrap")
	}
	if !strings.Contains(page, `<p class="cov-summary">`) {
		t.Fatalf("the quotable sentence is not set apart")
	}
	if !strings.Contains(page, `<ul class="gaps">`) {
		t.Fatalf("the list of what was left is missing")
	}
	// The state words are one word each, so a phone cannot split one.
	for _, st := range []string{CovTested, CovFound, CovPartial, CovNothingToTest, CovBlocked, CovSkipped} {
		if stateArabic(st) == "" || strings.ContainsAny(stateArabic(st), "  ") && len(strings.Fields(stateArabic(st))) > 2 {
			t.Fatalf("the state %q reads as %q, which is more than a word", st, stateArabic(st))
		}
	}
}
