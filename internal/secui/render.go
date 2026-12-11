// Package secui renders the security console: the screens an operator reads
// while a campaign runs. Every screen is a pure function of the engagement's
// own records, so what a person sees is what the audit log says, and a screen
// can be rendered at any size in a test.
package secui

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tui"
)

// Console is everything the screens read. It is loaded once from the
// engagement, so a screen cannot show a number the log does not hold.
type Console struct {
	Engagement string
	Targets    []string
	Window     string
	AuditHead  string
	Audit      []AuditRow
	Runs       []Run
	Findings   []sec.Finding
	Retests    []sec.RetestResult
	Coverage   *sec.Coverage
}

// Run is one row of the run screen: one proof, as its result record wrote it.
type Run struct {
	Seq      int64
	Class    string
	Target   string
	Outcome  string
	Requests int
	// URL is the page the run's proof sent to, when the audit record holds it:
	// the row names the same object the finding screen names.
	URL string
}

// AuditRow is one link of the chain, as the screen prints it: the sequence
// number, what kind of record it is, its hash and the hash before it.
type AuditRow struct {
	Seq   int64
	Kind  string
	Class string
	Hash  string
	Prev  string
}

var (
	title   = lipgloss.NewStyle().Bold(true)
	heading = lipgloss.NewStyle().Bold(true).Foreground(tui.PaletteInk("accent"))
	dim     = lipgloss.NewStyle().Faint(true)
	rule    = lipgloss.NewStyle().Faint(true)
	label   = lipgloss.NewStyle().Faint(true)
	strong  = lipgloss.NewStyle().Bold(true)
	// Every colour here comes from the tui palette, so the console screens
	// follow /theme like the rest of the surface. A hex or an ANSI index
	// written in this file would stay put while the interface changed around it.
	green  = lipgloss.NewStyle().Foreground(tui.PaletteInk("success"))
	yellow = lipgloss.NewStyle().Foreground(tui.PaletteInk("warning"))
	red    = lipgloss.NewStyle().Foreground(tui.PaletteInk("error"))
	cyan   = lipgloss.NewStyle().Foreground(tui.PaletteInk("accent"))
)

// severityStyle is the loudest element on a finding: it is the first thing
// anyone scans, and a dim grey HIGH reads as a note.
func severityStyle(sev string) lipgloss.Style {
	return lipgloss.NewStyle().Bold(true).Foreground(tui.SeverityInk(strings.ToLower(strings.TrimSpace(sev))))
}

// shortDate drops the year from a date on a finding line. The year is the same
// in every row on the screen, and cutting the line instead leaves the reader
// unable to tell the 10th from the 11th.
func shortDate(at string) string {
	if len(at) >= 10 && at[4] == '-' && at[7] == '-' {
		return at[5:10]
	}
	return at
}

// classOf is the proof class a finding came from, from the record's own tag.
func classOf(f sec.Finding) string {
	for _, t := range f.Tags {
		if strings.HasPrefix(t, "class:") {
			return strings.TrimPrefix(t, "class:")
		}
	}
	if f.Proof != nil {
		return f.Proof.Class
	}
	return ""
}

// outcomeStyle colours a verdict the way an operator reads it: green when the
// effect was proven, yellow when the class could not tell, red when it failed.
func outcomeStyle(o string) lipgloss.Style {
	switch o {
	case sec.OutcomeConfirmed:
		return green
	case sec.OutcomeLikely:
		return cyan
	case sec.OutcomeNoEffect, sec.OutcomeObserved:
		return lipgloss.NewStyle().Foreground(tui.PaletteInk("text.dim"))
	}
	return yellow
}

// fit pads or truncates one line to exactly w columns. It measures with
// lipgloss.Width, which ignores the escape sequences that carry colour: a frame
// measured in runes truncates itself wherever a style starts.
func fit(s string, w int) string {
	vis := lipgloss.Width(s)
	if vis > w {
		// Truncate the visible text and keep the escapes: dropping them was why
		// a severity row on the run screen came out white while the same row on
		// the finding screen was amber.
		if w <= 1 {
			return ansiTruncate(s, w)
		}
		return ansiTruncate(s, w-1) + "…"
	}
	return s + strings.Repeat(" ", w-vis)
}

// ansiTruncate cuts a styled string to width visible columns, keeping the escape
// sequences that carry its colour.
func ansiTruncate(s string, width int) string {
	if width <= 0 {
		return ""
	}
	var b strings.Builder
	visible := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			j := i + 1
			if j < len(s) && s[j] == '[' {
				j++
				for j < len(s) && !(s[j] >= 0x40 && s[j] <= 0x7e) {
					j++
				}
				if j < len(s) {
					j++
				}
			}
			b.WriteString(s[i:j])
			i = j
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if visible+1 > width {
			break
		}
		b.WriteRune(r)
		visible++
		i += size
	}
	return b.String()
}

// displayTitle drops an empty parenthetical from a finding title. The title is
// built where the proof is recorded, and a target with no path leaves "()"
// behind, which reads like a missing value on the one line that names the
// finding.
func displayTitle(t string) string {
	for _, bad := range []string{" ()", " ( )", "( )", "()"} {
		t = strings.ReplaceAll(t, bad, "")
	}
	return strings.TrimSpace(t)
}

// hostPath is one target named one way: host:port plus the path when there is
// one. Three screens naming the same object three different ways is how an
// operator stops trusting the screens.
func hostPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	p := u.Path
	if p == "/" {
		p = ""
	}
	return u.Host + p
}

// identityOf is the finding's own identity: the request it was proven with.
func identityOf(f sec.Finding) string {
	if f.Proof != nil {
		if hp := hostPath(f.Proof.Request.URL); hp != "" {
			return hp
		}
	}
	return f.Target
}

// RunIdentity is the same identity for a run row, from the run's own record.
func (c *Console) RunIdentity(r Run) string {
	if hp := hostPath(r.URL); hp != "" {
		return hp
	}
	// A result record without a URL still has the finding its proof stored.
	for i := len(c.Findings) - 1; i >= 0; i-- {
		f := c.Findings[i]
		if classOf(f) == r.Class && strings.HasPrefix(r.Target, f.Target) {
			return identityOf(f)
		}
	}
	return r.Target
}

// ansiStrip drops escape sequences, for measuring and for cutting a line.
func ansiStrip(s string) string {
	var b strings.Builder
	inEsc := false
	for _, r := range s {
		switch {
		case r == 0x1b:
			inEsc = true
		case inEsc && r == 'm':
			inEsc = false
		case !inEsc:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// header is the top of every screen: what engagement this is, and the window it
// is authorized for. Two lines, because an operator should never have to ask
// which engagement they are looking at.
func header(c *Console, w int) []string {
	line1 := fit(" "+strong.Render("EINO")+"  "+title.Render(c.Engagement), w)
	line2 := fit(" "+dim.Render(strings.Join(c.Targets, ", ")+"  ·  "+c.Window), w)
	return []string{line1, line2, rule.Render(strings.Repeat("─", w))}
}

// footer closes every screen with the keys and the audit head, so the state of
// the chain is always one glance away.
func footer(hint string, c *Console, w int) []string {
	return []string{
		rule.Render(strings.Repeat("─", w)),
		fit(" "+dim.Render(hint), w),
		fit(" "+dim.Render("audit head "+c.AuditHead), w),
	}
}

// RenderRun is the screen an operator watches while proofs execute: one row per
// proof, its verdict, and what it cost. It is the same numbers the audit log
// holds, in the order they were written.
func RenderRun(c *Console, w, h int) string { return RenderRunSel(c, w, h, -1) }

// RenderRunSel is RenderRun with a selected row, which is what the console uses
// once the keys are wired: the row an operator is about to open is visible.
func RenderRunSel(c *Console, w, h, sel int) string {
	out := header(c, w)
	// The columns are sized to the longest real value: "proof.differential" is
	// 18 characters and "inconclusive" is 12, and a truncated verdict is worse
	// than a narrower target column.
	// The target is the identity an operator reads across screens, so it gets
	// whatever width the fixed columns leave: a cut identity names nothing.
	// Columns are sized from the width, and the first one is wide enough for
	// its own heading: "seq" in three columns prints as "se", which reads as a
	// truncated word rather than as a column.
	cols := []int{5, 20, 0, 13, 5}
	if w < 90 {
		cols = []int{4, 18, 0, 13, 5}
	}
	if w < 60 {
		cols = []int{4, 12, 0, 12, 3}
	}
	cols[2] = w - (1 + cols[0] + cols[1] + cols[3] + cols[4])
	if cols[2] < 10 {
		cols[2] = 10
	}
	// A wide terminal should not open a canyon between the target and the
	// verdict: the column takes what the longest identity needs, and the slack
	// sits to the right of the outcome.
	need := 0
	for _, r := range c.Runs {
		if n := len(c.RunIdentity(r)); n > need {
			need = n
		}
	}
	if need+2 < cols[2] {
		cols[2] = need + 2
	}
	reqHead := "reqs"
	if cols[4] < 5 {
		reqHead = "n"
	}
	head := " " + lipgloss.NewStyle().Foreground(tui.PaletteInk("accent")).Bold(true).Render(
		pad("#", cols[0])+pad("class", cols[1])+pad("target", cols[2])+pad("outcome", cols[3])+pad(reqHead, cols[4]))
	out = append(out, fit(head, w))

	rows := h - len(out) - len(footer(runHint(w), c, w)) - 2
	if rows < 0 {
		rows = 0
	}
	shown := 0
	for i := len(c.Runs) - 1; i >= 0 && shown < rows; i-- {
		r := c.Runs[i]
		mark := " "
		if sel >= 0 && sel == shown {
			mark = "▸"
		}
		line := mark + pad(fmt.Sprint(r.Seq), cols[0]) + pad(r.Class, cols[1]) +
			pad(c.RunIdentity(r), cols[2]) + outcomeStyle(r.Outcome).Render(pad(r.Outcome, cols[3])) +
			pad(fmt.Sprint(r.Requests), cols[4])
		out = append(out, fit(line, w))
		shown++
	}
	// The height the runs did not use goes to the audit chain, which is real
	// content and the thing an operator checks a row against. A screen with
	// twenty empty rows looks like a screen that failed to load.
	if room := h - 5 - len(out); room > 2 && len(c.Audit) > 0 {
		out = append(out, fit(" "+heading.Render("audit"), w))
		for i := 0; i < len(c.Audit) && len(out) < h-5; i++ {
			a := c.Audit[len(c.Audit)-1-i]
			out = append(out, fit(" "+dim.Render(fmt.Sprintf("%d  %s  %s  %s", a.Seq, a.Kind, a.Class, short(a.Hash))), w))
		}
	}
	// A severity is the one thing this screen must show in colour: the letter
	// and its shape carry the order when the colour cannot.
	if len(out) < h-6 && len(c.Findings) > 0 {
		out = append(out, fit(" "+heading.Render("findings"), w))
		for i := 0; i < len(c.Findings) && len(out) < h-5; i++ {
			f := c.Findings[i]
			badge := severityStyle(f.Severity).Render(tui.SeverityBadge(f.Severity) + " " + strings.ToUpper(f.Severity))
			out = append(out, fit(" "+badge+"  "+dim.Render(fmt.Sprintf("%s  %s  %s", f.ID, classOf(f), identityOf(f))), w))
		}
		// A list that stopped because it ran out says so, rather than leaving
		// rows of nothing under a heading that looks like it failed to load.
		if len(c.Findings) < h-6-len(out) {
			out = append(out, fit(" "+dim.Render(fmt.Sprintf("%s stored, all shown", plural(len(c.Findings), "finding", "findings"))), w))
		}
	}
	// No padding before the summary: a gap between the last real row and the
	// closing line reads as content that failed to load.

	out = append(out, fit("", w))
	confirmed := 0
	for _, r := range c.Runs {
		if r.Outcome == sec.OutcomeConfirmed {
			confirmed++
		}
	}
	shownNote := ""
	if shown < len(c.Runs) {
		shownNote = fmt.Sprintf("  ·  showing %d of %d", shown, len(c.Runs))
	}
	out = append(out, fit(" "+dim.Render(fmt.Sprintf("%s  ·  %d confirmed  ·  %s stored%s",
		plural(len(c.Runs), "run", "runs"), confirmed, plural(len(c.Findings), "finding", "findings"), shownNote)), w))
	out = append(out, footer(runHint(w), c, w)...)
	return clampBelow(out, w, h)
}

// runHint is the key legend written to fit the width, not cut to it.
func runHint(w int) string {
	for _, h := range []string{
		"↑↓ move  ·  enter open finding  ·  q quit",
		"↑↓ move  ·  enter open  ·  q quit",
		"↑↓ · enter · q",
	} {
		if lipgloss.Width(h) <= w-2 {
			return h
		}
	}
	return "↑↓ q"
}

// RenderFinding is the screen the product's whole argument rests on: the client
// asks why they should believe this finding, and the answer is here without
// leaving it. The values are the proof record's own values, not a summary.
func RenderFinding(c *Console, f sec.Finding, w, h int) string {
	out := header(c, w)
	pr := f.Proof

	// The identity is the object the whole screen is about: it wraps rather
	// than being cut, because a cut identity names nothing.
	idLines := wrap(classOf(f)+" proved on "+identityOf(f), w-1)
	for _, l := range idLines {
		out = append(out, fit(" "+strong.Render(l), w))
	}
	// The letter and the shape sit beside the word, so the order of a severity
	// survives a terminal that cannot show the colour.
	out = append(out, fit(" "+severityStyle(f.Severity).Render(tui.SeverityBadge(f.Severity)+" "+strings.ToUpper(f.Severity))+
		dim.Render("  ·  "+f.Confidence+"  ·  "+f.ID+"  ·  "+shortDate(f.At)), w))
	out = append(out, rule.Render(strings.Repeat("─", w)))

	// Section headings are in the accent, the body in white, the labels dim:
	// that hierarchy is the same on all five screens.
	block := func(name, value string) {
		out = append(out, fit(" "+heading.Render(pad(name, 10))+value, w))
	}
	// blockWrap is for the long values: a URL with its note, or a replay
	// command. A truncated request line is worse than a wrapped one, because the
	// operator cannot check what was sent.
	blockWrap := func(name, value string) {
		// The label takes ten columns; the value wraps inside what is left, so a
		// URL a reader copies never runs off the frame.
		lines := wrap(value, w-13)
		if len(lines) == 0 {
			lines = []string{""}
		}
		out = append(out, fit(" "+heading.Render(pad(name, 10))+lines[0], w))
		for _, extra := range lines[1:] {
			out = append(out, fit(" "+strings.Repeat(" ", 10)+extra, w))
		}
	}

	// A short terminal has to keep the same five facts, so the layout gives up
	// its blank lines before it gives up a fact: labels go inline and the two
	// pairs that read together share a line.
	compact := h < 30
	if compact {
		blockWrap = func(name, value string) {
			lines := wrap(value, w-12)
			if len(lines) == 0 {
				out = append(out, fit(" "+label.Render(pad(name, 10)), w))
				return
			}
			out = append(out, fit(" "+label.Render(pad(name, 10))+lines[0], w))
			for _, extra := range lines[1:] {
				out = append(out, fit(" "+strings.Repeat(" ", 10)+extra, w))
			}
		}
		block = func(name, value string) {
			out = append(out, fit(" "+label.Render(pad(name, 10))+value, w))
		}
	}

	if !compact {
		block("observed", "")
		for _, line := range wrap(f.Detail, w-12) {
			out = append(out, fit(" "+strings.Repeat(" ", 10)+line, w))
		}
	} else {
		lines := wrap(f.Detail, w-12)
		if len(lines) > 3 {
			lines = append(lines[:3], "… the full sentence is in the report")
		}
		if len(lines) > 0 {
			out = append(out, fit(" "+label.Render(pad("observed", 10))+lines[0], w))
			for _, extra := range lines[1:] {
				out = append(out, fit(" "+strings.Repeat(" ", 10)+extra, w))
			}
		}
	}
	if pr != nil {
		blockWrap("request", pr.Request.Method+" "+pr.Request.URL+" "+noteOf(pr.Request.Note))
		blockWrap("control", pr.Control.Method+" "+pr.Control.URL+" "+noteOf(pr.Control.Note))
		answered := fmt.Sprintf("%d, %d bytes, sha256 %s", pr.Response.Status, pr.Response.Length, short(pr.Response.Hash))
		baseline := fmt.Sprintf("%d, %d bytes, sha256 %s", pr.ControlRes.Status, pr.ControlRes.Length, short(pr.ControlRes.Hash))
		if compact {
			block("answered", answered)
			block("baseline", baseline)
			block("budget", fmt.Sprintf("%d of %s  ·  audit seq %s", pr.BudgetUsed, plural(sec.BudgetFor(pr.Class), "request", "requests"), joinInts(pr.AuditSeqs)))
		} else {
			block("answered", answered)
			block("baseline", baseline)
			block("budget", fmt.Sprintf("%d of %s", pr.BudgetUsed, plural(sec.BudgetFor(pr.Class), "request", "requests")))
			block("audit", "seq "+joinInts(pr.AuditSeqs))
		}
		if pr.Observed != "" && pr.Observed != f.Detail && !compact {
			block("proof", "")
			for _, line := range wrap(pr.Observed, w-12) {
				out = append(out, fit(" "+strings.Repeat(" ", 10)+line, w))
			}
		}
		if len(pr.Contexts) > 0 && !compact {
			ctx := strings.Join(pr.Contexts, ", ")
			if pr.Context != "" {
				ctx += "  (differentiated: " + pr.Context + ")"
			}
			block("contexts", ctx)
		}
	}
	replay := replayOf(f)
	blockWrap("replay", replay)
	if strings.Contains(replay, "<session") {
		out = append(out, fit(" "+dim.Render("template: put the header from your --session-a file in place of <session A>"), w))
	}

	if !compact {
		// What a client asks next, in the order they ask it.
		out = append(out, fit("", w))
		seen := "first seen " + f.At
		if n := len(f.Sightings); n > 0 {
			seen += fmt.Sprintf("  ·  last seen %s  ·  %s", f.Sightings[n-1].At, plural(n, "sighting", "sightings"))
		} else {
			seen += "  ·  not seen again"
		}
		block("campaign", classOf(f)+"  ·  "+f.Confidence+"  ·  "+seen)
		if r, ok := c.LastRetest(f.ID); ok {
			// One line: the reason repeats the sentence above it, and a screen
			// that says the same thing twice is a screen that hides the next
			// thing.
			// The record carries the same-second detail (retested_at against
			// original_at); the screen carries only what a client needs.
			line := fmt.Sprintf("retested %s", r.RetestedAt)
			if f.Detail != "" && strings.Contains(r.Reason, f.Detail) {
				line += ", the effect still reproduces"
			} else if r.Reason != "" {
				line += ", " + r.Reason
			} else {
				line += ", " + r.Verdict
			}
			blockWrap("retest", oneLine(line, w-12))
		} else {
			blockWrap("retest", "not retested yet; `eino sec retest --id "+f.ID+"` replays it")
		}
		if line := c.ClassLine(classOf(f), f.Target); line != "" {
			blockWrap("coverage", oneLine(line, w-12))
		}
		// The chain is what answers "how do I know this was not edited after
		// the fact", and it is the only thing worth the rest of the screen.
		out = c.appendChain(out, f, w, h-len(footer("esc back  ·  q quit", c, w)))
	}

	// The footer is part of the screen, not an overflow: reserve its lines and
	// cut the body to what is left, so the audit head is always visible.
	foot := footer("esc back  ·  q quit", c, w)
	if len(out) > h-len(foot) {
		out = out[:h-len(foot)]
	}
	// The footer sits at the bottom of the screen, not under the last line of
	// content: a frame that stops half way down does not look like a terminal.
	for len(out) < h-len(foot) {
		out = append(out, strings.Repeat(" ", w))
	}
	out = append(out, foot...)
	return clamp(out, w, h)
}

// appendChain fills the rest of the screen with the audit links that carry this
// finding: each sequence number, its hash, and the hash it chained onto. It
// stops when the screen is full and says how many records are left.
func (c *Console) appendChain(out []string, f sec.Finding, w, limit int) []string {
	if len(c.Audit) == 0 || limit-len(out) < 4 {
		return out
	}
	start := 0
	if f.Proof != nil && len(f.Proof.AuditSeqs) > 0 {
		for i, r := range c.Audit {
			if r.Seq == f.Proof.AuditSeqs[0] {
				start = i
				break
			}
		}
	}
	mine := map[int64]bool{}
	if f.Proof != nil {
		for _, q := range f.Proof.AuditSeqs {
			mine[q] = true
		}
	}
	room := limit - len(out) - 3 // the blank line and the two-line tail
	if room < 1 {
		return out
	}
	out = append(out, fit("", w))
	out = append(out, fit(" "+dim.Render("audit chain (seq · kind · hash · prev hash); * is this finding"), w))
	written := 0
	for i := start; i < len(c.Audit) && written < room; i++ {
		r := c.Audit[i]
		mark := " "
		if mine[r.Seq] {
			mark = "*"
		}
		line := fmt.Sprintf("%s seq %-5d %-8s %s  prev %s", mark, r.Seq, r.Kind, short(r.Hash), short(r.Prev))
		if r.Class != "" {
			line += "  " + r.Class
		}
		out = append(out, fit(" "+dim.Render(line), w))
		written++
	}
	if left := len(c.Audit) - start - written; left > 0 {
		// The chain has to end at the head, or the screen shows a piece of a
		// chain and calls it the chain.
		last := c.Audit[len(c.Audit)-1]
		out = append(out, fit(" "+dim.Render(fmt.Sprintf("… %s not shown; the chain runs to seq %d, head %s (prev %s)", plural(left, "record", "records"), last.Seq, short(last.Hash), short(last.Prev))), w))
	}
	return out
}

// replayOrEmpty keeps the screen total: a record without a replay command
// prints nothing rather than a blank label.
func replayOf(f sec.Finding) string {
	if f.Proof == nil {
		return ""
	}
	return f.Proof.Replay
}

// noteOf is the record's own note for a request, in brackets, so a reader can
// tell the request from the control when both go to the same URL.
func noteOf(note string) string {
	if strings.TrimSpace(note) == "" {
		return ""
	}
	return "(" + note + ")"
}

// plural writes the number and the noun a person would say: "1 finding",
// "2 findings". A screen that says "2 finding(s)" looks like a form letter.
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// oneLine keeps a summary to one line, with a marker that says it was cut.
func oneLine(s string, w int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w <= 1 {
		return string(r[:w])
	}
	return string(r[:w-1]) + "…"
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

func pad(s string, n int) string {
	r := []rune(s)
	if len(r) >= n {
		// A value that had to be cut says so: "127.0.0.1:5000/book" reads as a
		// path that ends there, and the operator cannot tell it was truncated.
		if n <= 1 {
			return string(r[:n])
		}
		if n == 2 {
			return "… "
		}
		// The ellipsis takes the last column of the text and the space after it
		// is the gap before the next column: a cut value that fills its column
		// runs into its neighbour and reads as one field.
		return string(r[:n-2]) + "… "
	}
	return s + strings.Repeat(" ", n-len(r))
}

func joinInts(ns []int64) string {
	parts := make([]string, 0, len(ns))
	for _, n := range ns {
		parts = append(parts, fmt.Sprint(n))
	}
	return strings.Join(parts, ", ")
}

// wrap breaks text to a width on spaces, so a sentence stays readable on an
// 80-column screen instead of running off the edge.
func wrap(s string, w int) []string {
	if w < 10 {
		w = 10
	}
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		line := ""
		for _, word := range words {
			if line == "" {
				line = word
				continue
			}
			if len([]rune(line))+1+len([]rune(word)) <= w {
				line += " " + word
				continue
			}
			out = append(out, line)
			line = word
		}
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// clamp makes the frame exactly w by h: a screen that is one line too tall
// scrolls the terminal and the bottom of the frame is what a person loses.
func clamp(lines []string, w, h int) string {
	if len(lines) > h {
		lines = lines[:h]
	}
	for len(lines) < h {
		lines = append(lines, strings.Repeat(" ", w))
	}
	for i := range lines {
		lines[i] = fit(lines[i], w)
	}
	return strings.Join(lines, "\n")
}
