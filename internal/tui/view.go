package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/diff"
	"github.com/wesoff98-creator/eino/internal/tools"
)

type blockKind int

const (
	bUser blockKind = iota
	bAssistant
	bTool
	bDiff
	bNotice
	bError
	bInfo
	bStatus
	bWelcome
	bTodo
)

type block struct {
	kind       blockKind
	id         string
	name       string
	arg        string
	status     string
	output     string
	text       string
	streaming  bool
	started    time.Time
	elapsed    time.Duration
	diff       *diff.Result
	approvalID string
	decided    string
	// expanded shows the whole tool block: the trimmed lines are behind
	// ctrl+o, and a line that names a key has to be honest about it.
	expanded bool
	// choices is true when the approval offers the third answer: run this
	// step and the rest without asking again.
	choices bool
	from    string
	to      string
	reason  string
	carried int
	partial bool
	model   string
	todos   []tools.Todo
	cacheW  int
	cache   []string
}

func (m *Model) renderBlock(b *block, w int) []string {
	if b.cache != nil && b.cacheW == w {
		return b.cache
	}
	var out []string
	// Boxes are drawn one column narrower than the screen: the view clamps
	// every line to w-1 so a full-width line cannot leave the terminal in
	// wrap-pending, and a box drawn at exactly w would lose its right border
	// to that clamp.
	if w > 8 {
		w--
	}
	switch b.kind {
	case bUser:
		out = m.renderUser(b, w)
	case bAssistant:
		out = m.renderAssistant(b, w)
	case bTool:
		out = m.renderTool(b, w)
	case bDiff:
		out = m.renderDiff(b, w)
	case bNotice:
		out = m.renderNotice(b, w)
	case bError:
		out = m.renderError(b, w)
	case bInfo:
		out = m.renderInfo(b, w)
	case bStatus:
		out = m.renderStatus(b, w)
	case bWelcome:
		out = m.renderWelcome(b, w)
	case bTodo:
		out = m.renderTodos(b, w)
	}
	b.cache = out
	b.cacheW = w
	return out
}

// paintPage fills every row with the theme's page colour. Without it a light
// theme draws dark text on the terminal's own black, which is not a theme: it is
// an unreadable screen. Inner styles keep their own backgrounds, so the user bar
// still reads as a bar on a white page.
func paintPage(lines []string, w int) []string {
	page := lipgloss.NewStyle().Background(lipgloss.Color(tokenValue(TokBg)))
	out := make([]string, len(lines))
	for i, l := range lines {
		// One column short of the width, like every other line: a row that fills
		// the terminal exactly leaves it in wrap-pending.
		out[i] = page.Render(padRight(l, w-1))
	}
	return out
}

// splashView is the screen before the session: the welcome bar, the mark, and
// the one key that starts it. It is deliberately quiet: nothing here is a
// control, so nothing here competes with the line at the bottom.
func (m *Model) splashView(w, h int) string {
	width := w - 4
	if width > 62 {
		width = 62
	}
	if width < 28 {
		width = 28
	}
	accentStyle := lipgloss.NewStyle().Foreground(accent())
	border := accentStyle
	var lines []string
	title := truncate(gSpark+" Welcome to the EINO security preview!", width-2)
	lines = append(lines,
		border.Render("╭"+strings.Repeat("─", width)+"╮"),
		border.Render("│")+" "+accentStyle.Render(padRight(title, width-2))+" "+border.Render("│"),
		border.Render("╰"+strings.Repeat("─", width)+"╯"),
		"",
	)
	// The gate is the mark's own size: forty columns by seven rows, so it needs
	// forty-two columns and twenty rows of frame, not a whole screen.
	big := w >= 42 && h >= 20
	if big {
		for _, l := range markBig {
			lines = append(lines, padCenter(accentStyle.Render(l), w-1))
		}
	} else {
		for _, l := range logoLines() {
			lines = append(lines, padCenter(accentStyle.Render(l), w-1))
		}
	}
	lines = append(lines, "")
	// The box and the mark belong together: the mark follows the box after a
	// single blank row, and whatever space is left falls below them. A hole
	// between the two reads as two screens that failed to line up.
	out := make([]string, 0, h)
	for len(out) < 2 && len(out) < h-1 {
		out = append(out, "")
	}
	out = append(out, lines...)
	for len(out) < h-2 {
		out = append(out, "")
	}
	out = append(out, padCenter(loginLine(w-1), w-1))
	for i, l := range out {
		if lipgloss.Width(l) > w-1 {
			out[i] = truncate(l, w-1)
		}
	}
	out = append(out, "")
	return strings.Join(paintPage(out, w), "\n")
}

// loginLine is the one sentence at the bottom, written to fit. On a narrow
// terminal the tail goes rather than the key: the sentence is a door, and the
// key is the handle.
func loginLine(width int) string {
	accentStyle := lipgloss.NewStyle().Foreground(accent())
	variants := []struct {
		mark  bool
		plain string
		tail  string
	}{
		{true, "Login successful. Press ", " to continue"},
		{false, "Login successful. Press ", " to continue"},
		{false, "Press ", " to continue"},
		{true, "Login successful. Press ", ""},
		{false, "Login: ", ""},
	}
	for _, v := range variants {
		mark := ""
		if v.mark {
			mark = accentStyle.Render(gSpark) + " "
		}
		line := mark + sDim.Render(v.plain) +
			accentStyle.Bold(true).Render("Enter") + sDim.Render(v.tail)
		if lipgloss.Width(line) <= width {
			return line
		}
	}
	return accentStyle.Bold(true).Render("Enter")
}

// markBig is the mark the user chose: 3d-ascii, forty columns by seven rows,
// generated rather than typed (pyfiglet -f 3d-ascii EINO, trailing spaces
// trimmed). Every non-space cell takes the accent and nothing is bold, so the
// outline reads as one drawing.
var markBig = []string{
	` _______   ___  ________   ________`,
	`|\  ___ \ |\  \|\   ___  \|\   __  \`,
	`\ \   __/|\ \  \ \  \\ \  \ \  \|\  \`,
	` \ \  \_|/_\ \  \ \  \\ \  \ \  \\\  \`,
	`  \ \  \_|\ \ \  \ \  \\ \  \ \  \\\  \`,
	`   \ \_______\ \__\ \__\\ \__\ \_______\`,
	`    \|_______|\|__|\|__| \|__|\|_______|`,
}

// markWidth and markRows describe markBig, so a frame can ask before it draws.
func markWidth() int { return 40 }

func markRows() int { return len(markBig) }

// renderWelcome is the header at the top of a fresh session: two columns split
// by a rule, the session on the left and what to do next on the right.
func (m *Model) renderWelcome(b *block, w int) []string {
	// The box is as wide as the rule and the input box: the caller has already
	// taken the one column the frame keeps free, so the width it passes is the
	// width the box takes.
	// The box is as wide as the rule and the input box. The old cap of 78 left
	// it a column short at 80 columns, which is the one place the frame's right
	// edge did not line up.
	width := w
	if width > 79 {
		width = 79
	}
	if width < 34 {
		width = 34
	}
	inner := width - 2
	border := lipgloss.NewStyle().Foreground(accent())

	// The mark the user chose is forty columns by seven, so it needs
	// forty-two columns and twenty rows of frame. When the frame has them the
	// box is the mark and the welcome line, centred on the same pad, and
	// nothing else.
	if m.width >= 42 && m.height >= 20 && markWidth() <= inner {
		pad := (inner - markWidth()) / 2
		if pad < 1 {
			pad = 1
		}
		out := []string{border.Render("╭" + strings.Repeat("─", inner) + "╮")}
		mark := lipgloss.NewStyle().Foreground(accent())
		for _, l := range markBig {
			out = append(out, border.Render("│")+padRight(strings.Repeat(" ", pad)+mark.Render(l), inner)+border.Render("│"))
		}
		out = append(out, border.Render("│")+strings.Repeat(" ", inner)+border.Render("│"))
		line := lipgloss.NewStyle().Foreground(accent()).Bold(true).Render(gChevron) + " " +
			sText.Bold(true).Render("Welcome back!")
		out = append(out, border.Render("│")+padRight(strings.Repeat(" ", pad)+line, inner)+border.Render("│"))
		out = append(out, border.Render("╰"+strings.Repeat("─", inner)+"╯"))
		return out
	}

	// Below that gate: the two-column box with the compact mark, which is the
	// frame a phone in portrait gets.
	leftW := inner * 45 / 100
	rightW := inner - leftW - 1
	if rightW < 12 {
		rightW = 12
		leftW = inner - rightW - 1
	}
	left := []string{
		padCenter(lipgloss.NewStyle().Foreground(accent()).Bold(true).Render(gChevron)+
			" "+sText.Bold(true).Render("Welcome back!"), leftW),
		"",
	}
	for _, l := range logoLines() {
		left = append(left, padCenter(sTitle.Render(l), leftW))
	}
	left = append(left, "")
	model := m.model
	if model == "" {
		if chain := m.cfg.Chain(config.TaskChat); len(chain) > 0 {
			model = chain[0]
		}
	}
	if model != "" {
		left = append(left, sDim.Render(truncate("  "+model, leftW)))
	}
	left = append(left, sDim.Render(truncate("  "+prettyPath(m.root), leftW)))

	accentStyle := lipgloss.NewStyle().Foreground(accent()).Bold(true)
	right := []string{
		" " + accentStyle.Render(truncate("Tips for getting started", rightW-1)),
		" " + sFaint.Render(strings.Repeat("─", rightW-1)),
		" " + sDim.Render(truncate("/connect adds providers", rightW-1)),
		" " + sDim.Render(truncate("/help lists every key", rightW-1)),
		"",
		" " + accentStyle.Render(truncate("Recent activity", rightW-1)),
		" " + sDim.Render(truncate(m.recentActivity(), rightW-1)),
	}
	rows := len(left)
	if len(right) > rows {
		rows = len(right)
	}
	out := []string{border.Render("╭" + strings.Repeat("─", inner) + "╮")}
	for i := 0; i < rows; i++ {
		l, r := "", ""
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		out = append(out, border.Render("│")+padRight(l, leftW)+border.Render("│")+padRight(r, rightW)+border.Render("│"))
	}
	out = append(out, border.Render("╰"+strings.Repeat("─", inner)+"╯"))
	return out
}

// recentActivity is the one line the right column has for history. A session
// that has not run anything says so rather than showing an empty heading.
func (m *Model) recentActivity() string {
	n := 0
	for _, b := range m.blocks {
		if b.kind == bUser {
			n++
		}
	}
	if n == 0 {
		return "no recent activity yet"
	}
	if n == 1 {
		return "1 task this session"
	}
	return fmt.Sprintf("%d tasks this session", n)
}

// logoLines is the mark: block letters, plain UTF-8, no font dependency.
func logoLines() []string {
	return []string{
		"█▀▀ █ █▄ █ █▀█",
		"██▄ █ █ ▀█ █▄█",
	}
}

// padCenter centers a rendered string inside width columns.
func padCenter(s string, width int) string {
	w := lipgloss.Width(s)
	if w >= width {
		return s
	}
	left := (width - w) / 2
	return strings.Repeat(" ", left) + s + strings.Repeat(" ", width-w-left)
}

func (m *Model) renderUser(b *block, w int) []string {
	// The operator's own message is a filled bar across the width of the page,
	// with no prompt character: the fill is what says who is speaking.
	inner := w - 2
	if inner < 4 {
		inner = 4
	}
	lines := wrap(b.text, inner)
	out := make([]string, 0, len(lines)+1)
	for _, l := range lines {
		out = append(out, sBar.Render(" "+padRight(l, inner)+" "))
	}
	return out
}

func (m *Model) renderAssistant(b *block, w int) []string {
	inner := w - 3
	if inner < 10 {
		inner = 10
	}
	// Markdown is rendered on every frame, so the answer formats itself as it
	// arrives instead of flipping from raw text to styled text at the end.
	body := renderMarkdown(b.text, inner)
	lines := strings.Split(body, "\n")
	if b.streaming {
		cur := sUserBar.Render(gBar)
		if len(lines) == 0 || (len(lines) == 1 && strings.TrimSpace(lines[0]) == "") {
			lines = []string{cur}
		} else {
			lines[len(lines)-1] += " " + cur
		}
	}
	out := make([]string, 0, len(lines)+2)
	for _, l := range lines {
		out = append(out, "  "+strings.TrimRight(l, " "))
	}
	if !b.streaming && b.model != "" {
		// Where the turn actually landed, on the turn itself. After a fallback
		// this is the provider that finished the work, not the one it started on.
		out = append(out, "", "  "+sFaint.Render("via "+b.model))
	}
	return out
}

const markerPrefix = "… "

func marker(n int) string { return markerPrefix + fmt.Sprintf("%d more lines (ctrl+o to expand)", n) }

// keepHeadline reports whether the first line of this block is the line that
// carries the outcome. A failure says so first and then explains; a result
// builds up to its closing line.
func keepHeadline(b *block, first string) bool {
	switch b.status {
	case "error", "blocked", "rejected":
		return true
	}
	// A findings block opens with its count. That line is the summary of the
	// whole table, so it stays when the table has to be trimmed.
	if isSecBlock(b.name) {
		return true
	}
	f := strings.TrimSpace(first)
	return strings.HasPrefix(f, "refused:") || strings.HasPrefix(f, "blocked:") ||
		strings.Contains(f, "FAILED") || strings.Contains(f, "--- FAIL")
}

// isSecBlock reports whether this block carries a security result rather than
// a shell command's output.
func isSecBlock(name string) bool {
	if strings.HasPrefix(name, "sec_") {
		return true
	}
	switch name {
	case "nmap", "httpx", "nmap_scan", "httpx_probe":
		return true
	}
	return false
}

func (m *Model) renderTool(b *block, w int) []string {
	// No box. A tool call is a filled dot, the tool's name and its argument on
	// one line, and whatever it produced hanging underneath behind a corner.
	dotCol := accent()
	switch b.status {
	case "ok":
		dotCol = lipgloss.Color(tokenValue(TokSuccess))
	case "error", "rejected", "blocked":
		dotCol = lipgloss.Color(tokenValue(TokError))
	case "dry-run":
		dotCol = lipgloss.Color(tokenValue(TokWarning))
	}
	name := b.name
	if b.name == "edit_file" || b.name == "write_file" {
		name = b.name
	}
	head := lipgloss.NewStyle().Foreground(dotCol).Render(gBulletF) + " " +
		lipgloss.NewStyle().Foreground(cText).Bold(true).Render(name)
	if b.arg != "" {
		room := w - lipgloss.Width(name) - 6
		if room < 8 {
			room = 8
		}
		head += lipgloss.NewStyle().Foreground(cDim).Render("(" + truncate(b.arg, room) + ")")
	}
	// The state word sits at the right edge, faint: the dot already says which
	// state it is in, and a second colour there would compete with it.
	state := ""
	switch b.status {
	case "running":
		state = m.spin.View() + " " + fmtDur(time.Since(b.started).Seconds())
	case "ok", "error":
		state = fmtDur(b.elapsed.Seconds())
	case "rejected":
		state = "rejected"
	case "blocked":
		state = "blocked"
	case "dry-run":
		state = "preview"
	}
	var out []string
	if b.output != "" {
		// The output is its own section: a rule, then the tool's name as the
		// heading, then the call and what it produced.
		out = append(out, sFaint.Render(strings.Repeat("─", w)))
		out = append(out, " "+lipgloss.NewStyle().Foreground(accent()).Bold(true).Render(toolHeading(b.name)))
	}
	out = append(out, head)
	if state != "" {
		gap := w - 1 - lipgloss.Width(head) - lipgloss.Width(state)
		if gap > 1 {
			out[0] = head + strings.Repeat(" ", gap) + sFaint.Render(state)
		}
	}

	var body []string
	if b.name == "run_shell" && b.arg != "" && b.output != "" {
		body = append(body, sFaint.Render("$ ")+sText.Render(b.arg))
	}
	// lastStart is where the closing sentence begins once it has wrapped: the
	// block is read from its last line, and half of that line is worse than
	// none of it.
	lastStart := 0
	if raw := strings.TrimRight(b.output, "\n"); raw != "" {
		for _, l := range strings.Split(raw, "\n") {
			lastStart = len(body)
			for _, wl := range wrap(l, w-6) {
				body = append(body, wl)
			}
		}
	}
	// The closing word, when there is nothing else to say. A tool that printed
	// its own outcome keeps that outcome as the last line: "Done" underneath a
	// failure's closing sentence would be the block talking over itself.
	if len(body) == 0 {
		switch b.status {
		case "ok":
			body = append(body, "Done")
		case "error":
			body = append(body, "Failed")
		case "rejected":
			body = append(body, "rejected")
		case "blocked":
			body = append(body, "blocked")
		case "running":
			body = append(body, "working…")
		}
	}
	limit := 4
	if isSecBlock(b.name) {
		limit = 14
	}
	if b.expanded {
		limit = 1 << 20
	}
	if len(body) > limit {
		// Keep the first lines and the whole closing sentence, and say in the
		// gap how many lines went missing: the last line of a tool block is the
		// one that carries the outcome, so trimming never takes it, and it
		// never takes half of it either.
		tail := body[lastStart:]
		if len(tail) > 3 {
			tail = tail[len(tail)-3:]
		}
		hidden := len(body) - len(tail) - (limit - 1)
		trimmed := append([]string{}, body[:limit-1]...)
		trimmed = append(trimmed, marker(hidden))
		trimmed = append(trimmed, tail...)
		body = trimmed
	}
	for i, l := range body {
		prefix := "    "
		if i == 0 {
			prefix = "  " + gCorner + " "
		}
		col := cDim
		trimmed := strings.TrimSpace(ansi.Strip(l))
		switch {
		case trimmed == "Failed", strings.HasPrefix(trimmed, "refused:"), strings.HasPrefix(trimmed, "blocked:"):
			col = cRed
		case trimmed == "Done":
			col = cDim
		case strings.HasPrefix(trimmed, "FAIL"), strings.Contains(l, "--- FAIL"), strings.Contains(l, "error:"):
			col = cRed
		case strings.HasPrefix(trimmed, "ok "), strings.HasPrefix(trimmed, "PASS"), strings.HasPrefix(trimmed, "--- PASS"):
			col = cGreen
		}
		if strings.HasPrefix(l, markerPrefix) {
			out = append(out, "    "+sFaint.Render(truncate(l, w-6)))
			continue
		}
		out = append(out, prefix+lipgloss.NewStyle().Foreground(col).Render(truncate(l, w-6)))
	}
	return out
}

// renderApproval is the question the operator answers: a heading, the question,
// the numbered choices, and one line of keys. No box: a box makes a question
// look like a step that already ran.
func (m *Model) renderApproval(b *block, w int) []string {
	head := sFaint.Render(strings.Repeat("─", w))
	// The frame already drew a rule above this block; a second one directly
	// under it reads as a doubled line.
	out := []string{}
	title := lipgloss.NewStyle().Foreground(accent()).Bold(true).Render(gEdit + " " + b.name)
	if b.arg != "" {
		title += " " + sDim.Render(truncate(b.arg, w-24))
	}
	out = append(out, " "+title, "")
	for _, l := range wrap(b.text, w-2) {
		out = append(out, " "+sText.Render(l))
	}
	out = append(out, "")
	if b.decided != "" {
		switch b.decided {
		case "applied":
			out = append(out, " "+sGreen.Render(gCheck+" applied"))
		case "rejected":
			out = append(out, " "+sRed.Render(gCross+" rejected"))
		default:
			out = append(out, " "+sDim.Render("decided: "+b.decided))
		}
		out = append(out, head)
		return out
	}
	// A write is applied, a command is run: the choice text says which one this
	// is, because "run" over a file change is the wrong verb on the screen the
	// operator reads most.
	write := b.name == "write_file" || b.name == "edit_file"
	choices := []string{"yes, run it", "yes, and stop asking", "no"}
	letters := []string{"a", "c", "r"}
	if write || !b.choices {
		choices = []string{"yes, apply", "no, reject", "edit the change first"}
		letters = []string{"a", "r", "e"}
	}
	for i, c := range choices {
		mark, style := "  ", sDim
		if i == 0 {
			mark = lipgloss.NewStyle().Foreground(accent()).Render(gChevron + " ")
			style = lipgloss.NewStyle().Foreground(accent())
		}
		out = append(out, " "+mark+style.Render(fmt.Sprintf("%d. %s", i+1, c)))
	}
	out = append(out, "")
	// The hints spell what each key does. A letter that only makes sense once
	// you look three lines up is not a hint; the numbered choices carry the
	// mapping, and the line names the keys with their words.
	hints := "Esc cancel · " + letters[0] + " apply · " + letters[1] + " reject · " + letters[2] + " edit"
	if b.choices && !write {
		hints = "Esc cancel · " + letters[0] + " this step · " + letters[1] + " the rest"
	}
	for _, short := range []string{hints, "Esc cancel · " + letters[0] + " run · " + letters[1] + " stop", "Esc cancel · " + letters[1] + " stop"} {
		if lipgloss.Width(short) <= w-2 {
			hints = short
			break
		}
	}
	out = append(out, " "+sFaint.Render(hints), head)
	return out
}

// toolHeading is the tool's name as a section heading a person reads: "Bash
// command", not "run_shell".
func toolHeading(name string) string {
	switch name {
	case "run_shell", "bash":
		return "Bash command"
	case "write_file":
		return "Write file"
	case "edit_file":
		return "Edit file"
	}
	if strings.HasPrefix(name, "sec_") {
		return "Security · " + strings.TrimPrefix(name, "sec_")
	}
	return name
}

func (m *Model) renderDiff(b *block, w int) []string {
	if b.approvalID != "" {
		return m.renderApproval(b, w)
	}
	right := ""
	if b.diff != nil {
		right = sGreen.Render(fmt.Sprintf("+%d", b.diff.Added)) + " " + sRed.Render(fmt.Sprintf("−%d", b.diff.Removed))
	}
	// On a narrow screen the path gets its own row instead of being cut.
	narrow := w < 72
	title := lipgloss.NewStyle().Foreground(cViolet).Bold(true).Render(gEdit + " " + b.name)
	if !narrow {
		title += "  " + sDim.Render(truncate(b.arg, w-40))
	}
	out := []string{boxTop(title, right, w)}
	if narrow && b.arg != "" {
		out = append(out, boxRow(sDim.Render(truncate(b.arg, w-6)), w))
	}

	inner := w - 6
	if b.diff != nil {
		maxLines := 20
		var rows []string
		for _, h := range b.diff.Hunks {
			rows = append(rows, sFaint.Render(fmt.Sprintf("@@ -%d,%d +%d,%d @@", h.OldStart, h.OldCount, h.NewStart, h.NewCount)))
			for _, l := range h.Lines {
				rows = append(rows, diffLine(l, inner))
			}
		}
		if len(rows) > maxLines {
			tail := rows[len(rows)-maxLines:]
			rows = append([]string{sFaint.Render(fmt.Sprintf("… %d earlier lines", len(rows)-maxLines))}, tail...)
		}
		for _, r := range rows {
			out = append(out, boxRow(r, w))
		}
	} else if b.text != "" {
		for _, l := range strings.Split(b.text, "\n") {
			out = append(out, boxRow(sText.Render(truncate(l, w-6)), w))
		}
	}

	// Only a pending approval offers the keys. A diff the user asked to see
	// must not look like a question waiting for an answer.
	if b.approvalID != "" {
		switch b.decided {
		case "applied":
			out = append(out, boxRow(sGreen.Render(gCheck+" applied"), w))
		case "rejected":
			out = append(out, boxRow(sRed.Render(gCross+" rejected"), w))
		default:
			// Numbered choices with the first one marked, then one dim line of
			// the keys that actually answer this question. A key named here and
			// not wired is worse than no hint at all.
			choices := []string{"yes, run it", "yes, and stop asking", "no"}
			if !b.choices {
				choices = []string{"yes, apply", "no, reject", "edit the change first"}
			}
			for i, c := range choices {
				mark := "  "
				style := sDim
				if i == 0 {
					mark = lipgloss.NewStyle().Foreground(accent()).Render(gChevron + " ")
					style = lipgloss.NewStyle().Foreground(accent())
				}
				out = append(out, boxRow(mark+style.Render(fmt.Sprintf("%d. %s", i+1, c)), w))
			}
			hint := "Esc to cancel · a this step · c the rest too · r stop"
			if !b.choices {
				hint = "Esc to cancel · a apply · r reject · e edit"
			}
			// The hints are written to fit, not cut: a key whose name is cut off
			// is a key the operator cannot press.
			for _, short := range []string{hint, "Esc cancel · a this · c rest · r stop", "Esc · a · c · r"} {
				if lipgloss.Width(short) <= w-4 {
					hint = short
					break
				}
			}
			out = append(out, boxRow(sFaint.Render(truncate(hint, w-4)), w))
		}
	}
	out = append(out, boxBottom(w))
	return out
}

func diffLine(l diff.Line, inner int) string {
	numW := 4
	oldN := strings.Repeat(" ", numW)
	newN := strings.Repeat(" ", numW)
	if l.OldNo > 0 {
		oldN = fmt.Sprintf("%*d", numW, l.OldNo)
	}
	if l.NewNo > 0 {
		newN = fmt.Sprintf("%*d", numW, l.NewNo)
	}
	textW := inner - (numW*2 + 4)
	if textW < 8 {
		textW = 8
	}
	text := strings.ReplaceAll(l.Text, "\t", "    ")
	switch l.Kind {
	case diff.Add:
		return sFaint.Render(oldN+" "+newN) + " " + sGreen.Render("+ "+truncate(text, textW))
	case diff.Del:
		return sFaint.Render(oldN+" "+newN) + " " + sRed.Render("- "+truncate(text, textW))
	default:
		return sFaint.Render(oldN+" "+newN) + " " + sDim.Render("  "+truncate(text, textW))
	}
}

func (m *Model) renderNotice(b *block, w int) []string {
	route := b.from + " " + gArrow + " " + b.to
	if b.to == "" {
		route = b.from + " is out of quota"
	}
	line := sAmber.Render(gRoute) + " " + sAmber.Render(route)
	reason := b.reason
	avail := w - lipgloss.Width(line) - 6
	if avail > 24 {
		line += sDim.Render("  " + gDot + "  " + truncate(reason, avail))
		reason = ""
	}
	out := []string{line}
	if reason != "" {
		out = append(out, "  "+sDim.Render(truncate(reason, w-4)))
	}
	if b.carried > 0 {
		for _, l := range wrap(fmt.Sprintf("carried %d messages, tool calls and results included", b.carried), w-3) {
			out = append(out, "  "+sDim.Render(l))
		}
	}
	return out
}

func (m *Model) renderError(b *block, w int) []string {
	var out []string
	for i, l := range wrap(b.text, w-3) {
		if i == 0 {
			out = append(out, sRed.Render(gCross+" ")+sRed.Render(l))
		} else {
			out = append(out, "  "+sRed.Render(l))
		}
	}
	return out
}

// renderTodos is the live plan: one line per item, the current one marked.
func (m *Model) renderTodos(b *block, w int) []string {
	if len(b.todos) == 0 {
		return nil
	}
	done := 0
	for _, t := range b.todos {
		if t.Status == "done" {
			done++
		}
	}
	open := len(b.todos) - done
	progress := 0
	for _, t := range b.todos {
		if t.Status == "in_progress" {
			progress++
		}
	}
	out := []string{"  " + sFaint.Render(fmt.Sprintf("%s (%d done, %d in progress, %d open)",
		plural(len(b.todos), "task", "tasks"), done, progress, open-progress))}
	for _, t := range b.todos {
		switch t.Status {
		case "done":
			out = append(out, "  "+sGreen.Render("✓ ")+sDim.Render(t.Content))
		case "in_progress":
			out = append(out, "  "+sAmber.Render(gChevron+" ")+sText.Render(t.Content))
		default:
			out = append(out, "  "+sFaint.Render("○ "+t.Content))
		}
	}
	return out
}

func (m *Model) renderInfo(b *block, w int) []string {
	// A secondary block is one rule on the left with the text indented inside
	// it: not a box and not a filled bar, so it reads as an aside rather than as
	// a step or as something the operator said.
	rule := lipgloss.NewStyle().Foreground(cFaint).Render("│")
	out := make([]string, 0, 4)
	for _, l := range wrap(b.text, w-4) {
		out = append(out, " "+rule+" "+sFaint.Render(l))
	}
	return out
}

// renderStatus draws a line about the machinery - a backoff, a retry - in the
// waiting colour, so it reads as the tool talking and not as the answer.
func (m *Model) renderStatus(b *block, w int) []string {
	// A warning is a triangle, a space and the sentence, all in the warning
	// ink, on its own line. No box: a box makes a warning look like a step.
	lines := wrap("  "+b.text, w-4)
	out := make([]string, 0, len(lines))
	for i, l := range lines {
		if i == 0 {
			out = append(out, " "+sAmber.Render("⚠ "+l))
			continue
		}
		out = append(out, "   "+sAmber.Render(l))
	}
	return out
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
