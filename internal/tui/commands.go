package tui

import (
	"fmt"
	"github.com/charmbracelet/lipgloss"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/diff"
	"github.com/wesoff98-creator/eino/internal/sec"
)

// Command is one entry in the palette. The interface never switches on a string
// again: the list, the filter, the completion and the run all read this struct,
// so a command cannot exist in the palette without something to run.
type Command struct {
	Name         string
	Description  string
	ArgumentHint string
	Aliases      []string
	// IsEnabled decides whether the command is in the list at all. A command
	// that cannot run is hidden, not greyed: a list with dead entries teaches
	// people to ignore the list.
	IsEnabled func(*Model) bool
	Run       func(*Model, string) tea.Cmd
}

// commands is the registry, filled once by registerCommands.
var commands []*Command

// registerCommands builds the list. It runs once, from init, so the palette and
// the tests see the same list the interface does.
func registerCommands() {
	if len(commands) > 0 {
		return
	}
	always := func(*Model) bool { return true }
	withScope := func(m *Model) bool { return m.engagement() != "" }
	withFindings := func(m *Model) bool {
		dir := m.engagement()
		if dir == "" {
			return false
		}
		st, err := sec.OpenStore(sec.FindingsPathFor(dir))
		if err != nil {
			return false
		}
		fs, err := st.All()
		return err == nil && len(fs) > 0
	}

	commands = []*Command{
		{Name: "/help", Description: "all commands and keys", Aliases: []string{"/?"}, IsEnabled: always, Run: cmdHelp},
		{Name: "/scope", Description: "the scope in force and its state", ArgumentHint: "", IsEnabled: withScope, Run: cmdScope},
		{Name: "/targets", Description: "targets the scope authorises", IsEnabled: withScope, Run: cmdTargets},
		{Name: "/import", Description: "import a scope from a program page", ArgumentHint: "<url>", IsEnabled: always, Run: cmdImport},
		{Name: "/plan", Description: "propose a plan for a target", ArgumentHint: "<target>", IsEnabled: always, Run: cmdPlan},
		{Name: "/findings", Description: "stored findings, ordered", IsEnabled: withScope, Run: cmdFindings},
		{Name: "/verify", Description: "verify the audit chain and the scope", IsEnabled: withScope, Run: cmdVerify},
		{Name: "/evidence", Description: "the audit chain: every record and hash", IsEnabled: withScope, Run: cmdEvidence},
		{Name: "/report", Description: "write the report", IsEnabled: withFindings, Run: cmdReport},
		{Name: "/tools", Description: "which tools are installed, and their versions", IsEnabled: always, Run: cmdTools},
		{Name: "/stats", Description: "tokens per confirmed finding", IsEnabled: always, Run: cmdStats},
		{Name: "/theme", Description: "switch the theme", ArgumentHint: "<dark|light|...>", IsEnabled: always, Run: cmdTheme},
		{Name: "/compact", Description: "compact a long conversation", IsEnabled: always, Run: cmdCompact},
		{Name: "/pause", Description: "stop the running plan", IsEnabled: func(m *Model) bool { return m.busy }, Run: cmdPause},
		{Name: "/connect", Description: "providers and connection", IsEnabled: always, Run: cmdConnect},
		{Name: "/model", Description: "models per task", IsEnabled: always, Run: cmdModel},
		{Name: "/cost", Description: "tokens spent", IsEnabled: always, Run: cmdCost},
		{Name: "/undo", Description: "undo the last turn", IsEnabled: always, Run: cmdUndo},
		{Name: "/diff", Description: "changes from the last turn", IsEnabled: always, Run: cmdDiff},
		{Name: "/clear", Description: "clear the screen", IsEnabled: always, Run: cmdClear},
		{Name: "/quit", Description: "quit", Aliases: []string{"/exit"}, IsEnabled: always, Run: cmdQuit},
	}
}

// enabledCommands is the list the palette shows: only what can run right now.
func enabledCommands(m *Model) []*Command {
	registerCommands()
	out := make([]*Command, 0, len(commands))
	for _, c := range commands {
		if c.IsEnabled == nil || c.IsEnabled(m) {
			out = append(out, c)
		}
	}
	return out
}

// filterCommands narrows by name, by alias and by description, because an
// operator hunting for "the report" should not have to remember it is /report.
func filterCommands(m *Model, query string) []*Command {
	list := enabledCommands(m)
	q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(query, "/")))
	if q == "" {
		return list
	}
	var out []*Command
	for _, c := range list {
		if commandMatches(c, q) {
			out = append(out, c)
		}
	}
	return out
}

func commandMatches(c *Command, q string) bool {
	if strings.Contains(strings.ToLower(c.Name), q) {
		return true
	}
	for _, a := range c.Aliases {
		if strings.Contains(strings.ToLower(a), q) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(c.Description), q)
}

// lookupCommand finds a command by name or alias, and only if it is enabled: a
// hidden command is not a command.
func lookupCommand(m *Model, name string) *Command {
	registerCommands()
	n := strings.ToLower(strings.TrimSpace(name))
	for _, c := range commands {
		if strings.ToLower(c.Name) == n {
			if c.IsEnabled == nil || c.IsEnabled(m) {
				return c
			}
			return nil
		}
		for _, a := range c.Aliases {
			if strings.ToLower(a) == n {
				if c.IsEnabled == nil || c.IsEnabled(m) {
					return c
				}
				return nil
			}
		}
	}
	return nil
}

// completeCommand is what Tab does: the first match for what is typed, plus its
// argument hint when it takes one.
func completeCommand(m *Model, typed string) string {
	matches := filterCommands(m, typed)
	if len(matches) == 0 {
		return typed
	}
	c := matches[0]
	if c.ArgumentHint != "" {
		return c.Name + " " + c.ArgumentHint
	}
	return c.Name
}

// paletteEntry draws one command for the palette. At 52 columns a name and a
// description do not share a line, so the entry is two lines: name and hint
// above, description below in dim.
func paletteEntry(c *Command, width int, selected bool) []string {
	mark := "  "
	if selected {
		mark = gChevron + " "
	}
	head := mark + c.Name
	if c.ArgumentHint != "" {
		head += " " + c.ArgumentHint
	}
	desc := "   " + c.Description
	if width > 0 && len([]rune(head)) > width {
		head = string([]rune(head)[:width])
	}
	if width > 0 && len([]rune(desc)) > width {
		desc = string([]rune(desc)[:width-1]) + "…"
	}
	headStyle := sDim
	if selected {
		// The row the cursor is on wears the accent: the mark says where the
		// cursor is, the ink says which line is live.
		headStyle = lipgloss.NewStyle().Foreground(accent()).Bold(true)
	}
	return []string{headStyle.Render(head), sFaint.Render(desc)}
}

// engagement is the directory the sec commands read: the one in the config, or
// a scope.json in the working directory. No engagement, no sec commands.
func (m *Model) engagement() string {
	if m.cfg != nil && strings.TrimSpace(m.cfg.ScopePath) != "" {
		return strings.TrimSpace(m.cfg.ScopePath)
	}
	if wd, err := os.Getwd(); err == nil {
		if _, err := os.Stat(sec.ScopePathFor(wd)); err == nil {
			return wd
		}
	}
	return ""
}

func (m *Model) info(text string) {
	m.blocks = append(m.blocks, &block{kind: bInfo, text: text})
}

func (m *Model) fail(text string) {
	m.blocks = append(m.blocks, &block{kind: bError, text: text})
}

// ---- the commands themselves ----

func cmdHelp(m *Model, _ string) tea.Cmd {
	var sb strings.Builder
	sb.WriteString("enter send · alt+enter newline · esc cancel · ctrl+l clear · ctrl+c quit\n")
	sb.WriteString("/ opens the command palette · tab completes\n\n")
	for _, c := range enabledCommands(m) {
		line := "  " + c.Name
		if c.ArgumentHint != "" {
			line += " " + c.ArgumentHint
		}
		sb.WriteString(fmt.Sprintf("%-26s %s\n", line, c.Description))
	}
	m.info(strings.TrimRight(sb.String(), "\n"))
	return nil
}

func cmdScope(m *Model, _ string) tea.Cmd {
	dir := m.engagement()
	if dir == "" {
		m.fail("no engagement here: eino sec init --engagement \"NAME\" --targets HOST")
		return nil
	}
	sc, err := sec.LoadScopeFile(sec.ScopePathFor(dir))
	if err != nil {
		m.fail("reading the scope: " + err.Error())
		return nil
	}
	state := "draft — nothing runs until it is confirmed"
	if sc.Confirmed {
		state = "signed by " + sc.ConfirmedBy + " at " + sc.ConfirmedAt
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("%s · %s\n", sc.Engagement, state))
	sb.WriteString(fmt.Sprintf("targets: %s\n", strings.Join(sc.Targets, ", ")))
	sb.WriteString(fmt.Sprintf("window: %s → %s\n", sc.StartsAt, sc.EndsAt))
	if len(sc.PayloadClasses) > 0 {
		sb.WriteString(fmt.Sprintf("classes (%d): %s\n", len(sc.PayloadClasses), strings.Join(sc.PayloadClasses, ", ")))
	} else {
		sb.WriteString("classes: none named\n")
	}
	if len(sc.Deny) > 0 {
		sb.WriteString(fmt.Sprintf("deny: %s\n", strings.Join(sc.Deny, ", ")))
	}
	m.info(strings.TrimRight(sb.String(), "\n"))
	return nil
}

func cmdTargets(m *Model, _ string) tea.Cmd {
	dir := m.engagement()
	sc, err := sec.LoadScopeFile(sec.ScopePathFor(dir))
	if err != nil {
		m.fail("reading the scope: " + err.Error())
		return nil
	}
	var sb strings.Builder
	for _, t := range sc.Targets {
		sb.WriteString("  ● " + t + "\n")
	}
	if len(sc.Deny) > 0 {
		sb.WriteString("\nrefused even inside the scope:\n")
		for _, t := range sc.Deny {
			sb.WriteString("  ✕ " + t + "\n")
		}
	}
	m.info(strings.TrimRight(sb.String(), "\n"))
	return nil
}

func cmdImport(m *Model, arg string) tea.Cmd {
	url := strings.TrimSpace(arg)
	if url == "" {
		m.fail("usage: /import <url>, a program page or a written scope")
		return nil
	}
	d, err := sec.ImportFromURL(url, nowFunc())
	if err != nil {
		m.fail("import: " + err.Error())
		return nil
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("draft from %s: %d target(s)\n", d.Source, len(d.Scope.Targets)))
	for _, t := range d.Scope.Targets {
		sb.WriteString("  ● " + t + "\n")
	}
	for _, r := range d.Rules {
		mark := "·"
		if r.Blocking {
			mark = "✕"
		}
		sb.WriteString(fmt.Sprintf("  %s %s\n", mark, r.Text))
	}
	sb.WriteString("\nnothing was written: review it, then eino sec confirm --by \"who said yes\"")
	m.info(strings.TrimRight(sb.String(), "\n"))
	return nil
}

func cmdPlan(m *Model, arg string) tea.Cmd {
	target := strings.TrimSpace(arg)
	if target == "" {
		m.fail("usage: /plan <target>")
		return nil
	}
	return m.submit("propose a non-destructive test plan for " + target + ", step by step, with the command each step would run")
}

func cmdFindings(m *Model, _ string) tea.Cmd {
	dir := m.engagement()
	st, err := sec.OpenStore(sec.FindingsPathFor(dir))
	if err != nil {
		m.fail("reading the findings: " + err.Error())
		return nil
	}
	fs, err := st.All()
	if err != nil {
		m.fail("reading the findings: " + err.Error())
		return nil
	}
	if len(fs) == 0 {
		m.info("no findings stored in this engagement yet")
		return nil
	}
	var sb strings.Builder
	for _, f := range fs {
		sb.WriteString(fmt.Sprintf("%s %s %s · %s\n", SeverityGlyph(f.Severity), SeverityMark(f.Severity), f.ID, f.Title))
	}
	m.info(strings.TrimRight(sb.String(), "\n"))
	return nil
}

func cmdVerify(m *Model, _ string) tea.Cmd {
	dir := m.engagement()
	res := sec.VerifyEngagement(dir, nowFunc())
	m.info(strings.Join(sec.PluralizeLines(res.VerifyLines()), "\n"))
	return nil
}

func cmdEvidence(m *Model, _ string) tea.Cmd {
	dir := m.engagement()
	recs, err := sec.ReadRecords(sec.AuditPathFor(dir))
	if err != nil {
		m.fail("reading the audit chain: " + err.Error())
		return nil
	}
	var sb strings.Builder
	for _, r := range recs {
		sb.WriteString(fmt.Sprintf("seq %-5d %-8s %s  prev %s\n", r.Seq, r.Kind, sec.ShortHash(r.Hash), sec.ShortHash(r.PrevHash)))
	}
	m.info(strings.TrimRight(sb.String(), "\n"))
	return nil
}

func cmdReport(m *Model, _ string) tea.Cmd {
	dir := m.engagement()
	m.info("report: eino sec report --dir " + dir + "\n(writes md, json and html into reports/)")
	return nil
}

func cmdTools(m *Model, _ string) tea.Cmd {
	var sb strings.Builder
	for _, tool := range []string{"nmap", "nuclei", "httpx", "curl"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			sb.WriteString(fmt.Sprintf("  ✕ %-8s not installed\n", tool))
			continue
		}
		out, err := exec.Command(path, "-version").CombinedOutput()
		if err != nil || len(out) == 0 {
			out, _ = exec.Command(path, "--version").CombinedOutput()
		}
		line := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
		sb.WriteString(fmt.Sprintf("  ● %-8s %s\n", tool, line))
	}
	m.info(strings.TrimRight(sb.String(), "\n"))
	return nil
}

func cmdStats(m *Model, _ string) tea.Cmd {
	dir := m.engagement()
	if dir == "" {
		m.info(fmt.Sprintf("session: %s tokens, no engagement open", fmtTokens(m.sess.Total.TotalTokens)))
		return nil
	}
	st, err := sec.OpenStore(sec.FindingsPathFor(dir))
	if err != nil {
		m.fail("reading the findings: " + err.Error())
		return nil
	}
	fs, _ := st.All()
	confirmed := 0
	for _, f := range fs {
		if f.Confidence == sec.ConfidenceConfirmed {
			confirmed++
		}
	}
	line := fmt.Sprintf("session %s tokens · %s, %d confirmed", fmtTokens(m.sess.Total.TotalTokens), plural(len(fs), "finding", "findings"), confirmed)
	if confirmed > 0 {
		line += fmt.Sprintf(" · %s tokens per confirmed finding", fmtTokens(m.sess.Total.TotalTokens/confirmed))
	}
	m.info(line)
	return nil
}

func cmdTheme(m *Model, arg string) tea.Cmd {
	name := strings.TrimSpace(arg)
	if name == "" {
		m.info("theme: " + themeName + "\navailable: " + strings.Join(ThemeNames, ", "))
		return nil
	}
	if _, ok := Themes[name]; !ok {
		m.fail("no theme by that name. available: " + strings.Join(ThemeNames, ", "))
		return nil
	}
	applyTheme(name)
	m.rebuildInputStyles()
	if m.cfg != nil {
		m.cfg.Theme = name
	}
	m.info("theme: " + name)
	return nil
}

func cmdCompact(m *Model, _ string) tea.Cmd {
	// Keep the last few turns and drop the rest of the scrollback: the same
	// thing a long engagement needs, without touching the session history the
	// model still holds.
	keep := 12
	if len(m.blocks) <= keep {
		m.info("nothing to compact")
		return nil
	}
	dropped := len(m.blocks) - keep
	m.blocks = m.blocks[len(m.blocks)-keep:]
	m.info(fmt.Sprintf("compacted: %s dropped, %d kept", plural(keep, "block", "blocks"), dropped))
	return nil
}

func cmdPause(m *Model, _ string) tea.Cmd {
	if m.cancel != nil {
		m.cancel()
	}
	m.busy = false
	m.setStatus("paused")
	m.info("the plan was stopped")
	return nil
}

func cmdConnect(m *Model, _ string) tea.Cmd {
	m.mode = modeConnect
	m.connect.loading = true
	return m.probeCmd()
}

func cmdClear(m *Model, _ string) tea.Cmd {
	m.blocks = nil
	m.cur = nil
	m.sess.Reset()
	return nil
}

func cmdQuit(m *Model, _ string) tea.Cmd {
	m.quitting = true
	return tea.Quit
}

// sortedCommandNames is for the tests and for /help: the registry in a stable
// order, so a failure names the same list every time.
func sortedCommandNames(m *Model) []string {
	var out []string
	for _, c := range enabledCommands(m) {
		out = append(out, c.Name)
	}
	sort.Strings(out)
	return out
}

// plural writes "1 block" / "3 blocks" for the palette's own messages.
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// nowFunc is the clock the commands read, so a test can pin it.
var nowFunc = func() time.Time { return time.Now() }

func cmdModel(m *Model, _ string) tea.Cmd {
	var sb strings.Builder
	for _, t := range []string{config.TaskSmallEdit, config.TaskLongReasoning, config.TaskToolHeavy, config.TaskChat} {
		sb.WriteString(t + ": " + strings.Join(m.cfg.Chain(t), " → ") + "\n")
	}
	m.info(strings.TrimRight(sb.String(), "\n"))
	return nil
}

func cmdCost(m *Model, _ string) tea.Cmd {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("session total %s tokens\n", fmtTokens(m.sess.Total.TotalTokens)))
	for ref, u := range m.pool.Usage() {
		sb.WriteString(fmt.Sprintf("%s  %s tokens\n", ref, fmtTokens(u.TotalTokens)))
	}
	m.info(strings.TrimRight(sb.String(), "\n"))
	return nil
}

func cmdUndo(m *Model, _ string) tea.Cmd {
	if m.sess.Checkpoints == nil {
		m.fail("checkpoints are off for this session, nothing to undo")
		return nil
	}
	turn, err := m.sess.Checkpoints.LastTurn()
	if err != nil || turn == 0 {
		m.info("nothing to undo yet")
		return nil
	}
	touched, err := m.sess.Checkpoints.UndoTurn(turn)
	if err != nil {
		m.fail("undo failed: " + err.Error())
		return nil
	}
	if len(touched) == 0 {
		m.info(fmt.Sprintf("turn %d changed nothing on disk", turn))
		return nil
	}
	var names []string
	for _, path := range touched {
		names = append(names, filepath.Base(path))
	}
	m.info(fmt.Sprintf("undid turn %d: restored %s", turn, strings.Join(names, ", ")))
	return nil
}

func cmdDiff(m *Model, _ string) tea.Cmd {
	if m.sess.Checkpoints == nil {
		m.fail("checkpoints are off for this session, nothing to show")
		return nil
	}
	turn, err := m.sess.Checkpoints.LastTurn()
	if err != nil || turn == 0 {
		m.info("no changes recorded yet")
		return nil
	}
	changes, err := m.sess.Checkpoints.TurnChanges(turn)
	if err != nil {
		m.fail("diff failed: " + err.Error())
		return nil
	}
	if len(changes) == 0 {
		m.info(fmt.Sprintf("turn %d changed nothing on disk", turn))
		return nil
	}
	var sb strings.Builder
	for _, c := range changes {
		r := diff.Unified(relTo(m.root, c.Path), c.Before, c.After, 3)
		sb.WriteString(r.Text())
		if !strings.HasSuffix(r.Text(), "\n") {
			sb.WriteString("\n")
		}
	}
	m.blocks = append(m.blocks, &block{kind: bDiff, name: fmt.Sprintf("turn %d", turn),
		arg: fmt.Sprintf("%d file(s)", len(changes)), text: strings.TrimRight(sb.String(), "\n"), status: "ok"})
	return nil
}
