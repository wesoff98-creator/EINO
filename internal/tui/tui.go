package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/wesoff98-creator/eino/internal/agent"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
)

const (
	modeChat = iota
	modeConnect
)

type eventMsg agent.Event

type probeMsg struct {
	probes []gateway.Probe
}

type tickMsg time.Time

// Model is the whole TUI.
type Model struct {
	cfg     *config.Config
	pool    *gateway.Pool
	sess    *agent.Session
	root    string
	version string

	width, height int
	blocks        []*block
	input         textarea.Model
	spin          spinner.Model

	busy bool
	// splash is the startup screen: the session has not started until the
	// operator presses a key.
	splash  bool
	ctx     context.Context
	cancel  context.CancelFunc
	events  chan agent.Event
	pending *block
	cur     *block
	armed   bool

	model    string
	provider string
	tokens   int
	probes   []gateway.Probe

	mode     int
	connect  *connectModel
	status   string
	statusAt time.Time
	started  time.Time

	// The command palette: open, what has been typed into it, and which entry
	// the arrow keys are on.
	palOpen   bool
	palQuery  string
	palCursor int

	heat       float64
	thinkStart time.Time
	// thinkTokens counts what the model has said out loud this call, and
	// heatChanges counts how many times the ramp has moved the accent. The
	// second one exists so the test can count the repaints instead of watching
	// them.
	thinkTokens int
	heatChanges int
	nowFn       func() time.Time
	snapFrom    lipgloss.Color
	snapStart   time.Time
	quitting    bool
}

// New builds the chat TUI.
func New(cfg *config.Config, pool *gateway.Pool, sess *agent.Session, root, version string) *Model {
	// The theme is applied before anything is built, because every style below
	// reads the palette: a theme set after the model exists would draw one frame
	// in the wrong colours.
	if cfg != nil && strings.TrimSpace(cfg.Theme) != "" {
		applyTheme(strings.TrimSpace(cfg.Theme))
	}
	ta := textarea.New()
	ta.Placeholder = `Ask anything…  "fix the retry test"`
	// One arrow everywhere: the input, the palette's selected row and the
	// selected task line all use the same heavy chevron, and the input keeps
	// it whether or not there is anything typed, so the line always shows where
	// typing goes.
	ta.Prompt = gChevron + " "
	ta.CharLimit = 8000
	ta.ShowLineNumbers = false
	ta.EndOfBufferCharacter = ' '
	ta.SetWidth(90)
	ta.SetHeight(1)
	ta.Focus()

	sp := spinner.New()
	sp.Spinner = spinner.Spinner{Frames: []string{"◐", "◓", "◑", "◒"}, FPS: time.Second / 8}
	sp.Style = lipgloss.NewStyle().Foreground(cAmber)

	m := &Model{
		cfg:     cfg,
		pool:    pool,
		sess:    sess,
		root:    root,
		version: version,
		input:   ta,
		spin:    sp,
		events:  sess.Events,
		width:   100,
		height:  30,
	}
	m.rebuildInputStyles()
	m.connect = newConnect(cfg, pool)
	// A resumed session comes back on screen, not just in memory: the user
	// should see the conversation he left, and the tool calls are part of it.
	// Transcript() leaves out the system prompt and the agent's own nudges, so
	// the replay never shows his own assistant's instructions as his words.
	for _, msg := range sess.Transcript() {
		switch msg.Role {
		case "user":
			m.blocks = append(m.blocks, &block{kind: bUser, text: msg.Content})
		case "assistant":
			if strings.TrimSpace(msg.Content) != "" {
				m.blocks = append(m.blocks, &block{kind: bAssistant, text: msg.Content, model: m.sess.Task})
			}
		}
	}
	accentOverride = os.Getenv("EINO_ACCENT")
	if pv := os.Getenv("EINO_PROVIDER"); pv != "" {
		m.provider = pv
	}
	// The welcome card belongs to an empty session. Resuming one shows the
	// conversation instead, not a greeting on top of it.
	if len(m.blocks) == 0 {
		m.blocks = append(m.blocks, m.welcomeBlock())
		// A fresh session opens on the splash; a resumed one opens on its work.
		m.splash = true
	}
	return m
}

// reloadPool rebuilds the provider pool from the config and hands it to every
// part of the app that holds one. The running conversation keeps its own copy:
// without this a provider added in /connect shows up on screen but the agent
// still answers "unknown provider" until the app is restarted.
func (m *Model) reloadPool() {
	m.pool = gateway.NewPool(m.cfg)
	m.connect.cfg, m.connect.pool = m.cfg, m.pool
	m.sess.Cfg, m.sess.Pool = m.cfg, m.pool
}

// adoptProvider keeps a provider that passed its test: it gives it a real
// model id, puts it in the routing, then writes the config. A provider that is
// saved but routed nowhere is the bug this exists to prevent: the person adds
// one, sees it connected, and every task still goes to the two dead local
// services underneath it.
func (m *Model) adoptProvider(p config.Provider, pr gateway.Probe) (string, error) {
	if p.Model == "" || p.Model == "auto" {
		// The probe listed what the provider serves; use the first real id
		// rather than saving the literal word "auto" and failing later.
		if len(pr.Models) > 0 {
			p.Model = pr.Models[0]
		}
	}
	ref := p.Name + "/" + p.Model
	m.cfg.AddProvider(p)
	if m.othersUsable(p.Name) {
		// Something else already answers: the new provider joins the end of
		// each chain as a fallback instead of taking over.
		m.cfg.RouteTo(ref)
	} else {
		// Nothing else is up. The routes pointed at providers that cannot
		// answer, so point every task at the one that just proved it can.
		for _, task := range []string{config.TaskSmallEdit, config.TaskLongReasoning, config.TaskToolHeavy, config.TaskChat} {
			m.cfg.Routes[task] = []string{ref}
		}
	}
	return ref, config.Save(m.cfg)
}

// othersUsable reports whether any provider other than except answered its
// probe, so the caller knows whether the new one is a fallback or the route.
func (m *Model) othersUsable(except string) bool {
	for _, pr := range m.connect.probes {
		if pr.Name == except || !pr.OK || pr.AuthErr != "" {
			continue
		}
		return true
	}
	return false
}

// welcomeBlock is the card that stays at the top of a fresh session.
func (m *Model) welcomeBlock() *block {
	providers := 0
	for _, p := range m.probes {
		if p.OK {
			providers++
		}
	}
	lines := []string{
		"Welcome to EINO. Type a task.",
		m.root,
		fmt.Sprintf("%d providers connected", providers),
	}
	if chain := m.cfg.Chain(config.TaskChat); len(chain) > 1 {
		lines = append(lines, "route  "+chain[0]+" "+gArrow+" "+chain[1])
	} else if len(chain) == 1 {
		lines = append(lines, "route  "+chain[0])
	}
	lines = append(lines, "tip  /connect adds providers, /help for keys")
	return &block{kind: bWelcome, text: strings.Join(lines, "\n"), arg: m.version}
}

// WithConnectMode starts on the provider screen.
func (m *Model) WithConnectMode() *Model {
	m.mode = modeConnect
	m.connect.loading = true
	return m
}

// Init starts the program.
func (m *Model) Init() tea.Cmd {
	return tea.Batch(textarea.Blink, m.probeCmd())
}

func (m *Model) probeCmd() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		return probeMsg{probes: m.pool.ProbeAll(ctx)}
	}
}

func (m *Model) waitEvent() tea.Cmd {
	ch := m.events
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return nil
		}
		return eventMsg(ev)
	}
}

// Update handles messages.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.input.SetWidth(max(20, msg.Width-6))
		m.connect.resize(msg.Width, msg.Height)
		m.invalidate()
		return m, nil

	case addTestMsg:
		m.connect.testing = false
		if !msg.probe.OK {
			m.connect.testNote = "dropped, test failed: " + msg.probe.Err
			return m, nil
		}
		ref, err := m.adoptProvider(msg.prov, msg.probe)
		if err != nil {
			m.connect.testNote = "tested ok but could not save: " + err.Error()
			return m, nil
		}
		m.reloadPool()
		m.connect.adding = false
		m.connect.note = "added " + msg.prov.Name + " · route " + ref
		return m, m.probeCmd()
	case probeMsg:
		m.probes = msg.probes
		m.connect.probes = msg.probes
		m.connect.loading = false
		if len(m.blocks) > 0 && m.blocks[0].kind == bWelcome {
			m.blocks[0] = m.welcomeBlock()
		}
		return m, nil

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		if m.busy {
			m.invalidate()
			return m, tea.Batch(cmd, m.tick())
		}
		return m, nil

	case tickMsg:
		if m.busy {
			if m.status == "thinking" && m.snapStart.IsZero() {
				h := quantizeHeat(m.heatTarget())
				if m.approvalOpen() && h > heatApprovalCap {
					// Exactly amber, not amber-ish: the cap is a station, not a
					// value the ramp wanders near.
					h = heatApprovalCap
				}
				if h != m.heat {
					m.heat = h
					m.heatChanges++
				}
			} else if !m.snapStart.IsZero() && time.Since(m.snapStart) >= snapSpan {
				m.snapStart = time.Time{}
				m.heat = 0
			}
			m.invalidate()
			return m, m.tick()
		}
		if !m.snapStart.IsZero() {
			if time.Since(m.snapStart) >= snapSpan {
				m.snapStart = time.Time{}
				m.heat = 0
			}
			m.invalidate()
			return m, m.tick()
		}
		return m, nil

	case eventMsg:
		return m, m.handleEvent(agent.Event(msg))

	case tea.KeyMsg:
		if m.splash {
			// The splash is a door, not a screen: any key opens it, and the
			// one key it names is the one that is easiest to find.
			m.splash = false
			m.invalidate()
			return m, nil
		}
		if m.mode == modeConnect {
			return m.updateConnect(msg)
		}
		return m.updateChat(msg)
	}
	return m, nil
}

func (m *Model) tick() tea.Cmd {
	// Once a second while a turn runs: the ramp is quantised to 24 steps, so a
	// finer tick would only recompute a value that cannot change. The walk home
	// is the one place that needs a frame short enough to look continuous.
	d := 140 * time.Millisecond
	if !m.snapStart.IsZero() {
		d = 50 * time.Millisecond
	} else if m.busy {
		d = time.Second
	}
	return tea.Tick(d, func(t time.Time) tea.Msg { return tickMsg(t) })
}

// clock is the wall clock, unless a test pinned one.
func (m *Model) clock() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

// heatTarget is the heat the turn has earned, capped at amber while an approval
// screen is open.
func (m *Model) heatTarget() float64 {
	return heatValue(m.clock().Sub(m.thinkStart), m.thinkTokens)
}

// approvalOpen is true while the operator has a question to answer.
func (m *Model) approvalOpen() bool {
	return m.pending != nil && m.pending.decided == ""
}

// thinkingLabel is the status word with its numbers. The plan asks for both: a
// word alone says nothing about whether the wait is a second or a minute. When
// the provider hides its reasoning there are no tokens to count, so after
// fifteen seconds the label stops claiming to measure thinking and says it is
// waiting.
func (m *Model) thinkingLabel() string {
	secs := int(m.clock().Sub(m.thinkStart).Seconds())
	if secs < 0 {
		secs = 0
	}
	if m.thinkTokens == 0 && secs >= 15 {
		return fmt.Sprintf("waiting on the model · %ds", secs)
	}
	if m.thinkTokens > 0 {
		return fmt.Sprintf("thinking · %ds · %d tok", secs, m.thinkTokens)
	}
	return fmt.Sprintf("thinking · %ds", secs)
}

// roughTokens is a cheap estimate of what a delta cost: four characters to the
// token, rounded up. The number is for the indicator, not for the invoice.
func roughTokens(s string) int {
	n := len([]rune(s))
	if n == 0 {
		return 0
	}
	return (n + 3) / 4
}

// accentColor is the provider accent at rest, the heat colour while the model
// is thinking, and an eased walk home once the first token lands.
func (m *Model) accentColor() lipgloss.Color {
	if accentOverride != "" {
		return lipgloss.Color(accentOverride)
	}
	base := accentFor(m.provider)
	if m.snapStart.IsZero() {
		return heatColor(base, m.heat)
	}
	t := float64(time.Since(m.snapStart)) / float64(snapSpan)
	return snapBack(m.snapFrom, base, t)
}

// startSnap freezes the colour the ramp reached and begins the walk back.
func (m *Model) startSnap() {
	if !m.snapStart.IsZero() || m.heat <= 0 {
		return
	}
	m.snapFrom = m.accentColor()
	m.snapStart = time.Now()
}

func (m *Model) invalidate() {
	for _, b := range m.blocks {
		b.cache = nil
	}
}

func (m *Model) setStatus(s string) {
	m.status = s
	m.statusAt = time.Now()
	if s == "thinking" {
		// Each model call gets its own ramp: the heat starts at the provider
		// accent again instead of staying hot from the previous call.
		m.thinkStart = m.clock()
		m.heat = 0
		m.thinkTokens = 0
		m.snapStart = time.Time{}
	}
}

func (m *Model) updateChat(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	// The palette takes the keys while it is open: it is a list being filtered,
	// not a prompt being typed into.
	if m.palOpen {
		return m.updatePalette(msg)
	}
	// "/" on an empty prompt opens the palette. This has to live here, in the
	// path that runs while the palette is closed: putting it inside
	// updatePalette made the only way to open the palette a palette already
	// being open, which is how a palette shipped that nobody could reach.
	if msg.Type == tea.KeyRunes && string(msg.Runes) == "/" && m.input.Value() == "" {
		m.openPalette()
		return m, nil
	}

	if m.pending != nil && m.pending.decided == "" {
		switch key {
		case "a", "y":
			return m, m.decide(true)
		case "r", "n":
			return m, m.decide(false)
		case "c":
			if m.pending.choices {
				return m, m.decideChoice("all")
			}
		case "e":
			return m, m.editPending()
		}
	}

	switch key {
	case "ctrl+c":
		if m.busy && m.cancel != nil {
			m.cancel()
			m.setStatus("cancelling…")
			return m, nil
		}
		m.quitting = true
		return m, tea.Quit
	case "esc":
		if m.busy && m.cancel != nil {
			m.cancel()
			m.setStatus("cancelling…")
		}
		return m, nil
	case "enter":
		if m.busy {
			return m, nil
		}
		text := strings.TrimSpace(m.input.Value())
		if text == "" {
			return m, nil
		}
		m.input.Reset()
		m.input.SetHeight(1)
		return m, m.submit(text)
	case "alt+enter", "ctrl+j":
		m.input.InsertString("\n")
		return m, nil
	case "ctrl+o":
		// The line the block hid says how to get it back, so the key has to do
		// something: the newest block that was trimmed opens, and the next press
		// closes it again.
		if m.expandLast() {
			m.invalidate()
		}
		return m, nil
	case "ctrl+l":
		m.blocks = nil
		m.cur = nil
		return m, nil
	}

	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

// expandLast opens the newest tool block that was trimmed, or closes it if it is
// already open. It reports whether anything changed.
func (m *Model) expandLast() bool {
	for i := len(m.blocks) - 1; i >= 0; i-- {
		b := m.blocks[i]
		if b.kind != bTool {
			continue
		}
		b.expanded = !b.expanded
		return true
	}
	return false
}

// decideChoice answers a security step question with "this step" or "the rest".
func (m *Model) decideChoice(choice string) tea.Cmd {
	b := m.pending
	if b == nil {
		return nil
	}
	m.sess.RespondChoice(b.approvalID, choice)
	b.decided = "applied"
	b.status = "running"
	b.started = time.Now()
	if b.diff == nil {
		b.kind = bTool
	}
	b.cache = nil
	m.pending = nil
	return nil
}

func (m *Model) decide(ok bool) tea.Cmd {
	b := m.pending
	if b == nil {
		return nil
	}
	m.sess.Respond(b.approvalID, ok)
	if ok {
		b.decided = "applied"
		b.status = "running"
		b.started = time.Now()
		if b.diff == nil {
			b.kind = bTool
		}
	} else {
		b.decided = "rejected"
		b.status = "rejected"
	}
	b.cache = nil
	m.pending = nil
	return nil
}

func (m *Model) editPending() tea.Cmd {
	b := m.pending
	if b == nil || b.arg == "" {
		return nil
	}
	editor := os.Getenv("EDITOR")
	if editor == "" {
		return nil
	}
	path := filepath.Join(m.root, b.arg)
	c := strings.Fields(editor)
	return tea.ExecProcess(exec.Command(c[0], append(c[1:], path)...), func(err error) tea.Msg {
		return nil
	})
}

func (m *Model) submit(text string) tea.Cmd {
	if strings.HasPrefix(text, "/") {
		return m.command(text)
	}
	m.blocks = append(m.blocks, &block{kind: bUser, text: text})
	m.cur = nil
	m.busy = true
	m.started = time.Now()
	m.heat = 0
	m.heatChanges = 0
	m.thinkTokens = 0
	m.snapFrom = ""
	m.snapStart = time.Time{}
	m.setStatus("thinking")
	ctx, cancel := context.WithCancel(context.Background())
	m.ctx, m.cancel = ctx, cancel
	sess := m.sess
	go sess.Run(ctx, text)
	return tea.Batch(m.spin.Tick, m.tick(), m.waitEvent())
}

func (m *Model) command(text string) tea.Cmd {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return nil
	}
	name := fields[0]
	arg := strings.TrimSpace(strings.TrimPrefix(text, name))
	c := lookupCommand(m, name)
	if c == nil {
		m.blocks = append(m.blocks, &block{kind: bError, text: "unknown command " + name + " — press / for the list"})
		return nil
	}
	return c.Run(m, arg)
}

// updatePalette is the palette's own key handling: filter as you type, arrows to
// move, tab to complete, enter to run, esc to close.
func (m *Model) updatePalette(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.palOpen = false
		m.palQuery = ""
		m.palCursor = 0
		return m, nil
	case "enter":
		matches := filterCommands(m, m.palQuery)
		if len(matches) == 0 {
			return m, nil
		}
		if m.palCursor >= len(matches) {
			m.palCursor = len(matches) - 1
		}
		c := matches[m.palCursor]
		m.palOpen = false
		m.palQuery = ""
		m.palCursor = 0
		m.input.SetValue("")
		return m, c.Run(m, "")
	case "tab":
		m.palQuery = completeCommand(m, m.palQuery)
		m.palCursor = 0
		return m, nil
	case "up":
		if m.palCursor > 0 {
			m.palCursor--
		}
		return m, nil
	case "down":
		if n := len(filterCommands(m, m.palQuery)); m.palCursor < n-1 {
			m.palCursor++
		}
		return m, nil
	case "backspace":
		if m.palQuery != "" {
			r := []rune(m.palQuery)
			m.palQuery = string(r[:len(r)-1])
			m.palCursor = 0
		}
		return m, nil
	}
	if msg.Type == tea.KeyRunes {
		m.palQuery += string(msg.Runes)
		m.palCursor = 0
	}
	return m, nil
}

// openPalette is what "/" does on an empty prompt.
func (m *Model) openPalette() {
	m.palOpen = true
	m.palQuery = ""
	m.palCursor = 0
}

// paletteFrame draws the palette at a given width: the entries, the count, and
// the keys. At 52 columns each entry is two lines, name and hint above the
// description, because one line cannot hold both.
func paletteFrame(m *Model, width int) string {
	head, entries, foot, _ := paletteLines(m, width)
	var lines []string
	lines = append(lines, head)
	for _, e := range entries {
		lines = append(lines, e...)
	}
	lines = append(lines, foot...)
	return strings.Join(lines, "\n")
}

// paletteFrameWindow draws the same palette inside at most rows rows, on its own
// surface: a rule above and below, the count, the entries, the legend. A full
// palette is thirty lines on a narrow terminal, so the list is a window, and a
// window says so: the rows that did not fit are counted above and below instead
// of quietly disappearing, because a filtered list of fourteen that looks like a
// list of eight is a lie about the list.
func paletteFrameWindow(m *Model, width, rows int) string {
	head, entries, foot, cursor := paletteLines(m, width)
	rule := sFaint.Render(strings.Repeat("─", width))
	total := len(entries)
	// avail counts lines, not entries: at 52 columns an entry is two lines, and
	// budgeting entries against lines is how the window failed to window.
	avail := rows - 4 - len(foot) // the top rule, the count row, the bottom rule, the legend
	if avail < 1 {
		avail = 1
	}
	cost := func(first, last int) int {
		c := 0
		for i := first; i < last; i++ {
			c += len(entries[i])
		}
		if first > 0 {
			c++
		}
		if last < total {
			c++
		}
		return c
	}
	// Grow the window out from the cursor, downward first, until the next entry
	// no longer fits. The cursor's entry is always on screen.
	first, last := cursor, cursor+1
	for {
		grew := false
		if last < total && cost(first, last+1) <= avail {
			last++
			grew = true
		}
		if first > 0 && cost(first-1, last) <= avail {
			first--
			grew = true
		}
		if !grew {
			break
		}
	}
	// A rule above the block as well as below it: without it the count row sits
	// flush against the status line and the menu reads as more of the same.
	lines := []string{rule, head}
	if first > 0 {
		lines = append(lines, sFaint.Render(fmt.Sprintf("   ↑ %d more above", first)))
	}
	for i := first; i < last; i++ {
		lines = append(lines, entries[i]...)
	}
	if last < total {
		lines = append(lines, sFaint.Render(fmt.Sprintf("   ↓ %d more below", total-last)))
	}
	lines = append(lines, rule)
	lines = append(lines, foot...)
	return strings.Join(lines, "\n")
}

// paletteLegend is the key legend written to fit width columns. The full legend
// is used when it fits and a shorter one written for narrow terminals when it
// does not: a legend cut mid-word is the layout failing to fit, not a shorter
// way of saying close.
func paletteLegend(width int) string {
	for _, l := range []string{
		"up/down move · tab complete · enter run · esc close",
		"up/down · tab · enter · esc",
		"↑↓ · tab · ⏎ · esc",
	} {
		if lipgloss.Width(l) <= width {
			return l
		}
	}
	return "↑↓ esc"
}

// paletteLines returns the palette as parts: the count header, one slice of
// lines per entry, the footer, and the index of the cursor's entry.
func paletteLines(m *Model, width int) (string, [][]string, []string, int) {
	if width < 20 {
		width = 20
	}
	matches := filterCommands(m, m.palQuery)
	if m.palCursor >= len(matches) {
		m.palCursor = len(matches) - 1
	}
	if m.palCursor < 0 {
		m.palCursor = 0
	}
	title := "/ commands"
	if m.palQuery != "" {
		title = "/" + m.palQuery
	}
	if lipgloss.Width(title) > width-14 {
		title = truncate(title, width-14)
	}
	head := sDim.Render(fmt.Sprintf("%-*s %d of %d", width-14, title, len(matches), len(enabledCommands(m))))
	var entries [][]string
	for i, c := range matches {
		entries = append(entries, paletteEntry(c, width, i == m.palCursor))
	}
	var foot []string
	if len(matches) == 0 {
		foot = append(foot, sFaint.Render("   no command by that name"))
	}
	foot = append(foot, sFaint.Render(paletteLegend(width)))
	return head, entries, foot, m.palCursor
}

// rebuildInputStyles repaints the input from the palette in force. A theme
// switch that leaves the input on the old colours looks like a bug in the
// theme, not a feature.
func (m *Model) rebuildInputStyles() {
	ta := &m.input
	// Accent block cursor: the default reverse-video block reads as a rendering
	// glitch against a dark theme.
	ta.Cursor.Style = lipgloss.NewStyle().Foreground(cBg).Background(accentCur)
	ta.FocusedStyle.Base = lipgloss.NewStyle()
	ta.FocusedStyle.CursorLine = lipgloss.NewStyle()
	ta.FocusedStyle.Prompt = lipgloss.NewStyle().Foreground(accentCur).Bold(true)
	ta.FocusedStyle.Text = lipgloss.NewStyle().Foreground(cText)
	ta.FocusedStyle.Placeholder = lipgloss.NewStyle().Foreground(cFaint)
	ta.BlurredStyle = ta.FocusedStyle
}

// finishCur closes the assistant block that is currently streaming.
func (m *Model) finishCur() {
	if m.cur != nil {
		m.cur.streaming = false
		m.cur.cache = nil
		m.cur = nil
	}
}

func (m *Model) handleEvent(ev agent.Event) tea.Cmd {
	// The heat reads tokens as well as time, so what the model says out loud is
	// counted where it arrives. A provider that hides its reasoning sends none,
	// and the ramp then runs on the clock alone, which is the honest reading.
	switch ev.Kind {
	case agent.KindText, agent.KindToolDelta:
		if m.busy {
			m.thinkTokens += roughTokens(ev.Text)
		}
	}
	switch ev.Kind {
	case agent.KindText:
		if m.cur == nil {
			m.startSnap()
			m.cur = &block{kind: bAssistant, streaming: true}
			m.blocks = append(m.blocks, m.cur)
		}
		m.cur.text += ev.Text
		m.cur.cache = nil
		if m.status == "" {
			m.setStatus("writing")
		}
		return m.waitEvent()

	case agent.KindStatus:
		m.blocks = append(m.blocks, &block{kind: bStatus, text: ev.Text})
		return m.waitEvent()

	case agent.KindRestart:
		// The reply is streaming from the top again after a backoff: drop the
		// half-answer instead of printing the whole paragraph twice.
		if m.cur != nil {
			m.cur.text = ""
			m.cur.cache = nil
		}
		return m.waitEvent()

	case agent.KindToolStart:
		m.finishCur()
		// The approval block was the question. Once the tool starts, that
		// question is answered and the block would otherwise sit there
		// spinning with no result for the rest of the session, which reads as
		// a step that ran and produced nothing. A diff block is kept: the diff
		// is still worth seeing after it was applied.
		m.dropQuestion(ev.ID)
		m.blocks = append(m.blocks, &block{
			kind: bTool, id: ev.ID, name: ev.Name, arg: ev.Arg, status: "running", started: time.Now(),
		})
		m.setStatus(ev.Name + "  " + ev.Arg)
		return m.waitEvent()

	case agent.KindToolDelta:
		if b := m.byID(ev.ID); b != nil {
			b.output += ev.Text
			b.cache = nil
		}
		return m.waitEvent()

	case agent.KindToolEnd:
		if b := m.byID(ev.ID); b != nil {
			b.status = ev.Status
			if ev.Output != "" {
				b.output = ev.Output
			}
			b.elapsed = ev.Elapsed
			if b.diff == nil && b.decided == "applied" {
				b.kind = bTool
			}
			b.cache = nil
		}
		m.setStatus("")
		return m.waitEvent()

	case agent.KindApproval:
		m.finishCur()
		b := m.byID(ev.ID)
		if b == nil {
			b = &block{kind: bDiff, id: ev.ID, name: ev.Name}
			m.blocks = append(m.blocks, b)
		}
		b.kind = bDiff
		b.diff = ev.Approval.Diff
		b.text = ev.Approval.Body
		b.approvalID = ev.ID
		b.choices = ev.Approval.Choices
		b.status = "waiting"
		if ev.Approval.Path != "" {
			b.arg = ev.Approval.Path
		} else {
			b.arg = ev.Approval.Title
		}
		b.cache = nil
		m.pending = b
		m.setStatus("waiting for your approval")
		return m.waitEvent()

	case agent.KindRoute:
		m.finishCur()
		if ev.Route.Type == "plan" {
			// The accent follows the provider the turn is about to use, so the
			// thinking ramp starts from that provider's colour rather than the
			// neutral one.
			if len(ev.Route.Chain) > 0 {
				if kind := config.SplitRefString(ev.Route.Chain[0]); kind != "" {
					m.provider = kind
				}
			}
			m.blocks = append(m.blocks, &block{
				kind: bInfo,
				text: fmt.Sprintf("route %s · %s · %s", ev.Route.Task, ev.Route.Reason, strings.Join(ev.Route.Chain, " → ")),
			})
		} else {
			m.blocks = append(m.blocks, &block{
				kind: bNotice, from: ev.Route.From, to: ev.Route.To,
				reason: ev.Route.Reason, carried: ev.Route.Carried, partial: ev.Route.Partial,
			})
		}
		return m.waitEvent()

	case agent.KindTodo:
		// One block that is rewritten in place: the plan is a live checklist,
		// not a log of every version of it.
		var target *block
		for i := len(m.blocks) - 1; i >= 0; i-- {
			if m.blocks[i].kind == bTodo {
				target = m.blocks[i]
				break
			}
		}
		if target == nil {
			m.finishCur()
			target = &block{kind: bTodo}
			m.blocks = append(m.blocks, target)
		}
		target.todos = ev.Todos
		target.cache = nil
		return m.waitEvent()

	case agent.KindInfo:
		if ev.Model != "" {
			m.model = ev.Model
			if ev.Arg != "" {
				m.provider = config.SplitRefString(ev.Arg)
			}
			return m.waitEvent()
		}
		if ev.Text != "" {
			m.finishCur()
			m.blocks = append(m.blocks, &block{kind: bInfo, text: ev.Text})
		}
		return m.waitEvent()

	case agent.KindError:
		m.finishCur()
		m.blocks = append(m.blocks, &block{kind: bError, text: ev.Text})
		m.busy = false
		m.setStatus("")
		return nil

	case agent.KindDone:
		if m.cur != nil && ev.Model != "" {
			m.cur.model = ev.Model
		}
		m.finishCur()
		m.busy = false
		m.setStatus("")
		m.tokens = m.sess.Total.TotalTokens
		m.pending = nil
		took := time.Since(m.started).Seconds()
		m.blocks = append(m.blocks, &block{
			kind: bInfo,
			text: fmt.Sprintf("done in %s · %s tokens · %d messages", fmtDur(took), fmtTokens(m.sess.Total.TotalTokens), len(m.sess.Msgs)),
		})
		return nil
	}
	return m.waitEvent()
}

// dropQuestion removes the answered approval blocks for one tool call, leaving
// the tool's own block as the only record of it.
func (m *Model) dropQuestion(id string) {
	if id == "" {
		return
	}
	kept := m.blocks[:0]
	for _, b := range m.blocks {
		if b.id == id && b.diff == nil && b.output == "" {
			continue
		}
		kept = append(kept, b)
	}
	m.blocks = kept
}

func (m *Model) byID(id string) *block {
	for i := len(m.blocks) - 1; i >= 0; i-- {
		if m.blocks[i].id == id && (m.blocks[i].kind == bTool || m.blocks[i].kind == bDiff) {
			return m.blocks[i]
		}
	}
	return nil
}

// View renders the screen.
func (m *Model) View() string {
	if m.quitting {
		return ""
	}
	if m.mode == modeConnect {
		return m.connect.View()
	}
	if m.splash {
		return m.splashView(m.width, m.height)
	}
	setAccent(m.accentColor())
	m.input.Cursor.Style = lipgloss.NewStyle().Foreground(cBg).Background(accentCur)
	w, h := m.width, m.height
	if w < 30 {
		w = 30
	}
	if h < 12 {
		h = 12
	}

	head := m.header(w)
	rule := sFaint.Render(strings.Repeat("─", w-1))
	// Always one status row: a frame that changes height leaves a stale line
	// behind on some terminals.
	statusLines := []string{m.statusView(w)}
	inputBox := m.inputView(w)
	// The palette sits above the input, in place of nothing else: the transcript
	// keeps its rows so the operator can still read what the command is about.
	if m.palOpen {
		// The block keeps its own order: prepending line by line would print the
		// palette upside down, which is exactly what it did. It is also windowed
		// to the rows the frame can spare.
		// The rows the frame can actually spare: the header and its rule, the
		// status row, the input box, the hint, the spare bottom row, and the
		// transcript's floor. Anything larger is a frame taller than the screen,
		// which is how the palette came to be drawn off the top of a 24-row
		// terminal in the first place.
		room := h - 8 - len(statusLines) - len(inputBox)
		if room < 4 {
			room = 4
		}
		pal := strings.Split(paletteFrameWindow(m, w-2, room), "\n")
		for i, line := range pal {
			pal[i] = sDim.Render(" " + truncate(line, w-2))
		}
		inputBox = append(pal, inputBox...)
	}
	hint := m.hintView(w)

	// One spare row at the bottom: a view that fills the screen exactly makes
	// some terminals scroll by a line, which would eat the header.
	used := 2 + len(statusLines) + len(inputBox) + 1
	th := h - used - 1
	floor := 3
	if m.palOpen {
		// The palette is the thing being read; the transcript keeps one row so
		// the frame still says what the command is about.
		floor = 1
	}
	if th < floor {
		th = floor
	}
	transcript := m.transcript(w, th)

	lines := []string{head, rule}
	lines = append(lines, transcript...)
	lines = append(lines, statusLines...)
	lines = append(lines, inputBox...)
	lines = append(lines, hint)

	// Nothing may reach the last column. A line that fills the width exactly
	// leaves the terminal in wrap-pending, and the next line then shifts down
	// and pushes the input box off the screen at 52 columns.
	for i, l := range lines {
		if lipgloss.Width(l) > w-1 {
			lines[i] = truncate(l, w-1)
		}
	}
	// Fill every row of the screen, ending on a blank one. Leaving the last row
	// unwritten lets whatever was there before show through,
	// and an empty final line cannot leave the terminal in wrap-pending.
	if len(lines) > h {
		lines = lines[:h]
	}
	for len(lines) < h {
		lines = append(lines, "")
	}
	lines[len(lines)-1] = ""
	return strings.Join(lines, "\n")
}

func (m *Model) header(w int) string {
	left := " " + sTitle.Render(gSpark+" EINO") + sFaint.Render(" "+m.version) +
		sFaint.Render("  ·  ") + sDim.Render(prettyPath(m.root))

	rightParts := []string{}
	withNames := w >= 88
	// At narrow widths the provider state is not in the header at all: the
	// status row below already says "0/2 providers up", and a second, vaguer
	// copy of the same fact three rows higher is worse than none.
	for _, p := range m.probes {
		if !withNames {
			break
		}
		if p.OK {
			rightParts = append(rightParts, sGreen.Render(gBullet)+" "+sDim.Render(p.Name))
		} else {
			rightParts = append(rightParts, sFaint.Render(gRing)+" "+sFaint.Render(p.Name))
		}
	}
	if m.model != "" && w >= 72 {
		badge := sCyan.Render(m.model)
		if m.provider != "" {
			badge = sDim.Render(m.provider+" "+gDot+" ") + badge
		}
		rightParts = append(rightParts, badge)
	}
	if m.tokens > 0 {
		rightParts = append(rightParts, sDim.Render(fmtTokens(m.tokens)+" tok"))
	}
	right := strings.Join(rightParts, sFaint.Render("   ")) + " "

	gap := (w - 1) - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 1 {
		return truncate(left, w-1)
	}
	return left + strings.Repeat(" ", gap) + right
}

func (m *Model) statusView(w int) string {
	if !m.busy {
		right := ""
		if len(m.probes) > 0 {
			okN := 0
			for _, p := range m.probes {
				if p.OK {
					okN++
				}
			}
			right = sFaint.Render(fmt.Sprintf("%d/%d providers up", okN, len(m.probes)))
		}
		model := m.model
		if model == "" {
			if chain := m.cfg.Chain(config.TaskChat); len(chain) > 0 {
				model = chain[0]
			}
		}
		prefix := " " + sFaint.Render("model") + "  "
		suffix := ""
		if right != "" {
			suffix = "   " + right
		}
		avail := w - 1 - lipgloss.Width(prefix) - lipgloss.Width(suffix)
		if avail < 6 {
			avail = 6
		}
		if lipgloss.Width(model) > avail {
			model = ansi.Truncate(model, avail-1, "") + "…"
		}
		return truncate(prefix+sCyan.Render(model)+suffix, w-1)
	}
	frame := m.spin.View()
	elapsed := ""
	if m.busy && !m.statusAt.IsZero() {
		elapsed = sFaint.Render("  " + fmtDur(time.Since(m.statusAt).Seconds()))
	}
	avail := w - 22
	if avail < 10 {
		avail = 10
	}
	label := m.status
	if m.status == "thinking" {
		label = m.thinkingLabel()
	}
	txt := sAmber.Render(frame) + " " + sDim.Render(truncate(label, avail)) + elapsed
	return truncate(" "+txt, w-1)
}

func (m *Model) inputView(w int) []string {
	inner := w - 5
	if inner < 10 {
		inner = 10
	}
	rows := strings.Count(m.input.Value(), "\n") + 1
	if rows > 4 {
		rows = 4
	}
	if rows < 1 {
		rows = 1
	}
	m.input.SetHeight(rows)
	m.input.SetWidth(inner - 2)

	borderCol := lipgloss.Color(tokenValue(TokAutoAccept))
	if m.pending != nil && m.pending.decided == "" {
		borderCol = cAmber
	} else if m.busy {
		borderCol = cBorder
	}
	bs := lipgloss.NewStyle().Foreground(borderCol)
	out := []string{bs.Render("╭" + strings.Repeat("─", w-3) + "╮")}
	// The prompt arrow is drawn here rather than by the textarea, so it is on
	// the line whether the input is empty or not: the operator always sees where
	// typing goes. An empty input has no cursor, so the hint's first letter is
	// never covered.
	arrow := lipgloss.NewStyle().Foreground(accent()).Bold(true).Render(gChevron)
	var body []string
	if strings.TrimSpace(m.input.Value()) == "" {
		body = []string{arrow + " " + sFaint.Render(m.input.Placeholder)}
	} else {
		for i, l := range strings.Split(m.input.View(), "\n") {
			l = strings.TrimPrefix(l, m.input.Prompt)
			if i == 0 {
				body = append(body, arrow+" "+l)
				continue
			}
			body = append(body, "  "+l)
		}
	}
	if len(body) > rows {
		body = body[len(body)-rows:]
	}
	for _, l := range body {
		l = strings.TrimRight(l, " ")
		out = append(out, bs.Render("│")+" "+padRight(truncate(l, inner), inner)+" "+bs.Render("│"))
	}
	out = append(out, bs.Render("╰"+strings.Repeat("─", w-3)+"╯"))
	return out
}

func (m *Model) hintView(w int) string {
	chip := sFaint.Render("v" + m.version)

	// Hints are dropped whole, never cut in half: the narrow layout keeps the
	// route chip and the two keys that matter most.
	var hints []string
	if m.pending != nil && m.pending.decided == "" {
		hints = []string{
			sKey.Render("a") + sDim.Render(" apply"),
			sKey.Render("r") + sDim.Render(" reject"),
			sKey.Render("e") + sDim.Render(" edit"),
			sDim.Render("esc cancel"),
		}
		if m.pending.choices {
			hints = []string{
				sKey.Render("a") + sDim.Render(" this step"),
				sKey.Render("c") + sDim.Render(" the rest"),
				sKey.Render("r") + sDim.Render(" stop"),
				sDim.Render("esc cancel"),
			}
		}
	} else {
		hints = []string{
			sFaint.Render("⏎ send"),
			sFaint.Render("/ commands"),
			sFaint.Render("esc cancel"),
			sFaint.Render("ctrl+c quit"),
			sFaint.Render("alt+⏎ newline"),
		}
	}

	sep := sFaint.Render("  ·  ")
	out := " "
	for i, h := range hints {
		cand := out
		if i > 0 {
			cand += sep
		}
		cand += h
		if lipgloss.Width(cand)+lipgloss.Width(chip)+2 > w-1 {
			break
		}
		out = cand
	}
	gap := w - 1 - lipgloss.Width(out) - lipgloss.Width(chip)
	if gap < 2 {
		return truncate(out, w-1)
	}
	return out + strings.Repeat(" ", gap) + chip
}

func (m *Model) transcript(w, h int) []string {
	var all []string
	for i, b := range m.blocks {
		if i > 0 {
			all = append(all, "")
		}
		all = append(all, m.renderBlock(b, w)...)
	}
	if len(all) == 0 {
		return m.emptyState(w, h)
	}
	if len(m.blocks) == 1 && m.blocks[0].kind == bWelcome && len(all) < h {
		// The greeting is the only thing on the screen, so it sits in the middle
		// of the space between the rule and the status row instead of hanging
		// under the rule with the whole middle of the screen empty.
		top := (h - len(all)) / 2
		out := make([]string, 0, h)
		for i := 0; i < top; i++ {
			out = append(out, "")
		}
		out = append(out, all...)
		for len(out) < h {
			out = append(out, "")
		}
		return out
	}
	if len(all) >= h && len(m.blocks) > 0 && m.blocks[0].kind == bWelcome {
		// The greeting is the first thing to go when the session outgrows the
		// screen. Half a header box, with its top border scrolled away, reads as
		// a drawing fault; the work below it is what the operator came for.
		m.blocks = m.blocks[1:]
		return m.transcript(w, h)
	}
	if len(all) >= h {
		return all[len(all)-h:]
	}
	out := make([]string, 0, h)
	out = append(out, all...)
	for len(out) < h {
		out = append(out, "")
	}
	return out
}

func (m *Model) emptyState(w, h int) []string {
	// The tagline wraps rather than being cut: it is the first sentence anyone
	// reads, and a sentence that stops mid-thought is worse than a shorter one.
	logo := []string{"  " + sTitle.Render(gSpark+" EINO"), ""}
	for _, l := range wrap("a terminal agent that keeps working when a free model runs out.", w-4) {
		logo = append(logo, "  "+sDim.Render(l))
	}
	logo = append(logo, "")
	for _, l := range wrap("type a task, or /connect to add providers", w-4) {
		logo = append(logo, "  "+sFaint.Render(l))
	}
	out := make([]string, 0, h)
	for len(out)+len(logo) < h-1 {
		out = append(out, "")
	}
	return append(out, logo...)
}

func prettyPath(p string) string {
	home, err := os.UserHomeDir()
	if err == nil && strings.HasPrefix(p, home) {
		return "~" + strings.TrimPrefix(p, home)
	}
	return p
}

// relTo shows a path the way the user thinks of it: relative to the project.
func relTo(root, p string) string {
	if r, err := filepath.Rel(root, p); err == nil && !strings.HasPrefix(r, "..") {
		return filepath.ToSlash(r)
	}
	return p
}
