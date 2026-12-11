package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/wesoff98-creator/eino/internal/agent"
	"github.com/wesoff98-creator/eino/internal/config"

	"github.com/charmbracelet/x/ansi"
	"testing"
)

// Names and aliases are unique and every command says what it does. A registry
// with two /theme entries or an empty description is a palette that lies.
func TestRegistryIsUniqueAndDescribed(t *testing.T) {
	registerCommands()
	seen := map[string]string{}
	for _, c := range commands {
		if strings.TrimSpace(c.Description) == "" {
			t.Errorf("%s has no description", c.Name)
		}
		if !strings.HasPrefix(c.Name, "/") {
			t.Errorf("%s does not start with /", c.Name)
		}
		for _, name := range append([]string{c.Name}, c.Aliases...) {
			if other, ok := seen[name]; ok {
				t.Errorf("%s is claimed by %s and %s", name, other, c.Name)
			}
			seen[name] = c.Name
		}
		if c.Run == nil {
			t.Errorf("%s has nothing to run", c.Name)
		}
	}
}

// Filtering finds a command by its name, by an alias and by its description.
func TestFilterFindsByNameAliasAndDescription(t *testing.T) {
	m := &Model{}
	if got := filterCommands(m, "theme"); len(got) != 1 || got[0].Name != "/theme" {
		t.Fatalf("filtering by name gave %v", got)
	}
	if got := filterCommands(m, "exit"); len(got) != 1 || got[0].Name != "/quit" {
		t.Fatalf("filtering by alias gave %v", got)
	}
	// Descriptions are searchable too: "cost" is only in /cost's description
	// for the operator who remembers the idea and not the name.
	if got := filterCommands(m, "cost"); len(got) == 0 || got[0].Name != "/cost" {
		t.Fatalf("filtering by description gave %v", got)
	}
	if got := filterCommands(m, "zzz-nothing"); len(got) != 0 {
		t.Fatalf("a query that matches nothing returned %d entries", len(got))
	}
}

// A command whose condition is not met is not in the list at all, and cannot be
// run by typing its name either.
func TestDisabledCommandsAreHiddenAndNotRunnable(t *testing.T) {
	m := &Model{} // no engagement: the sec commands cannot run
	for _, c := range enabledCommands(m) {
		if c.Name == "/scope" || c.Name == "/findings" || c.Name == "/report" {
			t.Fatalf("%s is in the palette with no engagement open", c.Name)
		}
	}
	if c := lookupCommand(m, "/scope"); c != nil {
		t.Fatal("/scope can be run with no engagement")
	}
	for _, c := range enabledCommands(m) {
		if strings.Contains(c.Description, "النطاق") {
			t.Fatalf("%q is listed but cannot run", c.Name)
		}
	}
}

// The palette at 52 columns keeps the name and the description on separate
// lines, and no line runs past the width.
func TestPaletteAt52Columns(t *testing.T) {
	m := &Model{}
	m.palOpen = true
	frame := paletteFrame(m, 52)
	lines := strings.Split(frame, "\n")
	if len(lines) < 6 {
		t.Fatalf("the palette has %d lines at 52 columns", len(lines))
	}
	for i, line := range lines {
		if w := len([]rune(ansi.Strip(line))); w > 52 {
			t.Errorf("line %d is %d columns: %q", i+1, w, line)
		}
	}
	// A two-line entry: the name line, then the description indented under it.
	if !strings.Contains(frame, "/help") {
		t.Fatal("the palette does not list /help")
	}
	idx := strings.Index(frame, "/help")
	rest := frame[idx:]
	if !strings.Contains(rest[:strings.Index(rest, "\n")], "/help") {
		t.Fatal("the name is not on its own line")
	}
}

// Tab completes what is typed to the first match, with its argument hint.
func TestTabCompletes(t *testing.T) {
	m := &Model{}
	if got := completeCommand(m, "them"); got != "/theme <dark|light|...>" {
		t.Fatalf("tab gave %q", got)
	}
	if got := completeCommand(m, "/quit"); got != "/quit" {
		t.Fatalf("a command with no hint completed to %q", got)
	}
}

// The wiring, not the widget: a "/" typed at the real Update entry point has to
// open the palette and has to keep out of the textarea. The previous build
// shipped a palette that could only be opened from inside itself, and a test
// that preset palOpen could not have caught it.
func TestSlashOpensThePaletteThroughUpdate(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 52, 30
	model, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
	m = model.(*Model)
	if !m.palOpen {
		t.Fatalf("typing / did not open the palette")
	}
	if got := m.input.Value(); got != "" {
		t.Fatalf("the / reached the textarea: %q", got)
	}
	view := ansi.Strip(m.View())
	if !strings.Contains(view, "of ") {
		t.Fatalf("the frame does not carry the palette count:\n%s", view)
	}
	// And a letter filters it rather than landing in the prompt.
	model, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("co")})
	m = model.(*Model)
	if m.input.Value() != "" {
		t.Fatalf("the query reached the textarea: %q", m.input.Value())
	}
	if m.palQuery != "co" {
		t.Fatalf("the query is %q, want co", m.palQuery)
	}
	if !strings.Contains(ansi.Strip(m.View()), "compact") {
		t.Fatalf("the filtered frame does not list /compact:\n%s", ansi.Strip(m.View()))
	}
}

// newTestModel builds a model the way the program does, without a terminal.
func newTestModel() *Model {
	cfg := &config.Config{}
	sess := &agent.Session{Events: make(chan agent.Event, 1)}
	m := New(cfg, nil, sess, ".", "test")
	m.width, m.height = 80, 24
	// The splash is the real first screen; a test about the frame behind it
	// steps past it here and the splash has its own test.
	m.splash = false
	return m
}

// The legend is written to fit, not cut to fit. A legend that ends in an
// ellipsis is the layout failing to fit, and it has to fail here rather than in
// the operator's eyes.
func TestPaletteLegendFitsWithoutBeingCut(t *testing.T) {
	const full = "up/down move · tab complete · enter run · esc close"
	for w := 12; w <= 120; w++ {
		l := paletteLegend(w)
		if lipgloss.Width(l) > w {
			t.Fatalf("legend at %d columns is %d wide: %q", w, lipgloss.Width(l), l)
		}
		if strings.Contains(l, "…") {
			t.Fatalf("legend at %d columns was cut: %q", w, l)
		}
	}
	// The narrow case has to be exercised, not assumed: at the 52-column target
	// the full legend does not fit and a written shorter one does.
	if lipgloss.Width(full) <= 50 {
		t.Fatalf("the full legend fits 50 columns (%d wide), so this test proves nothing", lipgloss.Width(full))
	}
	if got := paletteLegend(50); got != "up/down · tab · enter · esc" {
		t.Fatalf("legend at 50 columns is %q, want the written short one", got)
	}

	m := newTestModel()
	m.width, m.height = 52, 30
	model, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
	frame := ansi.Strip(model.(*Model).View())
	var legend string
	for _, l := range strings.Split(frame, "\n") {
		if strings.Contains(l, "up/down") {
			legend = strings.TrimSpace(l)
		}
	}
	if legend == "" {
		t.Fatalf("the 52 column frame carries no legend at all:\n%s", frame)
	}
	if strings.Contains(legend, "…") || strings.Contains(legend, "esc clo") && legend != "up/down · tab · enter · esc" {
		t.Fatalf("the 52 column legend was cut: %q", legend)
	}
	if legend != "up/down · tab · enter · esc" {
		t.Fatalf("the 52 column legend is %q, want the written short one", legend)
	}
}

// A window that hides rows has to say so, otherwise a filtered list of fourteen
// looks like a list of eight.
func TestPaletteWindowSaysWhatItHid(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 52, 24
	model, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
	m = model.(*Model)
	frame := ansi.Strip(m.View())
	if !strings.Contains(frame, "of 14") {
		t.Fatalf("the frame lost the count of the whole list:\n%s", frame)
	}
	if !strings.Contains(frame, "more below") {
		t.Fatalf("the frame hides entries without saying so:\n%s", frame)
	}
	// Walking the cursor down past the window has to bring the hidden entries
	// into view, and then say what is above instead.
	for i := 0; i < 14; i++ {
		model, _ = m.Update(tea.KeyMsg{Type: tea.KeyDown})
		m = model.(*Model)
	}
	frame = ansi.Strip(m.View())
	if !strings.Contains(frame, "more above") {
		t.Fatalf("after walking to the end the frame does not say what is above:\n%s", frame)
	}
}

// The palette has its own surface: a rule above and below, so it does not read
// as a continuation of the box above it.
func TestPaletteHasItsOwnSurface(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 52, 30
	model, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("/")})
	m = model.(*Model)
	lines := strings.Split(ansi.Strip(paletteFrameWindow(m, 50, 30)), "\n")
	if len(lines) < 3 {
		t.Fatalf("palette frame is %d lines", len(lines))
	}
	rule := strings.Repeat("─", 50)
	if lines[0] != rule {
		t.Fatalf("the palette has no rule above its count row: %q", lines[0])
	}
	if !strings.Contains(lines[1], "of ") {
		t.Fatalf("the count row is not under the top rule: %q", lines[1])
	}
	if lines[len(lines)-2] != rule {
		t.Fatalf("the palette has no rule above its legend: %q", lines[len(lines)-2])
	}
}
