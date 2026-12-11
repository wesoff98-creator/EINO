package secui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// Screens the console can show.
const (
	ScreenEngagements = "engagements"
	ScreenRun         = "run"
	ScreenFinding     = "finding"
	ScreenScope       = "scope"
	ScreenExport      = "export"
)

// App is the console: five screens over one engagement, driven by keys. It owns
// no facts of its own, so what it shows is always what the files say.
type App struct {
	Root   string
	Dir    string
	Engs   []Engagement
	C      *Console
	Scope  ScopeView
	Exp    ExportView
	Screen string
	cursor int
	open   *sec.Finding
	err    string
	W, H   int
}

// NewApp opens the engagement at dir and starts on the run screen. With no dir
// it starts on the engagement list, which is where an operator starts.
func NewApp(root, dir string) (*App, error) {
	a := &App{Root: root, Dir: dir, W: 80, H: 24, Screen: ScreenRun}
	if dir != "" {
		if err := a.openEngagement(dir); err != nil {
			return nil, err
		}
	} else {
		a.Screen = ScreenEngagements
	}
	a.Engs = LoadEngagements(root, dir)
	return a, nil
}

// openEngagement loads one engagement's files into the console. A draft has no
// guard and no chain yet, and the console still opens it: the scope screen is
// where a draft becomes a signed scope, so refusing to show a draft would hide
// the one screen that has to show it.
func (a *App) openEngagement(dir string) error {
	sc, err := LoadScope(dir)
	if err != nil {
		return err
	}
	c, cerr := Load(dir)
	if cerr != nil {
		if sc.Signed {
			return cerr
		}
		c = &Console{Engagement: sc.Engagement, Targets: sc.Targets, Window: sc.StartsAt + " → " + sc.EndsAt}
		a.Screen = ScreenScope
	}
	ex, err := LoadExport(dir)
	if err != nil {
		return err
	}
	a.Dir, a.C, a.Scope, a.Exp = dir, c, sc, ex
	return nil
}

// Init satisfies tea.Model.
func (a *App) Init() tea.Cmd { return nil }

// Update handles the keys. Every key the footer shows does something, and no
// key it does not show is wired.
func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch m := msg.(type) {
	case tea.WindowSizeMsg:
		a.W, a.H = m.Width, m.Height
		return a, nil
	case tea.KeyMsg:
		k := m.String()
		switch k {
		case "q", "ctrl+c":
			return a, tea.Quit
		}
		switch a.Screen {
		case ScreenEngagements:
			switch k {
			case "up", "k":
				if a.cursor > 0 {
					a.cursor--
				}
			case "down", "j":
				if a.cursor < len(a.Engs)-1 {
					a.cursor++
				}
			case "enter":
				if a.cursor < len(a.Engs) {
					if err := a.openEngagement(a.Engs[a.cursor].Dir); err != nil {
						a.err = err.Error()
						return a, nil
					}
					a.Screen, a.err = ScreenRun, ""
				}
			}
		case ScreenRun:
			switch k {
			case "up", "k":
				if a.cursor > 0 {
					a.cursor--
				}
			case "down", "j":
				if a.cursor < len(a.C.Runs)-1 {
					a.cursor++
				}
			case "enter":
				if f, ok := a.findingForCursor(); ok {
					a.open, a.Screen, a.err = &f, ScreenFinding, ""
				} else {
					a.err = "that run stored no finding; open one with --id"
				}
			case "s":
				a.Screen = ScreenScope
			case "x":
				a.Screen = ScreenExport
			case "esc":
				a.Screen = ScreenEngagements
			}
		case ScreenFinding:
			switch k {
			case "esc":
				a.open, a.Screen = nil, ScreenRun
			case "s":
				a.Screen = ScreenScope
			case "x":
				a.Screen = ScreenExport
			}
		case ScreenScope:
			switch k {
			case "esc":
				a.Screen = ScreenRun
			case "x":
				a.Screen = ScreenExport
			}
		case ScreenExport:
			switch k {
			case "esc":
				a.Screen = ScreenRun
			case "s":
				a.Screen = ScreenScope
			}
		}
	}
	return a, nil
}

// findingForCursor maps the selected run to the finding it stored, by class and
// target, which is what a finding's identity is.
func (a *App) findingForCursor() (sec.Finding, bool) {
	if a.C == nil || len(a.C.Runs) == 0 {
		return sec.Finding{}, false
	}
	r := a.C.Runs[len(a.C.Runs)-1-a.cursor]
	for i := len(a.C.Findings) - 1; i >= 0; i-- {
		f := a.C.Findings[i]
		if classOf(f) == r.Class && strings.HasPrefix(r.Target, f.Target) {
			return f, true
		}
	}
	return sec.Finding{}, false
}

// View draws the current screen at the terminal's size.
func (a *App) View() string {
	w, h := a.W, a.H
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}
	var body string
	switch a.Screen {
	case ScreenEngagements:
		body = RenderEngagements(a.Engs, a.cursor, w, h)
	case ScreenScope:
		body = RenderScope(a.Scope, w, h)
	case ScreenExport:
		body = RenderExport(a.Exp, w, h)
	case ScreenFinding:
		if a.open != nil {
			body = RenderFinding(a.C, *a.open, w, h)
		} else {
			body = RenderRunSel(a.C, w, h, a.cursor)
		}
	default:
		body = RenderRunSel(a.C, w, h, a.cursor)
	}
	if a.err != "" {
		lines := strings.Split(body, "\n")
		if len(lines) >= 4 {
			lines[len(lines)-4] = fit(" "+a.err, w)
		}
		body = strings.Join(lines, "\n")
	}
	return body
}

// RunApp runs the console until the operator quits.
func RunApp(root, dir string) error {
	a, err := NewApp(root, dir)
	if err != nil {
		return err
	}
	p := tea.NewProgram(a, tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		return fmt.Errorf("console: %w", err)
	}
	return nil
}
