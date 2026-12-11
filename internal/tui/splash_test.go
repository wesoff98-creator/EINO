package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// The splash is the first thing anyone sees, so it has to fit the narrow
// terminal without being cut, and it has to name the key that starts the
// session.
func TestSplashFitsTheScreen(t *testing.T) {
	for _, size := range [][2]int{{52, 30}, {80, 24}, {40, 20}} {
		w, h := size[0], size[1]
		m := newTestModel()
		m.splash = true
		m.width, m.height = w, h
		plain := ansi.Strip(m.View())
		lines := strings.Split(plain, "\n")
		if len(lines) != h {
			t.Fatalf("%dx%d splash is %d lines", w, h, len(lines))
		}
		for _, l := range lines {
			if len([]rune(l)) > w-1 {
				t.Fatalf("%dx%d splash line is %d wide: %q", w, h, len([]rune(l)), l)
			}
		}
		// The key and the invitation survive every width; the word "Login" is
		// the first thing to go when the line has to be written shorter.
		wants := []string{"Welcome to the EINO", "Enter", "continue"}
		if w >= 52 {
			wants = append(wants, "Login successful")
		}
		for _, want := range wants {
			if !strings.Contains(plain, want) {
				t.Fatalf("%dx%d splash lost %q:\n%s", w, h, want, plain)
			}
		}
	}
}

// The splash is a door: the key it names opens it, and the frame behind it is
// the session.
func TestSplashOpensOnAKey(t *testing.T) {
	m := newTestModel()
	m.splash = true
	model, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = model.(*Model)
	if m.splash {
		t.Fatal("enter did not open the splash")
	}
	// The session behind the splash, not the splash. The greeting can scroll
	// off a short frame, so this checks the parts that are always there.
	plain := ansi.Strip(m.View())
	if strings.Contains(plain, "Login successful") {
		t.Fatalf("the splash is still on screen after the key:\n%s", plain)
	}
	for _, want := range []string{"Ask anything", "send"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("the frame behind the splash is not the session (%q missing):\n%s", want, plain)
		}
	}
}
