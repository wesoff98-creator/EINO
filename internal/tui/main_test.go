package tui

import (
	"os"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// Tests read the frame as the operator's terminal does. Without this the
// renderer detects no terminal, drops every colour, and a test about the
// palette or the user bar would pass while proving nothing.
func TestMain(m *testing.M) {
	lipgloss.SetColorProfile(termenv.TrueColor)
	os.Exit(m.Run())
}
