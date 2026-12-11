package secui

import (
	"os"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// The console's colour is the point of the console: a severity screen with no
// severity ink is decoration. Without this the renderer detects no terminal and
// drops every escape, so a captured frame proves nothing about colour.
func TestMain(m *testing.M) {
	lipgloss.SetColorProfile(termenv.TrueColor)
	os.Exit(m.Run())
}
