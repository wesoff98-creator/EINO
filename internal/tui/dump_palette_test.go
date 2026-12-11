package tui

import (
	"os"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// TestDumpPalette writes the palette frame to a file when EINO_DUMP is set, so a
// render can be inspected as pixels. It is a development aid, not a check.
func TestDumpPalette(t *testing.T) {
	out := os.Getenv("EINO_DUMP")
	if out == "" {
		t.Skip("EINO_DUMP not set")
	}
	// A dump without a colour profile loses every style, and a frame with no
	// styles is a frame nobody can check.
	lipgloss.SetColorProfile(termenv.TrueColor)
	applyTheme(os.Getenv("EINO_THEME"))
	m := &Model{}
	m.palOpen = true
	m.palQuery = os.Getenv("EINO_QUERY")
	frame := paletteFrame(m, 52)
	// The logical frame is what the terminal receives; the shaped frame is what
	// a renderer that cannot do bidi should draw. Both are written so the two
	// can be compared instead of trusted.
	_ = os.WriteFile(out, []byte(frame), 0o600)
	if shaped := os.Getenv("EINO_DUMP_SHAPED"); shaped != "" {
		_ = os.WriteFile(shaped, []byte(ShapeFrame(frame)), 0o600)
	}
}
