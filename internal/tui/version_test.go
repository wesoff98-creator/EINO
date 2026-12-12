package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// The version on screen is the version the binary was built as. It is passed in
// from the one constant in main, and this test fails if the header ever grows its
// own copy: the release tag, `eino version` and the header must not be able to
// disagree.
func TestTheHeaderShowsTheBinaryVersion(t *testing.T) {
	for _, v := range []string{"0.9.9", "1.2.3-rc1"} {
		m := newTestModel()
		m.version = v
		m.width, m.height = 80, 24
		plain := ansi.Strip(m.View())
		if !strings.Contains(plain, v) {
			t.Fatalf("the header does not show the version %q:\n%s", v, plain)
		}
	}
}
