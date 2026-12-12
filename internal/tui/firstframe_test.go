package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// The first frame is the chat. Not a splash, not a banner, not a door that wants
// a key press: the person typed the binary name and a sentence is what the
// screen is for. This is the phone case (40x15) and the desk case (100x30).
func TestFirstFrameIsTheChat(t *testing.T) {
	for _, size := range [][2]int{{40, 15}, {100, 30}, {80, 24}} {
		w, h := size[0], size[1]
		m := newTestModel()
		m.width, m.height = w, h
		plain := ansi.Strip(m.View())
		lines := strings.Split(plain, "\n")
		if len(lines) != h {
			t.Fatalf("%dx%d first frame is %d lines", w, h, len(lines))
		}
		for _, l := range lines {
			if len([]rune(l)) > w-1 {
				t.Fatalf("%dx%d first frame line is %d wide: %q", w, h, len([]rune(l)), l)
			}
		}
		for _, banned := range []string{"Login", "login", "successful", "to continue", "Press Enter"} {
			if strings.Contains(plain, banned) {
				t.Fatalf("%dx%d first frame still carries %q:\n%s", w, h, banned, plain)
			}
		}
		for _, want := range []string{"Ask anything", "send"} {
			if !strings.Contains(plain, want) {
				t.Fatalf("%dx%d first frame is not the chat (%q missing):\n%s", w, h, want, plain)
			}
		}
	}
}

// The mark is a drawing, so it is drawn only where a drawing can be read. A
// forty-column gate put it on a phone, where box glyphs landed where letters
// should be.
func TestNoBannerOnAPhone(t *testing.T) {
	m := newTestModel()
	m.width, m.height = 40, 15
	plain := ansi.Strip(m.View())
	if strings.Contains(plain, "____") {
		t.Fatalf("a 40x15 frame drew the block mark:\n%s", plain)
	}
}
