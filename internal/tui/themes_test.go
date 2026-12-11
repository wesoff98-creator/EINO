package tui

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Every token in every theme. A theme missing one is a theme that would draw a
// screen nobody tested, so the test walks the list rather than the map.
func TestEveryThemeHasEveryToken(t *testing.T) {
	for name, theme := range Themes {
		for _, tok := range Tokens {
			if v, ok := theme[tok]; !ok || strings.TrimSpace(v) == "" {
				t.Errorf("theme %q has no value for token %q", name, tok)
			}
		}
		if len(theme) != len(Tokens) {
			t.Errorf("theme %q has %d entries, want %d", name, len(theme), len(Tokens))
		}
	}
	if len(Themes) != len(ThemeNames) {
		t.Fatalf("%d themes but %d names", len(Themes), len(ThemeNames))
	}
}

// wcag is the contrast ratio the WCAG defines, computed rather than looked at.
func wcag(fg, bg string) float64 {
	l1, l2 := relLum(fg), relLum(bg)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func relLum(hex string) float64 {
	r, g, b := hexRGB(hex)
	ch := func(c float64) float64 {
		if c <= 0.03928 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(r) + 0.7152*ch(g) + 0.0722*ch(b)
}

// The measured numbers the plan names, held by a test instead of by a table in
// a document: text 4.5:1, marks 3:1, and the reds exactly where they are.
func TestContrastIsMeasuredNotEyeballed(t *testing.T) {
	truecolor := []string{"dark", "light", "dark-daltonized", "light-daltonized"}
	for _, name := range truecolor {
		th := Themes[name]
		page, panel := th[TokBg], th[TokPanel]
		// Text must clear 4.5:1 on both surfaces it sits on.
		for _, tok := range []Token{TokText, TokDim, TokError, TokWarning, TokSuccess, TokSevCritical, TokSevHigh, TokSevMedium, TokScopeRefused, TokScopeOpen} {
			for _, bg := range []string{page, panel} {
				if r := wcag(th[tok], bg); r < 4.5 {
					t.Errorf("theme %q: %s on %s is %.2f:1, below 4.5:1", name, tok, bg, r)
				}
			}
		}
		// Marks (severity letters, scope shapes) clear 3:1.
		for _, tok := range []Token{TokSevLow, TokSevInfo} {
			if r := wcag(th[tok], page); r < 3.0 {
				t.Errorf("theme %q: %s on the page is %.2f:1, below 3:1", name, tok, r)
			}
		}
	}
}

// The red is the measured red. A lighter substitute clears the eye and fails the
// threshold, which is exactly why the number is in the test.
func TestRedIsTheMeasuredRed(t *testing.T) {
	if got := Themes["dark"][TokError]; got != "#F87171" {
		t.Fatalf("dark error is %s, want #F87171", got)
	}
	if got := Themes["dark"][TokSevCritical]; got != "#F87171" {
		t.Fatalf("dark critical is %s; critical and error are the same ink", got)
	}
	if got := Themes["light"][TokError]; got != "#B91C1C" {
		t.Fatalf("light error is %s, want #B91C1C", got)
	}
	// The numbers the plan quotes, so a future palette change has to argue with
	// a failing test rather than with a comment.
	cases := []struct {
		name     string
		fg, bg   string
		minRatio float64
	}{
		{"dark accent on page", "#8B7BD8", "#000000", 5.9},
		{"dark accent on panel", "#8B7BD8", "#1E1E1E", 4.6},
		{"dark error on page", "#F87171", "#000000", 7.5},
		{"dark error on panel", "#F87171", "#1E1E1E", 6.0},
		{"light accent on page", "#5B4BB8", "#FFFFFF", 6.6},
		{"light error on page", "#B91C1C", "#FFFFFF", 6.4},
	}
	for _, c := range cases {
		if r := wcag(c.fg, c.bg); r < c.minRatio {
			t.Errorf("%s is %.2f:1, want at least %.1f:1", c.name, r, c.minRatio)
		}
	}
}

// A red that is only a red is not a severity. Every severity carries a letter
// and a shape, and every scope state carries its own mark.
func TestSeverityAndScopeAreNotColourAlone(t *testing.T) {
	letters := map[string]bool{}
	marks := map[string]bool{}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		l, m := SeverityGlyph(sev), SeverityMark(sev)
		if l == "" || m == "" {
			t.Fatalf("severity %q has no letter or shape", sev)
		}
		letters[l], marks[m] = true, true
	}
	if len(letters) != 5 || len(marks) != 5 {
		t.Fatalf("severities do not have five distinct letters and shapes: %v %v", letters, marks)
	}
	states := map[string]bool{}
	for _, s := range []string{"open", "closed", "refused"} {
		m := ScopeMark(s)
		if m == "" || states[m] {
			t.Fatalf("scope state %q has no distinct mark", s)
		}
		states[m] = true
	}
}

// The ansi themes carry terminal indices, not hex: a terminal without truecolor
// is a real target and a hex string there is whatever the terminal decides.
func TestAnsiThemesUseTerminalIndices(t *testing.T) {
	for _, name := range []string{"dark-ansi", "light-ansi"} {
		for tok, v := range Themes[name] {
			if strings.HasPrefix(v, "#") {
				t.Errorf("theme %q: token %s is hex (%s); ansi themes use indices 0-15", name, tok, v)
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 15 {
				t.Errorf("theme %q: token %s is %q, want an index 0-15", name, tok, v)
			}
		}
	}
}

// No hex outside the theme files. A colour written anywhere else cannot follow
// /theme, so it would stay dark on a light terminal: that is the defect this
// rule exists to prevent.
func TestNoHexOutsideThemeFiles(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"themes.go": true, "tokens.go": true}
	hex := regexp.MustCompile(`"#[0-9A-Fa-f]{3,8}"`)
	for _, f := range files {
		if allowed[f] || strings.HasSuffix(f, "_test.go") {
			// Tests hold the measured reference numbers on purpose; they are
			// the argument the palette has to answer to.
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if m := hex.FindString(line); m != "" {
				t.Errorf("%s:%d writes a colour (%s); colours live in themes.go", f, i+1, m)
			}
		}
	}
}
