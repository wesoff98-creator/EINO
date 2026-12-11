package tui

import (
	"math"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
)

func TestHeatRamp(t *testing.T) {
	// Two inputs, both monotonic: time alone, tokens alone, and the two
	// together may never walk backwards.
	prev := 0.0
	for ms := 0; ms <= 60000; ms += 100 {
		h := heatValue(time.Duration(ms)*time.Millisecond, 0)
		if h < prev {
			t.Fatalf("heat fell from %v to %v at %dms", prev, h, ms)
		}
		if h > 1 {
			t.Fatalf("heat above 1 at %dms: %v", ms, h)
		}
		prev = h
	}
	prev = 0.0
	for tok := 0; tok <= 4000; tok += 25 {
		h := heatValue(0, tok)
		if h < prev {
			t.Fatalf("heat fell from %v to %v at %d tokens", prev, h, tok)
		}
		prev = h
	}
	if got := heatValue(0, 0); got != 0 {
		t.Fatalf("heat at zero = %v, want 0", got)
	}
	// The weights are the plan's: 0.65 time, 0.35 tokens, so silence is the
	// heavier signal. A turn that streams tokens with no elapsed time cannot
	// reach the top on its own.
	if got := heatValue(0, 100000); math.Abs(got-0.35) > 1e-9 {
		t.Fatalf("tokens alone reached %v, want the 0.35 weight", got)
	}
	// The cap holds: sixty seconds is still 1, and a minute of silence with no
	// tokens is the 0.65 weight, not 1.
	if got := heatValue(60*time.Second, 5000); got != 1 {
		t.Fatalf("heat after a minute = %v, want the cap at 1", got)
	}
	if got := heatValue(60*time.Second, 0); math.Abs(got-0.65) > 1e-9 {
		t.Fatalf("silence alone reached %v, want the 0.65 weight", got)
	}
}

// The ramp is four stations from tokens, not hex written in the ramp: the
// provider accent, accent.neutral, warning, error.
func TestHeatRampHasFourStations(t *testing.T) {
	base := accentFor("omniroute")
	if got := heatColor(base, 0); got != base {
		t.Fatalf("heat 0 = %v, want the provider accent %v", got, base)
	}
	if got := heatColor(base, 1); got != lipgloss.Color(tokenValue(TokError)) {
		t.Fatalf("heat 1 = %v, want the error token %s", got, tokenValue(TokError))
	}
	if d := colourDistance(heatColor(base, 0.35), lipgloss.Color(tokenValue(TokAccentNeutral))); d > 6 {
		t.Fatalf("heat 0.35 is %v away from accent.neutral", d)
	}
	if d := colourDistance(heatColor(base, 0.7), lipgloss.Color(tokenValue(TokWarning))); d > 6 {
		t.Fatalf("heat 0.7 is %v away from the warning token", d)
	}
	// And it stays warm the whole way up: no station on this ramp is allowed to
	// wash out to grey.
	for i := 0; i <= 40; i++ {
		f := float64(i) / 40
		if labOf(heatColor(base, f)).C < 0.05 {
			t.Fatalf("heat %v = %v washed out to grey", f, heatColor(base, f))
		}
	}
}

// Twenty-four steps, not sixty a second: the accent may change at most 24 times
// over the whole climb, and never twice within the same second.
func TestHeatIsQuantisedToTwentyFourSteps(t *testing.T) {
	seen := map[float64]bool{}
	for ms := 0; ms <= 60000; ms += 50 {
		seen[quantizeHeat(heatValue(time.Duration(ms)*time.Millisecond, 0))] = true
	}
	if len(seen) > heatSteps+1 {
		t.Fatalf("the ramp produced %d distinct heats, want at most %d", len(seen), heatSteps+1)
	}
	if len(seen) < 8 {
		t.Fatalf("the ramp only produced %d steps; it is not a ramp", len(seen))
	}
}

// The severity of a finding comes from sev.* and never from the heat: red means
// danger, not "thought for a while".
func TestFindingColourIgnoresTheHeat(t *testing.T) {
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		tok := map[string]Token{
			"critical": TokSevCritical, "high": TokSevHigh, "medium": TokSevMedium,
			"low": TokSevLow, "info": TokSevInfo,
		}[sev]
		if got := severityColor(sev); got != lipgloss.Color(tokenValue(tok)) {
			t.Fatalf("severity %q = %v, want the %s token %s", sev, got, tok, tokenValue(tok))
		}
	}
}

func TestSnapBackLandsOnTheProviderAccent(t *testing.T) {
	from := heatColor(accentFor("freellmapi"), 0.8)
	to := accentFor("freellmapi")
	if got := snapBack(from, to, 0); got != from {
		t.Fatalf("snap at 0 = %v, want %v", got, from)
	}
	if got := snapBack(from, to, 1); got != to {
		t.Fatalf("snap at 1 = %v, want %v", got, to)
	}
	prev := colourDistance(from, to)
	for i := 1; i <= 8; i++ {
		c := snapBack(from, to, float64(i)/8)
		d := colourDistance(c, to)
		if d > prev+1 {
			t.Fatalf("snap moved away from the target at step %d: %v -> %v", i, prev, d)
		}
		prev = d
	}
	if prev > 2 {
		t.Fatalf("snap did not arrive: %v away from the accent", prev)
	}
}

func TestAccentForUsesOnlyTheApprovedSix(t *testing.T) {
	allowed := map[lipgloss.Color]bool{}
	for _, k := range []string{"", "omniroute", "freellmapi", "alt", "magenta", "rose"} {
		allowed[lipgloss.Color(accToken(k))] = true
	}
	for _, p := range []string{"omniroute", "freellmapi", "openrouter", "openai", "anthropic", "custom", "", "unknown-kind"} {
		if c := accentFor(p); !allowed[c] {
			t.Fatalf("provider %q got %v, which is not one of the approved six", p, c)
		}
	}
}

func colourDistance(a, b lipgloss.Color) float64 {
	ar, ag, ab := hexRGB(string(a))
	br, bg, bb := hexRGB(string(b))
	return math.Abs(ar-br)*255 + math.Abs(ag-bg)*255 + math.Abs(ab-bb)*255
}
