package tui

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// The six accents the user approved. One per provider, never re-derived, and
// nothing outside this set is used for a provider. Red, green and amber stay
// reserved for failed, waiting and done state.
// The values live in themes.go as provider tokens, because a colour written in
// this file could not follow a theme.
func accToken(kind string) string {
	switch kind {
	case "omniroute":
		return tokenValue(TokProvOmniRoute)
	case "freellmapi":
		return tokenValue(TokProvFreeLLM)
	case "alt":
		return tokenValue(TokProvAlt)
	case "magenta":
		return tokenValue(TokProvMagenta)
	case "rose":
		return tokenValue(TokProvRose)
	}
	return tokenValue(TokProvNeutral)
}

// accentFor maps a provider kind to its accent. Unknown kinds take the neutral
// accent rather than inventing a colour.
// accentOverride pins the accent, used to preview candidate colours.
var accentOverride = ""

func accentFor(provider string) lipgloss.Color {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "omniroute":
		return lipgloss.Color(accToken("omniroute"))
	case "freellmapi":
		return lipgloss.Color(accToken("freellmapi"))
	case "openrouter", "openai", "custom":
		return lipgloss.Color(accToken("alt"))
	case "anthropic":
		return lipgloss.Color(accToken("rose"))
	}
	return lipgloss.Color(accToken(""))
}

// Thinking heat. Two inputs, not one: the time the model has been silent, and
// the tokens it has said out loud. Silence is what a long turn looks like when
// the provider hides its reasoning; tokens are what it looks like when they
// stream. Neither alone is enough, so the time carries the weight.
//
//	h = clamp(0.65*smoothstep(elapsed/20s) + 0.35*smoothstep(tokens/1200), 0, 1)
//
// The ramp runs through four stations, all of them tokens rather than hex
// written here: the provider accent, accent.neutral at 0.35, warning at 0.7,
// error at 1. It caps and stays there: no pulse, no sine. An indicator that
// breathes reads as work still happening after the work has stopped.
//
// The red at the top is a temperature, not a severity. Findings take their
// colour from sev.* and never from the heat, and an approval screen caps the
// ramp at amber, because on a screen where the operator has to decide, red has
// to mean one thing.
const (
	heatTime   = 20 * time.Second
	heatTokens = 1200.0
	heatTimeW  = 0.65
	heatTokW   = 0.35
	// heatSteps is the resolution the ramp may reach: twenty-four changes over
	// the whole climb, not sixty a second. A phone screen that repaints its
	// accent every frame flickers and costs battery, and a flicker is worse than
	// no indicator at all.
	heatSteps = 24
	// heatApprovalCap is where an open approval screen holds the ramp.
	heatApprovalCap = 0.7
	// snapSpan is how long the accent takes to walk home once the first token
	// lands. Short on purpose: a slow fade leaves the operator thinking there is
	// still work running.
	snapSpan = 250 * time.Millisecond
)

// smoothstep is the S-curve the plan asks for: flat at both ends, so a fast
// turn never kicks the colour and a long one never lurches at the top.
func smoothstep(p float64) float64 {
	if p <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	return p * p * (3 - 2*p)
}

// heatValue is the heat of a thinking turn: 0 at the start, 1 at the cap.
func heatValue(elapsed time.Duration, tokens int) float64 {
	if elapsed < 0 {
		elapsed = 0
	}
	if tokens < 0 {
		tokens = 0
	}
	h := heatTimeW*smoothstep(float64(elapsed)/float64(heatTime)) +
		heatTokW*smoothstep(float64(tokens)/heatTokens)
	if h > 1 {
		h = 1
	}
	return h
}

// quantizeHeat rounds to the steps the ramp is allowed, so the accent changes at
// most heatSteps times over the whole climb.
func quantizeHeat(h float64) float64 {
	if h <= 0 {
		return 0
	}
	if h >= 1 {
		return 1
	}
	return math.Round(h*heatSteps) / heatSteps
}

// heatColor walks the four stations in OKLCH, so the ramp keeps its lightness
// instead of dipping through grey the way RGB mixing would.
func heatColor(base lipgloss.Color, heat float64) lipgloss.Color {
	if heat <= 0 {
		return base
	}
	if heat >= 1 {
		return lipgloss.Color(tokenValue(TokError))
	}
	stations := []struct {
		at float64
		c  lipgloss.Color
	}{
		{0, base},
		{0.35, lipgloss.Color(tokenValue(TokAccentNeutral))},
		{0.7, lipgloss.Color(tokenValue(TokWarning))},
		{1, lipgloss.Color(tokenValue(TokError))},
	}
	for i := 1; i < len(stations); i++ {
		if heat <= stations[i].at {
			a, b := stations[i-1], stations[i]
			t := (heat - a.at) / (b.at - a.at)
			return hexOf(mixLCh(labOf(a.c), labOf(b.c), t))
		}
	}
	return lipgloss.Color(tokenValue(TokError))
}

// snapBack eases a colour back to the provider accent over snapSpan, so the
// first token lands the accent home over a few frames instead of jumping.
func snapBack(from, to lipgloss.Color, t float64) lipgloss.Color {
	if t <= 0 {
		return from
	}
	if t >= 1 {
		return to
	}
	e := 1 - (1-t)*(1-t)
	return hexOf(mixLCh(labOf(from), labOf(to), e))
}

type lch struct{ L, C, H float64 }

func labOf(c lipgloss.Color) lch {
	r, g, b := hexRGB(string(c))
	lr, lg, lb := srgbToLinear(r), srgbToLinear(g), srgbToLinear(b)

	l := 0.4122214708*lr + 0.5363325363*lg + 0.0514459929*lb
	m := 0.2119034982*lr + 0.6806995451*lg + 0.1073969566*lb
	s := 0.0883024619*lr + 0.2817188376*lg + 0.6299787005*lb

	l_, m_, s_ := math.Cbrt(l), math.Cbrt(m), math.Cbrt(s)

	L := 0.2104542553*l_ + 0.7936177850*m_ - 0.0040720468*s_
	A := 1.9779984951*l_ - 2.4285922050*m_ + 0.4505937099*s_
	B := 0.0259040371*l_ + 0.7827717662*m_ - 0.8086757660*s_

	C := math.Hypot(A, B)
	H := math.Atan2(B, A) * 180 / math.Pi
	if H < 0 {
		H += 360
	}
	return lch{L: L, C: C, H: H}
}

func mixLCh(a, b lch, t float64) lch {
	dh := b.H - a.H
	if dh > 180 {
		dh -= 360
	} else if dh < -180 {
		dh += 360
	}
	h := a.H + dh*t
	if h < 0 {
		h += 360
	}
	if h >= 360 {
		h -= 360
	}
	return lch{L: a.L + (b.L-a.L)*t, C: a.C + (b.C-a.C)*t, H: h}
}

func hexOf(c lch) lipgloss.Color {
	hr := c.H * math.Pi / 180
	A, B := c.C*math.Cos(hr), c.C*math.Sin(hr)

	l_ := c.L + 0.3963377774*A + 0.2158037573*B
	m_ := c.L - 0.1055613458*A - 0.0638541728*B
	s_ := c.L - 0.0894841775*A - 1.2914855480*B

	l, m, s := l_*l_*l_, m_*m_*m_, s_*s_*s_

	r := 4.0767416621*l - 3.3077115913*m + 0.2309699292*s
	g := -1.2684380046*l + 2.6097574011*m - 0.3413193965*s
	b := -0.0041960863*l - 0.7034186147*m + 1.7076147010*s

	return lipgloss.Color(fmt.Sprintf("#%02X%02X%02X",
		clamp8(linearToSrgb(r)), clamp8(linearToSrgb(g)), clamp8(linearToSrgb(b))))
}

func hexRGB(s string) (float64, float64, float64) {
	s = strings.TrimPrefix(s, "#")
	if len(s) != 6 {
		return 0, 0, 0
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return 0, 0, 0
	}
	return float64(v>>16&0xFF) / 255, float64(v>>8&0xFF) / 255, float64(v&0xFF) / 255
}

func srgbToLinear(c float64) float64 {
	if c <= 0.04045 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func linearToSrgb(c float64) float64 {
	if c <= 0.0031308 {
		return c * 12.92
	}
	return 1.055*math.Pow(c, 1/2.4) - 0.055
}

func clamp8(c float64) int {
	v := int(math.Round(c * 255))
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return v
}
