package tui

// Themes are the only place a colour value is written down. Every other file
// asks for a token. The numbers here are measured, not chosen by eye: the
// contrast each one has against the page and the panel is in the test that
// fails when someone substitutes a lighter grey or a paler red.
//
// The palette is the one the user asked for: one accent on black, and no second
// colour anywhere. The accent is violet on purpose: it sits clear of the red,
// the amber and the green that carry severity, so a severity screen never has
// two hues in the same semantic space. Measured against the dark page #000000 and the panel
// #1E1E1E:
//
//	text      #FFFFFF  21.00:1 page, 16.67:1 panel
//	text.dim  #9A9A9A   7.46:1 page,  5.92:1 panel   (derived grey, not #808080)
//	accent    #8B7BD8   5.92:1 page,  4.70:1 panel
//	accent.neutral #9C8FE0  7.42:1 page, 5.89:1 panel
//	error     #F87171   7.59:1 page,  6.03:1 panel
//	warning   #F4D47F  14.57:1 page, 11.57:1 panel
//	success   #88D4A5  12.01:1 page,  9.53:1 panel
//
// Light page #FFFFFF, panel #F5F5F5: text 18.88:1, dim 6.90:1, accent 6.68:1,
// error 6.47:1, warning 5.02:1, success 5.02:1. The accent darkens on light
// because #D77957 on white is 2.9:1, which is a colour you cannot read.
//
// The ansi themes use terminal indices 0-15 and no hex at all, because a Termux
// terminal without truecolor is a real target and a hex string there degrades to
// whatever the terminal decides. There is no salmon in the sixteen, so the
// accent takes the terminal's own red and the error state takes the bright red.
//
// The provider accents are all the accent in this palette. Identity is carried
// by the provider's name on the line, not by a hue: six provider colours would
// be six more colours on a surface whose whole point is that it has one.
var Themes = map[string]map[Token]string{
	"dark": {
		TokBg:             "#000000",
		TokPanel:          "#1E1E1E",
		TokText:           "#FFFFFF",
		TokDim:            "#9A9A9A",
		TokBorder:         "#8B7BD8",
		TokUserBar:        "#383838",
		TokAccent:         "#8B7BD8",
		TokAccentNeutral:  "#9C8FE0",
		TokSuccess:        "#88D4A5",
		TokWarning:        "#F4D47F",
		TokError:          "#F87171",
		TokBashBorder:     "#8B7BD8",
		TokAutoAccept:     "#383838",
		TokScopeOpen:      "#88D4A5",
		TokScopeClosed:    "#9A9A9A",
		TokScopeRefused:   "#F87171",
		TokSevCritical:    "#F87171",
		TokSevHigh:        "#F4D47F",
		TokSevMedium:      "#C3D4E8",
		TokSevLow:         "#9A9A9A",
		TokSevInfo:        "#5B5F68",
		TokConfConfirmed:  "#88D4A5",
		TokConfLikely:     "#F4D47F",
		TokConfUnverified: "#9A9A9A",
		TokProvNeutral:    "#8B7BD8",
		TokProvOmniRoute:  "#8B7BD8",
		TokProvFreeLLM:    "#8B7BD8",
		TokProvAlt:        "#8B7BD8",
		TokProvMagenta:    "#8B7BD8",
		TokProvRose:       "#8B7BD8",
	},
	"light": {
		TokBg:             "#FFFFFF",
		TokPanel:          "#F5F5F5",
		TokText:           "#111111",
		TokDim:            "#5A5A5A",
		TokBorder:         "#5B4BB8",
		TokUserBar:        "#E8E8E8",
		TokAccent:         "#5B4BB8",
		TokAccentNeutral:  "#7B6CC8",
		TokSuccess:        "#15803D",
		TokWarning:        "#B45309",
		TokError:          "#B91C1C",
		TokBashBorder:     "#5B4BB8",
		TokAutoAccept:     "#E8E8E8",
		TokScopeOpen:      "#15803D",
		TokScopeClosed:    "#5A5A5A",
		TokScopeRefused:   "#B91C1C",
		TokSevCritical:    "#B91C1C",
		TokSevHigh:        "#B45309",
		TokSevMedium:      "#1D4ED8",
		TokSevLow:         "#5A5A5A",
		TokSevInfo:        "#6B6B6B",
		TokConfConfirmed:  "#15803D",
		TokConfLikely:     "#B45309",
		TokConfUnverified: "#5A5A5A",
		TokProvNeutral:    "#5B4BB8",
		TokProvOmniRoute:  "#5B4BB8",
		TokProvFreeLLM:    "#5B4BB8",
		TokProvAlt:        "#5B4BB8",
		TokProvMagenta:    "#5B4BB8",
		TokProvRose:       "#5B4BB8",
	},
	"dark-ansi": {
		TokBg:             "0",
		TokPanel:          "8",
		TokText:           "15",
		TokDim:            "7",
		TokBorder:         "1",
		TokUserBar:        "8",
		TokAccent:         "1",
		TokAccentNeutral:  "3",
		TokSuccess:        "10",
		TokWarning:        "11",
		TokError:          "9",
		TokBashBorder:     "1",
		TokAutoAccept:     "8",
		TokScopeOpen:      "10",
		TokScopeClosed:    "7",
		TokScopeRefused:   "9",
		TokSevCritical:    "9",
		TokSevHigh:        "11",
		TokSevMedium:      "12",
		TokSevLow:         "7",
		TokSevInfo:        "8",
		TokConfConfirmed:  "10",
		TokConfLikely:     "11",
		TokConfUnverified: "7",
		TokProvNeutral:    "1",
		TokProvOmniRoute:  "1",
		TokProvFreeLLM:    "1",
		TokProvAlt:        "1",
		TokProvMagenta:    "1",
		TokProvRose:       "1",
	},
	"light-ansi": {
		TokBg:             "15",
		TokPanel:          "7",
		TokText:           "0",
		TokDim:            "8",
		TokBorder:         "1",
		TokUserBar:        "7",
		TokAccent:         "1",
		TokAccentNeutral:  "3",
		TokSuccess:        "2",
		TokWarning:        "3",
		TokError:          "1",
		TokBashBorder:     "1",
		TokAutoAccept:     "7",
		TokScopeOpen:      "2",
		TokScopeClosed:    "8",
		TokScopeRefused:   "1",
		TokSevCritical:    "1",
		TokSevHigh:        "3",
		TokSevMedium:      "4",
		TokSevLow:         "8",
		TokSevInfo:        "8",
		TokConfConfirmed:  "2",
		TokConfLikely:     "3",
		TokConfUnverified: "8",
		TokProvNeutral:    "1",
		TokProvOmniRoute:  "1",
		TokProvFreeLLM:    "1",
		TokProvAlt:        "1",
		TokProvMagenta:    "1",
		TokProvRose:       "1",
	},
	"dark-daltonized": {
		TokBg:             "#000000",
		TokPanel:          "#1E1E1E",
		TokText:           "#FFFFFF",
		TokDim:            "#9A9A9A",
		TokBorder:         "#8B7BD8",
		TokUserBar:        "#383838",
		TokAccent:         "#8B7BD8",
		TokAccentNeutral:  "#9C8FE0",
		TokSuccess:        "#60A5FA",
		TokWarning:        "#F4D47F",
		TokError:          "#FB923C",
		TokBashBorder:     "#8B7BD8",
		TokAutoAccept:     "#383838",
		TokScopeOpen:      "#60A5FA",
		TokScopeClosed:    "#9A9A9A",
		TokScopeRefused:   "#FB923C",
		TokSevCritical:    "#FB923C",
		TokSevHigh:        "#F4D47F",
		TokSevMedium:      "#C3D4E8",
		TokSevLow:         "#9A9A9A",
		TokSevInfo:        "#5B5F68",
		TokConfConfirmed:  "#60A5FA",
		TokConfLikely:     "#F4D47F",
		TokConfUnverified: "#9A9A9A",
		TokProvNeutral:    "#8B7BD8",
		TokProvOmniRoute:  "#8B7BD8",
		TokProvFreeLLM:    "#8B7BD8",
		TokProvAlt:        "#8B7BD8",
		TokProvMagenta:    "#8B7BD8",
		TokProvRose:       "#8B7BD8",
	},
	"light-daltonized": {
		TokBg:             "#FFFFFF",
		TokPanel:          "#F5F5F5",
		TokText:           "#111111",
		TokDim:            "#5A5A5A",
		TokBorder:         "#5B4BB8",
		TokUserBar:        "#E8E8E8",
		TokAccent:         "#5B4BB8",
		TokAccentNeutral:  "#7B6CC8",
		TokSuccess:        "#1D4ED8",
		TokWarning:        "#B45309",
		TokError:          "#C2410C",
		TokBashBorder:     "#5B4BB8",
		TokAutoAccept:     "#E8E8E8",
		TokScopeOpen:      "#1D4ED8",
		TokScopeClosed:    "#5A5A5A",
		TokScopeRefused:   "#C2410C",
		TokSevCritical:    "#C2410C",
		TokSevHigh:        "#B45309",
		TokSevMedium:      "#1D4ED8",
		TokSevLow:         "#5A5A5A",
		TokSevInfo:        "#6B6B6B",
		TokConfConfirmed:  "#1D4ED8",
		TokConfLikely:     "#B45309",
		TokConfUnverified: "#5A5A5A",
		TokProvNeutral:    "#5B4BB8",
		TokProvOmniRoute:  "#5B4BB8",
		TokProvFreeLLM:    "#5B4BB8",
		TokProvAlt:        "#5B4BB8",
		TokProvMagenta:    "#5B4BB8",
		TokProvRose:       "#5B4BB8",
	},
}

// ThemeNames is the order /theme walks, darkest to lightest.
var ThemeNames = []string{"dark", "light", "dark-ansi", "light-ansi", "dark-daltonized", "light-daltonized"}

// themeName is the theme in force. A zero value means dark, which is what the
// tool has always looked like.
var themeName = "dark"

// themeFor returns the map for a name, falling back to dark rather than to an
// empty map: a missing theme should look wrong, not disappear.
func themeFor(name string) map[Token]string {
	if t, ok := Themes[name]; ok {
		return t
	}
	return Themes["dark"]
}

// tokenValue is the colour a token has in the theme in force.
func tokenValue(t Token) string {
	m := themeFor(themeName)
	if v, ok := m[t]; ok {
		return v
	}
	return Themes["dark"][t]
}
