package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/glamour/ansi"
	"github.com/charmbracelet/glamour/styles"
	"github.com/charmbracelet/lipgloss"
	xansi "github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
)

// Palette. Every value here comes from a token in the theme in force: this file
// names what a colour means, themes.go decides what it is. applyTheme rebuilds
// these when /theme changes the surface, which is why nothing else in the
// package holds a colour.
var (
	cBg        lipgloss.Color // page background
	cPanel     lipgloss.Color // inline code chip
	cBorder    lipgloss.Color // box border
	cBorder2   lipgloss.Color // active box border
	cText      lipgloss.Color // body text
	cDim       lipgloss.Color // secondary text, paths
	cFaint     lipgloss.Color // footer, muted detail
	cViolet    lipgloss.Color // the mark, and the brand ink
	cVioletDim lipgloss.Color
	cVioletLit lipgloss.Color // the product name
	cVioletShd lipgloss.Color
	cPupil     lipgloss.Color
	cCyan      lipgloss.Color // tool name and icon
	cGreen     lipgloss.Color // success mark and success text
	cRed       lipgloss.Color // error and critical only
	cAmber     lipgloss.Color // waiting, blocked, the switch line
	cBlue      lipgloss.Color
)

// applyTheme switches the whole surface to a named theme and rebuilds the
// styles once. Everything that draws reads these variables, so one call moves
// the entire interface, not one element.
func applyTheme(name string) {
	if _, ok := Themes[name]; !ok {
		name = "dark"
	}
	themeName = name
	cBg = lipgloss.Color(tokenValue(TokBg))
	cPanel = lipgloss.Color(tokenValue(TokPanel))
	cBorder = lipgloss.Color(tokenValue(TokBorder))
	cBorder2 = lipgloss.Color(tokenValue(TokBorder))
	cText = lipgloss.Color(tokenValue(TokText))
	cDim = lipgloss.Color(tokenValue(TokDim))
	cFaint = lipgloss.Color(tokenValue(TokSevInfo))
	cViolet = lipgloss.Color(tokenValue(TokAccent))
	cVioletLit = lipgloss.Color(tokenValue(TokAccentNeutral))
	cVioletDim = lipgloss.Color(tokenValue(TokAutoAccept))
	cVioletShd = lipgloss.Color(tokenValue(TokAutoAccept))
	cPupil = lipgloss.Color(tokenValue(TokBg))
	cCyan = lipgloss.Color(tokenValue(TokBorder))
	cGreen = lipgloss.Color(tokenValue(TokSuccess))
	cRed = lipgloss.Color(tokenValue(TokError))
	cAmber = lipgloss.Color(tokenValue(TokWarning))
	cBlue = lipgloss.Color(tokenValue(TokSevMedium))
	accentCur = cViolet
	sTitle = lipgloss.NewStyle().Foreground(accentCur).Bold(true)
	sDim = lipgloss.NewStyle().Foreground(cDim)
	sFaint = lipgloss.NewStyle().Foreground(cFaint)
	sText = lipgloss.NewStyle().Foreground(cText)
	sGreen = lipgloss.NewStyle().Foreground(cGreen)
	sRed = lipgloss.NewStyle().Foreground(cRed)
	sAmber = lipgloss.NewStyle().Foreground(cAmber)
	sCyan = lipgloss.NewStyle().Foreground(cCyan)
	sBlue = lipgloss.NewStyle().Foreground(cBlue)
	sUserBar = lipgloss.NewStyle().Foreground(accentCur)
	sBar = lipgloss.NewStyle().Background(lipgloss.Color(tokenValue(TokUserBar))).Foreground(cText)
	sKey = lipgloss.NewStyle().Foreground(cText).Background(darken(accentCur, 0.45)).Bold(true).Padding(0, 1)
	sHint = lipgloss.NewStyle().Foreground(cFaint)
}

// init builds the styles for the default theme, so a package that draws without
// asking for a theme looks like the tool always has rather than like nothing.
func init() { applyTheme("dark") }

// PaletteInk is the colour a token has in the theme in force, for the console
// screens that live outside this package. They draw the same surface, so they
// read the same tokens: a hex or an ANSI index written there would not follow
// /theme.
func PaletteInk(token string) lipgloss.Color {
	return lipgloss.Color(tokenValue(Token(token)))
}

// SeverityInk is the ink a severity is drawn in, and SeverityBadge is the letter
// and shape that carry the order when the colour cannot.
func SeverityInk(sev string) lipgloss.Color { return severityColor(sev) }

func SeverityBadge(sev string) string {
	return SeverityGlyph(sev) + SeverityMark(sev)
}

// severityColor is the ink a severity is drawn in.
func severityColor(sev string) lipgloss.Color {
	return lipgloss.Color(tokenValue(severityToken(sev)))
}

// accentCur is the live accent: the provider colour at rest, the heat-ramp
// colour while a model is thinking. Everything that wears the accent reads it
// through this, so the ramp moves the whole interface, not one element.
var accentCur = lipgloss.Color(tokenValue(TokAccent))

func accent() lipgloss.Color { return accentCur }

func setAccent(c lipgloss.Color) {
	if c == accentCur {
		return
	}
	accentCur = c
	sTitle = lipgloss.NewStyle().Foreground(accentCur).Bold(true)
	sUserBar = lipgloss.NewStyle().Foreground(accentCur)
	sKey = lipgloss.NewStyle().Foreground(cText).Background(darken(accentCur, 0.45)).Bold(true).Padding(0, 1)
}

func lighten(c lipgloss.Color, t float64) lipgloss.Color {
	return hexOf(mixLCh(labOf(c), labOf(lipgloss.Color(tokenValue(TokText))), t))
}

func darken(c lipgloss.Color, t float64) lipgloss.Color {
	return hexOf(mixLCh(labOf(c), labOf(lipgloss.Color(tokenValue(TokBg))), t))
}

func mixRGB(c lipgloss.Color, target string, t float64) lipgloss.Color {
	r1, g1, b1 := hexRGB(string(c))
	r2, g2, b2 := hexRGB(target)
	mix := func(a, b float64) int { return int((a+(b-a)*t)*255 + 0.5) }
	return lipgloss.Color(fmt.Sprintf("#%02X%02X%02X", mix(r1, r2), mix(g1, g2), mix(b1, b2)))
}

var (
	sTitle   = lipgloss.NewStyle().Foreground(cViolet).Bold(true)
	sDim     = lipgloss.NewStyle().Foreground(cDim)
	sFaint   = lipgloss.NewStyle().Foreground(cFaint)
	sText    = lipgloss.NewStyle().Foreground(cText)
	sGreen   = lipgloss.NewStyle().Foreground(cGreen)
	sRed     = lipgloss.NewStyle().Foreground(cRed)
	sAmber   = lipgloss.NewStyle().Foreground(cAmber)
	sCyan    = lipgloss.NewStyle().Foreground(cCyan)
	sBlue    = lipgloss.NewStyle().Foreground(cBlue)
	sUserBar = lipgloss.NewStyle().Foreground(cViolet)
	sBar     = lipgloss.NewStyle().Background(lipgloss.Color(tokenValue(TokUserBar))).Foreground(cText)
	sKey     = lipgloss.NewStyle().Foreground(lipgloss.Color(tokenValue(TokText))).Background(lipgloss.Color(tokenValue(TokAutoAccept))).Bold(true).Padding(0, 1)
	sHint    = lipgloss.NewStyle().Foreground(cFaint)
)

// glyphs: plain UTF-8, no nerd-font dependency, works in Termux.
const (
	gSpark   = "✦"
	gTool    = "⚙"
	gEdit    = "✎"
	gRoute   = "↻"
	gCheck   = "✓"
	gCross   = "✗"
	gPreview = "◇"
	gBullet  = "●"
	gRing    = "○"
	gArrow   = "→"
	gDot     = "·"
	gBar     = "▌"
	gChevron = "❯"
	gCorner  = "└"
	gBulletF = "●"
)

func markdownStyle() ansi.StyleConfig {
	// Dracula is the layout we borrow (margins, prefixes, list markers) but
	// not a single colour: every ink here comes from PALETTE.md, so the body
	// of an answer is the same white as the rest of the screen and the code
	// is the tool cyan, not Dracula's off-white and mint.
	st := styles.DraculaStyleConfig
	zero := uint(0)
	one := uint(1)
	st.Document.Margin = &zero
	st.Document.Indent = &zero
	st.Document.Color = strptr(string(cText))
	st.Paragraph.Margin = &zero
	st.H1.Margin = &zero
	st.H2.Margin = &zero
	st.H3.Margin = &zero
	st.Heading.Margin = &zero
	st.List.Indent = &one
	st.List.Margin = &zero
	st.List.Color = strptr(string(cText))
	st.CodeBlock.Margin = &zero
	st.CodeBlock.Indent = &zero
	st.CodeBlock.BackgroundColor = strptr(string(cPanel))
	st.CodeBlock.Color = strptr(string(cText))
	// No chroma: its own theme would put its palette back on every keyword.
	// Code reads as text in the panel colour instead.
	st.CodeBlock.Chroma = nil
	st.Code.Margin = &zero
	st.Code.BackgroundColor = strptr(string(cPanel))
	st.Code.Color = strptr(string(cCyan))
	st.Heading.Color = strptr(string(cVioletLit))
	st.H1.Color = strptr(string(cVioletLit))
	st.H2.Color = strptr(string(cVioletLit))
	st.H3.Color = strptr(string(cViolet))
	st.Link.Color = strptr(string(cBorder))
	st.LinkText.Color = strptr(string(cBorder))
	st.Image.Color = strptr(string(cBorder))
	st.ImageText.Color = strptr(string(cBorder))
	st.Item.Color = strptr(string(cDim))
	st.Enumeration.Color = strptr(string(cDim))
	st.Strong.Color = strptr(string(cText))
	st.Emph.Color = strptr(string(cViolet))
	st.BlockQuote.Color = strptr(string(cDim))
	st.HorizontalRule.Color = strptr(string(cPanel))
	return st
}

func strptr(s string) *string { return &s }

var mdRenderer *glamour.TermRenderer
var mdRendererWidth int

// renderMarkdown renders finished assistant text. It is cached per width.
func renderMarkdown(md string, width int) string {
	if width < 20 {
		width = 20
	}
	if mdRenderer == nil || mdRendererWidth != width {
		r, err := glamour.NewTermRenderer(
			glamour.WithStyles(markdownStyle()),
			glamour.WithWordWrap(width),
			glamour.WithPreservedNewLines(),
			glamour.WithColorProfile(termenv.TrueColor),
		)
		if err != nil {
			return md
		}
		mdRenderer = r
		mdRendererWidth = width
	}
	out, err := mdRenderer.Render(md)
	if err != nil {
		return md
	}
	out = strings.Trim(out, "\n")
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " ")
	}
	return strings.Join(lines, "\n")
}

// wrap wraps plain text to width, preserving explicit newlines.
func wrap(s string, width int) []string {
	if width < 10 {
		width = 10
	}
	var out []string
	for _, para := range strings.Split(s, "\n") {
		if para == "" {
			out = append(out, "")
			continue
		}
		line := ""
		for _, word := range strings.Split(para, " ") {
			if line == "" {
				line = word
				continue
			}
			if lipgloss.Width(line)+1+lipgloss.Width(word) <= width {
				line += " " + word
			} else {
				out = append(out, line)
				line = word
			}
		}
		out = append(out, line)
	}
	return out
}

// box draws a rounded box with an inline title and right-aligned status.
func boxTop(title, right string, width int) string {
	bs := lipgloss.NewStyle().Foreground(lipgloss.Color(tokenValue(TokAutoAccept)))
	rightPart := bs.Render("─╮")
	if right != "" {
		rightPart = " " + right + " " + bs.Render("─╮")
	}
	left := bs.Render("╭─ ") + title + " "
	fill := width - lipgloss.Width(left) - lipgloss.Width(rightPart)
	if fill < 2 {
		// Not enough room for the status: drop it and retry with the title only.
		if right != "" {
			return boxTop(title, "", width)
		}
		left = truncate(left, width-3)
		fill = width - lipgloss.Width(left) - lipgloss.Width(rightPart)
		if fill < 0 {
			fill = 0
		}
	}
	return left + bs.Render(strings.Repeat("─", fill)) + rightPart
}

func boxRow(content string, width int) string {
	bs := lipgloss.NewStyle().Foreground(lipgloss.Color(tokenValue(TokAutoAccept)))
	inner := width - 4
	if inner < 4 {
		inner = 4
	}
	cw := lipgloss.Width(content)
	if cw > inner {
		content = truncate(content, inner)
		cw = lipgloss.Width(content)
	}
	pad := strings.Repeat(" ", inner-cw)
	return bs.Render("│") + " " + content + pad + " " + bs.Render("│")
}

func boxBottom(width int) string {
	bs := lipgloss.NewStyle().Foreground(lipgloss.Color(tokenValue(TokAutoAccept)))
	inner := width - 2
	if inner < 2 {
		inner = 2
	}
	return bs.Render("╰" + strings.Repeat("─", inner) + "╯")
}

// truncate cuts to w display cells. It walks escape sequences instead of
// counting runes, so a styled string is never sliced mid-sequence: that used to
// leave the terminal in a half-applied colour and pushed the input box off the
// screen at 52 columns.
func truncate(s string, w int) string {
	if lipgloss.Width(s) <= w {
		return s
	}
	if w <= 1 {
		return xansi.Truncate(s, w, "")
	}
	return xansi.Truncate(s, w-1, "") + "…"
}

func padRight(s string, w int) string {
	d := w - lipgloss.Width(s)
	if d <= 0 {
		return s
	}
	return s + strings.Repeat(" ", d)
}

func fmtTokens(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
	case n >= 1000:
		return fmt.Sprintf("%.1fk", float64(n)/1000)
	default:
		return fmt.Sprintf("%d", n)
	}
}

func fmtDur(d float64) string {
	switch {
	case d <= 0:
		return "0s"
	case d < 1:
		return fmt.Sprintf("%dms", int(d*1000))
	case d < 10:
		return fmt.Sprintf("%.1fs", d)
	case d < 60:
		return fmt.Sprintf("%.0fs", d)
	default:
		m := int(d) / 60
		sec := int(d) % 60
		if m >= 60 {
			h := m / 60
			if m%60 == 0 {
				return fmt.Sprintf("%dh", h)
			}
			return fmt.Sprintf("%dh %02dm", h, m%60)
		}
		if sec == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm %02ds", m, sec)
	}
}

// bar renders a 0..1 progress bar.
func bar(frac float64, width int) string {
	if frac < 0 {
		frac = 0
	}
	if frac > 1 {
		frac = 1
	}
	filled := int(float64(width) * frac)
	col := cGreen
	if frac > 0.85 {
		col = cRed
	} else if frac > 0.65 {
		col = cAmber
	}
	on := lipgloss.NewStyle().Foreground(col).Render(strings.Repeat("█", filled))
	off := lipgloss.NewStyle().Foreground(lipgloss.Color(tokenValue(TokSevInfo))).Render(strings.Repeat("░", width-filled))
	return on + off
}

// wordmark is EINO in the ANSI Shadow figlet face. Real lettering from a real
// typeface: solid block stems with a box-drawing shadow, 30 columns by 6 rows,
// the widest face that still sits comfortably inside 52 columns.
var wordmarkRows = []string{
	"\u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2557\u2588\u2588\u2557\u2588\u2588\u2588\u2557   \u2588\u2588\u2557 \u2588\u2588\u2588\u2588\u2588\u2588\u2557",
	"\u2588\u2588\u2554\u2550\u2550\u2550\u2550\u255d\u2588\u2588\u2551\u2588\u2588\u2588\u2588\u2557  \u2588\u2588\u2551\u2588\u2588\u2554\u2550\u2550\u2550\u2588\u2588\u2557",
	"\u2588\u2588\u2588\u2588\u2588\u2557  \u2588\u2588\u2551\u2588\u2588\u2554\u2588\u2588\u2557 \u2588\u2588\u2551\u2588\u2588\u2551   \u2588\u2588\u2551",
	"\u2588\u2588\u2554\u2550\u2550\u255d  \u2588\u2588\u2551\u2588\u2588\u2551\u255a\u2588\u2588\u2557\u2588\u2588\u2551\u2588\u2588\u2551   \u2588\u2588\u2551",
	"\u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2557\u2588\u2588\u2551\u2588\u2588\u2551 \u255a\u2588\u2588\u2588\u2588\u2551\u255a\u2588\u2588\u2588\u2588\u2588\u2588\u2554\u255d",
	"\u255a\u2550\u2550\u2550\u2550\u2550\u2550\u255d\u255a\u2550\u255d\u255a\u2550\u255d  \u255a\u2550\u2550\u2550\u255d \u255a\u2550\u2550\u2550\u2550\u2550\u255d ",
}

func wordmark() []string {
	stem := lipgloss.NewStyle().Foreground(accentCur)
	shadow := lipgloss.NewStyle().Foreground(mixRGB(accentCur, tokenValue(TokBg), 0.55))
	out := make([]string, 0, len(wordmarkRows))
	for _, row := range wordmarkRows {
		row = strings.TrimRight(row, " ")
		var sb strings.Builder
		for _, r := range row {
			switch {
			case r >= '\u2550' && r <= '\u256c': // box-drawing: the drop shadow
				sb.WriteString(shadow.Render(string(r)))
			case r == '\u2588':
				sb.WriteString(stem.Render(string(r)))
			default:
				sb.WriteString(string(r))
			}
		}
		out = append(out, sb.String())
	}
	return out
}

func center(s string, w int) string {
	pad := (w - lipgloss.Width(s)) / 2
	if pad < 0 {
		pad = 0
	}
	return strings.Repeat(" ", pad) + s
}
