package tui

// Token is a semantic colour name. Nothing in the interface names a colour:
// it names what the colour means, and the theme decides the value. That is what
// makes /theme able to change the whole surface in one session, and what keeps
// hex out of every file but this one and themes.go.
type Token string

const (
	// Surface.
	TokText    Token = "text"
	TokDim     Token = "text.dim"
	TokBg      Token = "bg"
	TokPanel   Token = "panel"
	TokBorder  Token = "border"
	TokUserBar Token = "userbar" // the filled bar behind the operator's own message

	// Meaning.
	TokAccent        Token = "accent"
	TokAccentNeutral Token = "accent.neutral" // the second station of the thinking ramp
	TokSuccess       Token = "success"
	TokWarning       Token = "warning"
	TokError         Token = "error" // red, the same ink as sev.critical

	// Surfaces that are not the page.
	TokBashBorder Token = "bash.border"
	TokAutoAccept Token = "autoaccept"

	// Scope states. Colour is never the only carrier: the screen prints
	// ● open, ◐ closed, ✕ refused beside these.
	TokScopeOpen    Token = "scope.open"
	TokScopeClosed  Token = "scope.closed"
	TokScopeRefused Token = "scope.refused"

	// Severity. The letter and the shape carry the order; these only agree
	// with it.
	TokSevCritical Token = "sev.critical"
	TokSevHigh     Token = "sev.high"
	TokSevMedium   Token = "sev.medium"
	TokSevLow      Token = "sev.low"
	TokSevInfo     Token = "sev.info"

	// Provider accents. One per provider, never re-derived; they are identity,
	// not meaning, but they are still colours and so they live in the theme.
	TokProvNeutral   Token = "provider.neutral"
	TokProvOmniRoute Token = "provider.omniroute"
	TokProvFreeLLM   Token = "provider.freellmapi"
	TokProvAlt       Token = "provider.alt"
	TokProvMagenta   Token = "provider.magenta"
	TokProvRose      Token = "provider.rose"

	// Confidence.
	TokConfConfirmed  Token = "conf.confirmed"
	TokConfLikely     Token = "conf.likely"
	TokConfUnverified Token = "conf.unverified"
)

// Tokens is every token the interface may ask for. A theme missing one is a
// theme that would panic on a screen nobody tested, so the test walks this list
// against all six.
var Tokens = []Token{
	TokText, TokDim, TokBg, TokPanel, TokBorder, TokUserBar,
	TokAccent, TokAccentNeutral, TokSuccess, TokWarning, TokError,
	TokBashBorder, TokAutoAccept,
	TokScopeOpen, TokScopeClosed, TokScopeRefused,
	TokSevCritical, TokSevHigh, TokSevMedium, TokSevLow, TokSevInfo,
	TokConfConfirmed, TokConfLikely, TokConfUnverified,
	TokProvNeutral, TokProvOmniRoute, TokProvFreeLLM, TokProvAlt, TokProvMagenta, TokProvRose,
}

// SeverityGlyph is the letter a finding carries beside its colour, and
// SeverityMark its shape. Order reads from these when the reader cannot tell red
// from green.
func SeverityGlyph(sev string) string {
	switch sev {
	case "critical":
		return "C"
	case "high":
		return "H"
	case "medium":
		return "M"
	case "low":
		return "L"
	}
	return "I"
}

func SeverityMark(sev string) string {
	switch sev {
	case "critical":
		return "◆"
	case "high":
		return "▲"
	case "medium":
		return "■"
	case "low":
		return "▽"
	}
	return "·"
}

// severityToken is the token a severity takes its colour from. The heat ramp
// never reaches these: a finding's colour is its severity, and red on a finding
// means danger rather than "thought for a while".
func severityToken(sev string) Token {
	switch sev {
	case "critical":
		return TokSevCritical
	case "high":
		return TokSevHigh
	case "medium":
		return TokSevMedium
	case "low":
		return TokSevLow
	}
	return TokSevInfo
}

// ScopeMark is the scope state as a shape: ● open, ◐ closed, ✕ refused.
func ScopeMark(state string) string {
	switch state {
	case "open":
		return "●"
	case "closed":
		return "◐"
	}
	return "✕"
}
