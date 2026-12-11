package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
)

// newThinkingModel is a model in the middle of a turn with a pinned clock, so
// the ramp can be driven a minute forward without sleeping for a minute.
func newThinkingModel() (*Model, *time.Time) {
	now := time.Now()
	m := &Model{provider: "omniroute", busy: true, width: 80, height: 24}
	m.nowFn = func() time.Time { return now }
	m.setStatus("thinking")
	return m, &now
}

// TestThinkingRampOnModel drives the real Model through a thinking turn: the
// heat must climb with the clock, never walk back, and land on the stations the
// ramp names.
func TestThinkingRampOnModel(t *testing.T) {
	m, now := newThinkingModel()
	base := accentFor("omniroute")
	prev := -1.0
	var seen []string
	for i := 0; i < 20; i++ {
		*now = now.Add(time.Second)
		m.Update(tickMsg(*now))
		if m.heat < prev {
			t.Fatalf("heat went backwards at %ds: %v then %v", i+1, prev, m.heat)
		}
		prev = m.heat
		seen = append(seen, string(m.accentColor()))
	}
	if prev <= 0 {
		t.Fatalf("heat never left zero over twenty seconds of silence")
	}
	if string(m.accentColor()) == string(base) {
		t.Fatalf("the accent is still the provider colour after twenty seconds")
	}
	if m.heatChanges > heatSteps {
		t.Fatalf("the accent changed %d times, want at most %d", m.heatChanges, heatSteps)
	}

	// Tokens carry the rest of the climb: silence alone tops out at its 0.65
	// weight, and a turn that says something can still reach the cap.
	m.thinkTokens = 2000
	m.Update(tickMsg(*now))
	if m.heat != 1 {
		t.Fatalf("heat with twenty seconds and two thousand tokens is %v, want 1", m.heat)
	}
	if got, want := m.accentColor(), lipgloss.Color(tokenValue(TokError)); got != want {
		t.Fatalf("a saturated ramp is %v, want the error token %v", got, want)
	}

	// And it stays there: the cap is a cap, not a pulse.
	for i := 0; i < 40; i++ {
		*now = now.Add(time.Second)
		m.Update(tickMsg(*now))
		if m.heat != 1 {
			t.Fatalf("heat left the cap at %ds: %v", 21+i, m.heat)
		}
	}
}

// A turn that never streams anything is not thinking as far as the interface can
// tell, and after fifteen seconds the label has to stop claiming it is.
func TestSilenceSaysWaitingAndTheLabelCarriesNumbers(t *testing.T) {
	m, now := newThinkingModel()
	if got := m.thinkingLabel(); got != "thinking · 0s" {
		t.Fatalf("label at the start is %q", got)
	}
	*now = now.Add(12 * time.Second)
	m.thinkTokens = 900
	if got := m.thinkingLabel(); got != "thinking · 12s · 900 tok" {
		t.Fatalf("label with tokens is %q, want the numbers in it", got)
	}
	m.thinkTokens = 0
	*now = now.Add(4 * time.Second)
	if got := m.thinkingLabel(); got != "waiting on the model · 16s" {
		t.Fatalf("label after sixteen silent seconds is %q, want the waiting wording", got)
	}
}

// One change a second at most, and never more than the ramp's resolution over
// the whole climb, however often the frame ticks.
func TestTheRampDoesNotRepaintEveryFrame(t *testing.T) {
	m, now := newThinkingModel()
	for i := 0; i < 1200; i++ { // sixty seconds, twenty ticks a second
		*now = now.Add(50 * time.Millisecond)
		m.Update(tickMsg(*now))
	}
	if m.heatChanges > heatSteps {
		t.Fatalf("the accent changed %d times over a minute, want at most %d", m.heatChanges, heatSteps)
	}
	if m.heatChanges < 8 {
		t.Fatalf("the accent changed only %d times; that is not a ramp", m.heatChanges)
	}
}

// An approval screen holds the ramp at amber. Where the operator has to decide,
// red has to mean one thing.
func TestApprovalScreenCapsTheRampAtAmber(t *testing.T) {
	m, now := newThinkingModel()
	m.thinkTokens = 5000
	*now = now.Add(30 * time.Second)
	m.pending = &block{kind: bTool, decided: ""}
	m.Update(tickMsg(*now))
	if got, want := m.accentColor(), lipgloss.Color(tokenValue(TokWarning)); got != want {
		t.Fatalf("accent with an approval open is %v, want the amber token %v", got, want)
	}
	if m.heat > heatApprovalCap {
		t.Fatalf("heat with an approval open is %v, want it capped at %v", m.heat, heatApprovalCap)
	}
	// Once it is answered the ramp is free again.
	m.pending.decided = "yes"
	m.Update(tickMsg(*now))
	if got, want := m.accentColor(), lipgloss.Color(tokenValue(TokError)); got != want {
		t.Fatalf("accent after the answer is %v, want the ramp's own colour %v", got, want)
	}
}

// The status row is where the label is read, so the numbers have to survive
// into the frame and not only into the method.
func TestStatusRowShowsTheThinkingLabel(t *testing.T) {
	m, now := newThinkingModel()
	m.thinkTokens = 900
	*now = now.Add(12 * time.Second)
	row := m.statusView(52)
	if !strings.Contains(row, "900 tok") || !strings.Contains(row, "12s") {
		t.Fatalf("the status row does not carry the numbers: %q", row)
	}
}
