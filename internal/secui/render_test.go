package secui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"testing"

	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/muesli/termenv"

	"github.com/charmbracelet/lipgloss"
)

func init() { lipgloss.SetColorProfile(termenv.Ascii) }

func sampleConsole() (*Console, sec.Finding) {
	c := &Console{
		Engagement: "VAmPI bench", Targets: []string{"127.0.0.1"}, Window: "2026-12-11 → 2026-12-25",
		AuditHead: "8ad4ddb7e33e",
		Runs: []Run{
			{Seq: 5, Class: "proof.bola", Target: "127.0.0.1:5000", Outcome: sec.OutcomeConfirmed, Requests: 3},
			{Seq: 10, Class: "proof.headers", Target: "127.0.0.1:5000", Outcome: sec.OutcomeObserved, Requests: 1},
		},
	}
	pr := &sec.ProofRecord{
		Class: "proof.bola", BudgetUsed: 3, AuditSeqs: []int64{2, 3, 4},
		Request:    sec.ProofRequest{Method: "GET", URL: "http://127.0.0.1:5000/books/v1/alice-book", Note: "as an account that does not own the record"},
		Control:    sec.ProofRequest{Method: "GET", URL: "http://127.0.0.1:5000/books/v1/alice-book", Note: "anonymous, no session"},
		Response:   sec.ProofResponse{Status: 200, Length: 66, Hash: "73cc36c3e6c144dfd2ad9b3a4acb7448"},
		ControlRes: sec.ProofResponse{Status: 401, Length: 119, Hash: "7b40c796674ea828be23cd0eb561afb708"},
		Replay:     "curl -sSi -H 'Authorization: <session A>' 'http://127.0.0.1:5000/books/v1/alice-book'",
		Observed:   "the account bob received the record owned by alice",
	}
	f := sec.Finding{
		ID: "F-ee59d9c6", Title: "proof.bola proved on 127.0.0.1/books/v1/alice-book",
		Severity: "high", Confidence: "confirmed", At: "2026-12-11T09:50:57Z",
		Detail: "the account \"bob\" received the record owned by \"alice\" with 200", Proof: pr,
	}
	return c, f
}

// The frame is the screen: exactly h lines, none wider than w, at every size a
// terminal actually has. A frame that is one line too tall scrolls the terminal
// and the operator loses the bottom of it.
func TestFramesAreExactlyTheScreenAtEverySize(t *testing.T) {
	c, f := sampleConsole()
	for _, size := range [][2]int{{80, 24}, {120, 40}, {52, 30}, {40, 10}} {
		w, h := size[0], size[1]
		for name, frame := range map[string]string{
			"run":     RenderRun(c, w, h),
			"finding": RenderFinding(c, f, w, h),
		} {
			lines := strings.Split(frame, "\n")
			if len(lines) != h {
				t.Errorf("%s at %dx%d has %d lines, want %d", name, w, h, len(lines), h)
			}
			for i, line := range lines {
				if got := lipgloss.Width(line); got > w {
					t.Errorf("%s at %dx%d: line %d is %d columns wide: %q", name, w, h, i+1, got, line)
				}
			}
		}
	}
}

// The finding screen is the product's argument: the values a client would ask
// for have to be on it, and they have to be the record's own values.
func TestFindingScreenCarriesTheEvidenceItself(t *testing.T) {
	c, f := sampleConsole()
	for _, size := range [][2]int{{80, 24}, {120, 40}} {
		// A wrapped line is still on the screen: compare with the whitespace
		// collapsed, so the test is about what the screen carries, not where it
		// breaks a phrase.
		frame := strings.Join(strings.Fields(RenderFinding(c, f, size[0], size[1])), " ")
		for _, want := range []string{
			"http://127.0.0.1:5000/books/v1/alice-book", // the request
			"anonymous, no session",                     // the control, and what makes it a control
			"200, 66 bytes",                             // what came back
			"401, 119 bytes",                            // what the baseline came back with
			"73cc36c3e6c144df",                          // the response hash
			"7b40c796674ea828",                          // the baseline hash
			"2, 3, 4",                                   // the audit sequence numbers
			"curl -sSi",                                 // the replay command
		} {
			if !strings.Contains(frame, want) {
				t.Errorf("at %dx%d the finding screen does not carry %q", size[0], size[1], want)
			}
		}
	}
}

// The run screen is what an operator watches: one row per proof, its verdict,
// and what it cost.
func TestRunScreenShowsEveryRunWithItsVerdict(t *testing.T) {
	c, _ := sampleConsole()
	frame := RenderRun(c, 80, 24)
	for _, want := range []string{"proof.bola", "confirmed", "proof.headers", "observed", "3", "1"} {
		if !strings.Contains(frame, want) {
			t.Errorf("the run screen does not show %q", want)
		}
	}
	if !strings.Contains(frame, "audit head 8ad4ddb7e33e") {
		t.Error("the run screen does not carry the audit head")
	}
}

// The keys have to be wired, not drawn: down moves the cursor, enter opens the
// finding the selected run stored, esc goes back, and q quits.
func TestConsoleKeysDriveTheScreens(t *testing.T) {
	c, f := sampleConsole()
	c.Findings = []sec.Finding{f}
	a := &App{C: c, W: 80, H: 24, Screen: ScreenRun}
	a.W, a.H = 80, 24
	if !strings.Contains(a.View(), "proof.headers") {
		t.Fatal("the run screen does not show the runs")
	}
	// The newest run is first in the cursor; the older one is one step down.
	a.Update(tea.KeyMsg{Type: tea.KeyDown})
	if a.cursor != 1 {
		t.Fatalf("down did not move the cursor: %d", a.cursor)
	}
	a.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if a.open == nil {
		t.Fatal("enter did not open a finding")
	}
	if !strings.Contains(a.View(), "F-ee59d9c6") {
		t.Fatal("the finding screen did not open")
	}
	a.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if a.open != nil {
		t.Fatal("esc did not go back to the run screen")
	}
	if _, cmd := a.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")}); cmd == nil {
		t.Fatal("q did not ask the program to quit")
	}
}

// Three screens naming one target three ways is the defect this pins: the run
// row and the finding header name the same host:port and path.
func TestOneTargetHasOneName(t *testing.T) {
	c, f := sampleConsole()
	c.Runs[0].URL = "http://127.0.0.1:5000/books/v1/alice-book"
	row := RenderRun(c, 120, 40)
	if !strings.Contains(row, "127.0.0.1:5000/books/v1/alice-book") {
		t.Fatalf("the run row does not carry the full identity:\n%s", row)
	}
	head := RenderFinding(c, f, 120, 40)
	if !strings.Contains(head, "proof.bola proved on 127.0.0.1:5000/books/v1/alice-book") {
		t.Fatalf("the finding header does not carry the full identity:\n%s", head)
	}
}

// A retest line may only appear when a retest record exists, and it must carry
// the retest's time. The proof's own timestamp is not a retest.
func TestRetestLineNeedsARetestRecord(t *testing.T) {
	c, f := sampleConsole()
	if got := RenderFinding(c, f, 120, 40); !strings.Contains(got, "not retested yet") {
		t.Fatalf("with no retest record the screen must say so:\n%s", got)
	}
	c.Retests = []sec.RetestResult{{FindingID: f.ID, Verdict: "confirmed", RetestedAt: "2026-12-12T08:00:00Z", Reason: "the same request still produces the effect: the account \"bob\" received the record owned by \"alice\" with 200"}}
	got := RenderFinding(c, f, 120, 40)
	if !strings.Contains(got, "retested 2026-12-12T08:00:00Z") {
		t.Fatalf("the retest line does not carry the retest's own time:\n%s", got)
	}
	if !strings.Contains(got, "the effect still reproduces") {
		t.Fatalf("the retest line has no evidence:\n%s", got)
	}
	// The screen does not explain the coincidence; the record holds it.
	if strings.Contains(got, "same second") {
		t.Fatalf("the retest line explains itself on the screen:\n%s", got)
	}
}

// The audit chain fills the rest of the tall screen: each seq, its hash and the
// hash it chained onto, and the head of the chain matches the footer.
func TestAuditChainFillsTheTallScreen(t *testing.T) {
	c, f := sampleConsole()
	c.Audit = []AuditRow{
		{Seq: 2, Kind: "request", Hash: "dcdd1d62d2c74d24", Prev: "f411ea58b1840a96"},
		{Seq: 3, Kind: "request", Hash: "200c61b6eb9f9c0b", Prev: "dcdd1d62d2c74d24"},
		{Seq: 4, Kind: "result", Hash: "8ad4ddb7e33e05d3", Prev: "200c61b6eb9f9c0b"},
	}
	c.AuditHead = "8ad4ddb7e33e"
	got := RenderFinding(c, f, 120, 40)
	for _, want := range []string{"audit chain", "seq 2", "prev f411ea58b1840a96", "seq 4", "8ad4ddb7e33e05d3"} {
		if !strings.Contains(got, want) {
			t.Fatalf("the chain is missing %q:\n%s", want, got)
		}
	}
	// At 80x24 there is no room for the chain and the five facts stay.
	if small := RenderFinding(c, f, 80, 24); strings.Contains(small, "audit chain") {
		t.Fatalf("the chain took the room the proof needs at 80x24:\n%s", small)
	}
}

// The request-count column says "reqs" at every width where it fits, and the
// fallback only fires where it does not.
func TestRequestColumnHeaderFitsItsColumn(t *testing.T) {
	c, _ := sampleConsole()
	for _, w := range []int{80, 120} {
		head := strings.Split(RenderRun(c, w, 40), "\n")[3]
		if !strings.Contains(head, "reqs") {
			t.Fatalf("at %d columns the header is not reqs: %q", w, head)
		}
	}
}
