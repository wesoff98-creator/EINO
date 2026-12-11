package secui

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/sec"

	tea "github.com/charmbracelet/bubbletea"
)

// The three new screens are frames like the other two: exactly h lines, none
// wider than w, at every size a terminal actually has.
func TestNewScreensAreFrames(t *testing.T) {
	engs := []Engagement{{Name: "VAmPI smoothness", Dir: "/x", Targets: "127.0.0.1", Window: "2026-12-11 → 2026-12-25", Signed: true, SignedAt: "2026-12-11T09:50:57Z", AuthorizedBy: "smoothness run", Findings: 1, Runs: 2, AuditHead: "8ad4ddb7e33e05d3", LastAt: "2026-12-11T09:50:57Z"}}
	sc := ScopeView{Engagement: "VAmPI smoothness", Targets: []string{"127.0.0.1"}, Techniques: []string{"web"}, Classes: []string{"proof.bola", "proof.headers"}, StartsAt: "2026-12-11", EndsAt: "2026-12-25", AuthorizedBy: "smoothness run", Signed: true, SignedAt: "2026-12-11T11:50:57+02:00", RecordSeq: 1, RecordHMAC: "909039792694cec4e9d7fa97ef3519c0", ScopeSHA: "add30cc5070fda34cc0efe5b5cd71472", MaxAgeDays: 90, DaysLeft: 89}
	ex := ExportView{Engagement: "VAmPI smoothness", Set: "20261211-115057", Dir: "/x/reports", Files: []ExportFile{{Name: "a.md", Bytes: 9215, SHA: "711622030b2ee712aa", Sections: 14, Mod: "2026-12-11T11:50:57+02:00"}, {Name: "a.html", Bytes: 26679, SHA: "1576e5c18a907ebcbb", Sections: 15}, {Name: "a.json", Bytes: 13194, SHA: "07ed90657ef54d7dcc"}}, Findings: 1, Runs: 2, AuditHd: "8ad4ddb7e33e05d3", Command: "eino sec report --dir /x --lang ar"}
	for _, size := range [][2]int{{80, 24}, {120, 40}, {52, 30}, {40, 10}} {
		w, h := size[0], size[1]
		for name, frame := range map[string]string{
			"engagements": RenderEngagements(engs, 0, w, h),
			"scope":       RenderScope(sc, w, h),
			"export":      RenderExport(ex, w, h),
		} {
			lines := strings.Split(frame, "\n")
			if len(lines) != h {
				t.Errorf("%s at %dx%d has %d lines, want %d", name, w, h, len(lines), h)
			}
			for i, line := range lines {
				if got := len([]rune(stripAnsi(line))); got > w {
					t.Errorf("%s at %dx%d: line %d is %d columns: %q", name, w, h, i+1, got, line)
				}
			}
		}
	}
}

func stripAnsi(s string) string { return ansiStrip(s) }

// A scope nobody signed must say so on the line an operator reads first, and
// must not print a signature it does not have.
func TestUnsignedScopeSaysItAuthorizesNothing(t *testing.T) {
	sc := ScopeView{Engagement: "draft one", Targets: []string{"10.0.0.5"}, Classes: []string{"proof.bola"}, StartsAt: "2026-12-11", EndsAt: "2026-12-25", Draft: true}
	got := RenderScope(sc, 80, 24)
	if !strings.Contains(got, "DRAFT") || !strings.Contains(got, "NOT SIGNED") {
		t.Fatalf("an unsigned scope does not say it is unsigned:\n%s", got)
	}
	if strings.Contains(got, "record") && strings.Contains(got, "hmac") {
		t.Fatalf("an unsigned scope printed a signature record:\n%s", got)
	}
	if !strings.Contains(got, "eino sec confirm") {
		t.Fatalf("an unsigned scope does not say how to sign it:\n%s", got)
	}
}

// The list must never show a draft as signed, and must carry who authorized it.
func TestEngagementListMarksDrafts(t *testing.T) {
	engs := []Engagement{
		{Name: "signed one", Signed: true, SignedAt: "2026-12-11T09:50:57Z", AuthorizedBy: "Ahmed"},
		{Name: "draft one", Signed: false},
	}
	got := RenderEngagements(engs, 0, 120, 40)
	if !strings.Contains(got, "DRAFT, not signed") {
		t.Fatalf("the list does not mark the unsigned engagement:\n%s", got)
	}
	if !strings.Contains(got, "by nobody yet") {
		t.Fatalf("the list does not say a draft has no authorizer:\n%s", got)
	}
	if !strings.Contains(got, "by Ahmed") {
		t.Fatalf("the list does not say who signed:\n%s", got)
	}
}

// The keys move between all five screens, and esc walks back the way it came.
func TestKeysReachAllFiveScreens(t *testing.T) {
	dir := t.TempDir()
	// A real signed scope, written by the same gate the CLI uses, so the test
	// opens the engagement the way an operator does.
	d := &sec.Draft{Scope: sec.Scope{Engagement: "keys", StartsAt: "2026-12-11", EndsAt: "2026-12-25", Targets: []string{"127.0.0.1"}, Techniques: []string{"web"}, PayloadClasses: []string{"proof.bola"}}}
	if _, err := sec.ConfirmDraft(dir, d, sec.ConfirmOpts{By: "Ahmed", HumanConfirmed: true}); err != nil {
		t.Fatal(err)
	}
	a, err := NewApp(t.TempDir(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.Screen != ScreenRun {
		t.Fatalf("an engagement opens on %q", a.Screen)
	}
	key := func(k tea.KeyMsg) { a.Update(k) }
	key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("s")})
	if a.Screen != ScreenScope {
		t.Fatal("s did not reach the scope screen")
	}
	key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	if a.Screen != ScreenExport {
		t.Fatal("x did not reach the export screen")
	}
	key(tea.KeyMsg{Type: tea.KeyEsc})
	if a.Screen != ScreenRun {
		t.Fatal("esc did not come back to the run screen")
	}
	key(tea.KeyMsg{Type: tea.KeyEsc})
	if a.Screen != ScreenEngagements {
		t.Fatal("esc did not reach the engagement list")
	}
	key(tea.KeyMsg{Type: tea.KeyEnter})
	if a.Screen != ScreenRun {
		t.Fatal("enter on the list did not open the engagement")
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// No screen says "finding(s)". A plural a person would not write is the most
// visible tell in the whole interface, and it was on every screen.
func TestNoScreenWritesParenthesisedPlurals(t *testing.T) {
	c, f := sampleConsole()
	engs := []Engagement{{Name: "one", Signed: true, SignedAt: "2026-12-11T09:50:57Z", AuthorizedBy: "Ahmed", Findings: 2, Runs: 3}}
	sc := ScopeView{Engagement: "one", Targets: []string{"127.0.0.1"}, Classes: []string{"proof.bola"}, StartsAt: "2026-12-11", EndsAt: "2026-12-25", AuthorizedBy: "Ahmed", Signed: true, SignedAt: "2026-12-11T11:50:57+02:00", RecordSeq: 1, RecordHMAC: "9090", ScopeSHA: "add3", MaxAgeDays: 90, DaysLeft: 89}
	ex := ExportView{Engagement: "one", Set: "s", Dir: "/x", Files: []ExportFile{{Name: "a.md", Bytes: 10, SHA: "abc", Sections: 14}}, Findings: 2, Runs: 3, Command: "eino sec report"}
	for _, size := range [][2]int{{80, 24}, {120, 40}, {52, 30}} {
		w, h := size[0], size[1]
		for name, frame := range map[string]string{
			"engagements": RenderEngagements(engs, 0, w, h),
			"run":         RenderRun(c, w, h),
			"finding":     RenderFinding(c, f, w, h),
			"scope":       RenderScope(sc, w, h),
			"export":      RenderExport(ex, w, h),
		} {
			if strings.Contains(frame, "(s)") {
				t.Errorf("%s at %dx%d still writes a parenthesised plural", name, w, h)
			}
		}
	}
}

// A signed scope speaks in the past tense; a draft speaks about what signing
// would do. The tense is the difference between a permission and a proposal.
func TestScopeTenseFollowsTheSignature(t *testing.T) {
	signed := ScopeView{Engagement: "one", Targets: []string{"127.0.0.1"}, Classes: []string{"proof.bola"}, StartsAt: "a", EndsAt: "b", AuthorizedBy: "Ahmed", Signed: true}
	if got := RenderScope(signed, 120, 40); !strings.Contains(got, "This signed scope allows testing only") {
		t.Fatalf("a signed scope does not speak in the past tense:\n%s", got)
	}
	draft := signed
	draft.Signed = false
	got := RenderScope(draft, 120, 40)
	if !strings.Contains(got, "Signing this would allow testing only") {
		t.Fatalf("a draft does not speak about what signing would do:\n%s", got)
	}
	if !strings.Contains(got, "--by <your name>") {
		t.Fatalf("the draft hint is not a placeholder a person can fill:\n%s", got)
	}
}

// The truncation rule, on the export screen: a hash may be cut, prose wraps, a
// path keeps its tail, and nothing is printed twice.
var ansiRE = regexp.MustCompile("\\x1b\\[[0-9;]*m")

func TestExportFollowsTheTruncationRule(t *testing.T) {
	full := strings.Repeat("ab", 32)
	ex := ExportView{
		Engagement: "one", Set: "s", Dir: "/home/ahmed/work/smooth/eng",
		Files:    []ExportFile{{Name: "report.md", Bytes: 10, SHA: full, Sections: 3, Mod: "md"}},
		Headline: "one high finding, confirmed with a replay on the books endpoint",
		Command:  "eino sec export --set s",
	}
	got := RenderExport(ex, 52, 30)
	plain := ansiRE.ReplaceAllString(got, "")
	// A hash may be cut: the table carries its head.
	if !strings.Contains(plain, full[:16]) {
		t.Fatalf("the table lost the hash head:\n%s", plain)
	}
	// The bare second list is gone: the hash appears once.
	if n := strings.Count(plain, full[:16]); n != 1 {
		t.Fatalf("the hash is printed %d times, want once:\n%s", n, plain)
	}
	// Prose wraps rather than being cut.
	if strings.Contains(plain, "with a rep…") {
		t.Fatalf("the title was cut instead of wrapped:\n%s", plain)
	}
	if !strings.Contains(plain, "replay on the books") {
		t.Fatalf("the wrapped title lost its second line:\n%s", plain)
	}
	// A path keeps its tail.
	if !strings.Contains(plain, "smooth/eng") {
		t.Fatalf("the path lost its identifying tail:\n%s", plain)
	}
}

// The coverage line always carries its count: "ran times" is a lost number.
func TestCoverageLineKeepsItsNumber(t *testing.T) {
	c, f := sampleConsole()
	c.Findings = []sec.Finding{f}
	c.Coverage = &sec.Coverage{Targets: []sec.CoverageTarget{{Target: "127.0.0.1", Cells: []sec.CoverageCell{{Activity: "proof.bola", Runs: 2, Requests: 5, State: "found"}}}}}
	line := c.ClassLine("proof.bola", f.Target)
	if !strings.Contains(line, "twice") {
		t.Fatalf("two runs does not read as twice: %q", line)
	}
	c.Coverage.Targets[0].Cells[0].Runs = 3
	if line := c.ClassLine("proof.bola", f.Target); !strings.Contains(line, "3 times") {
		t.Fatalf("three runs does not read as 3 times: %q", line)
	}
}

// The grant table has to reconcile: the rows shown plus the rows hidden equal
// the rows there are, and the header names the catalogue it is splitting.
func TestGrantTableAddsUp(t *testing.T) {
	sc := ScopeView{Engagement: "one", Targets: []string{"127.0.0.1"}, Classes: []string{"proof.bola"}, StartsAt: "a", EndsAt: "b", Signed: true, AuthorizedBy: "Ahmed"}
	got := RenderScope(sc, 120, 40)
	total := len(sec.OpenProofClasses) + len(sec.GrantedProofClasses) + len(sec.RefusedProofClasses)
	if !strings.Contains(got, plural(total, "class", "classes")+" in the catalogue") {
		t.Fatalf("the table does not name the catalogue it splits (%d):\n%s", total, got)
	}
	rows := len(sec.GrantedProofClasses) + len(sec.RefusedProofClasses) + 1
	// Either every row is on the screen, or the note says exactly how many are
	// not. What is not allowed is a cut that the screen does not count.
	if strings.Contains(got, "rows cover all") {
		if !strings.Contains(got, fmt.Sprintf("%d rows cover all %d classes", rows, total)) {
			t.Fatalf("the hidden-row note does not reconcile with %d rows and %d classes:\n%s", rows, total, got)
		}
	} else if !strings.Contains(got, "are open by default once a person signs") {
		t.Fatalf("the table neither showed every row nor counted the ones it hid:\n%s", got)
	}
	// The real screen, with the signature record above the table, is where the
	// table gets cut: the note must then reconcile exactly.
	full := sc
	full.SignedAt = "2026-12-11T11:50:57+02:00"
	full.RecordSeq, full.RecordHMAC = 1, strings.Repeat("ab", 32)
	full.ScopeSHA = strings.Repeat("cd", 32)
	full.MaxAgeDays, full.DaysLeft = 90, 89
	full.File, full.Note, full.Method, full.RecordAt = "/x/scope.json", "confirmed from /x/scope.json", "typed", "2026-12-11T09:50:57Z"
	cut := RenderScope(full, 120, 40)
	if !strings.Contains(cut, fmt.Sprintf("%d rows cover all %d classes", rows, total)) {
		t.Fatalf("with the record above it the table does not reconcile (%d rows, %d classes):\n%s", rows, total, cut)
	}
}

// No console screen may draw past its own width. A URL in a proof record is the
// thing the reader copies, and a line that runs off the edge cannot be copied.
func TestNoConsoleScreenDrawsPastItsWidth(t *testing.T) {
	c, f := sampleConsole()
	eng := []Engagement{{Name: "one", Dir: "/home/a/b/eng", Targets: "127.0.0.1", Window: "w", Signed: true}}
	scope := ScopeView{Dir: "/home/a/b/eng", Engagement: "one", Targets: []string{"127.0.0.1"}, Signed: true}
	ex := ExportView{Engagement: "one", Dir: "/home/a/b/eng", Files: []ExportFile{{Name: "r.md", SHA: "abcdef0123456789", Mod: "md"}}}
	frames := map[string]string{
		"run":         RenderRun(c, 52, 30),
		"finding":     RenderFinding(c, f, 52, 30),
		"engagements": RenderEngagements(eng, 0, 52, 30),
		"scope":       RenderScope(scope, 52, 30),
		"export":      RenderExport(ex, 52, 30),
	}
	for name, frame := range frames {
		for _, line := range strings.Split(frame, "\n") {
			if w := len([]rune(ansiRE.ReplaceAllString(line, ""))); w > 52 {
				t.Fatalf("%s draws %d columns at 52: %q", name, w, line)
			}
		}
	}
}
