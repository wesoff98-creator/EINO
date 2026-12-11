package tui

import (
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/agent"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

func toolModel(t *testing.T, w int) *Model {
	t.Helper()
	cfg := config.Default()
	pool := gateway.NewPool(cfg)
	sess := agent.New(cfg, pool, tools.New(), ".")
	m := New(cfg, pool, sess, ".", "0.1.0")
	m.width, m.height, m.provider = w, 30, "groq"
	m.splash = false
	return m
}

// A failure block ends with the sentence that says what was not ruled out. At
// 52 columns the old renderer cut every line to the box width, so the screen
// showed "nothing was found and nothing was ruled out:…" and lost the point.
func TestFailedToolBlockWrapsInsteadOfCutting(t *testing.T) {
	m := toolModel(t, 52)
	m.blocks = []*block{{
		kind:   bTool,
		name:   "httpx",
		status: "error",
		output: "httpx FAILED on 1 url(s) for 10.0.0.5 (exit 1, 260ms)\n" +
			"  was probing http://10.0.0.5:8080 (nmap found 8080 open)\n" +
			"stderr: [FTL] could not connect to 10.0.0.5:8080: connection refused\n" +
			"nothing was found and nothing was ruled out: these URLs were not probed.",
	}}
	plain := ansiRE.ReplaceAllString(m.View(), "")

	for _, want := range []string{"httpx FAILED", "these URLs were not probed", "connection refused"} {
		if !strings.Contains(plain, want) {
			t.Errorf("the block lost %q:\n%s", want, plain)
		}
	}
	for _, line := range strings.Split(plain, "\n") {
		if len([]rune(line)) > 51 {
			t.Errorf("line is %d columns wide at 52 columns: %q", len([]rune(line)), line)
		}
	}
}

// The first line of a block says what happened. Showing only the last lines of
// a long failure hides it behind the detail.
func TestToolBlockKeepsItsHeadline(t *testing.T) {
	m := toolModel(t, 52)
	var out strings.Builder
	out.WriteString("httpx FAILED on 1 url(s) for 10.0.0.5 (exit 1, 260ms)\n")
	for i := 0; i < 24; i++ {
		out.WriteString("  detail line ")
		out.WriteByte(byte('a' + i))
		out.WriteByte('\n')
	}
	out.WriteString("nothing was found and nothing was ruled out: these URLs were not probed.")
	m.blocks = []*block{{kind: bTool, name: "httpx", status: "error", output: out.String()}}
	plain := ansiRE.ReplaceAllString(m.View(), "")

	if !strings.Contains(plain, "httpx FAILED") {
		t.Errorf("the headline was pushed out of the block:\n%s", plain)
	}
	if !strings.Contains(plain, "these URLs were not probed") {
		t.Errorf("the closing sentence was pushed out of the block:\n%s", plain)
	}
	if !strings.Contains(plain, "more lines") {
		t.Errorf("the block does not say it is hiding lines:\n%s", plain)
	}
}

// A findings block is read from its end: the evidence lines and then the
// caption that closes it. The "… N more lines" marker marks the gap at the
// top, so it never sits after the closing sentence and read as if more came
// after it.
func TestFindingsBlockEndsWithItsCaption(t *testing.T) {
	m := toolModel(t, 52)
	var out strings.Builder
	out.WriteString("findings: 4 total, 4 with evidence\n")
	for i := 0; i < 10; i++ {
		out.WriteString("  F-0")
		out.WriteByte(byte('a' + i))
		out.WriteString(" [info/observed] 22/tcp open (ssh)\n")
		out.WriteString("    evidence: nmap -oX - -T3 -Pn 10.0.0.5\n")
	}
	out.WriteString("every line above is backed by a stored finding; quote the evidence when you report one.")
	m.blocks = []*block{{kind: bTool, name: "sec_findings", status: "ok", output: out.String()}}
	plain := ansiRE.ReplaceAllString(m.View(), "")

	lines := strings.Split(plain, "\n")
	var markerAt, captionAt = -1, -1
	for i, l := range lines {
		if strings.Contains(l, "more lines") {
			markerAt = i
		}
		if strings.Contains(l, "backed by a stored") {
			captionAt = i
		}
	}
	if markerAt < 0 {
		t.Fatalf("the block does not say it is hiding lines:\n%s", plain)
	}
	if captionAt < 0 {
		t.Fatalf("the closing caption was pushed out of the block:\n%s", plain)
	}
	if markerAt > captionAt {
		t.Errorf("the gap marker sits after the closing caption (marker %d, caption %d):\n%s", markerAt, captionAt, plain)
	}
	if !strings.Contains(plain, "evidence: nmap") {
		t.Errorf("the evidence lines were pushed out of the block:\n%s", plain)
	}
	// The caption may wrap, but no finding or evidence line comes after it.
	for _, l := range lines[captionAt+1:] {
		if strings.Contains(l, "evidence:") || strings.Contains(l, "/tcp open") {
			t.Errorf("a finding line follows the closing caption: %q", l)
		}
	}
}

// A findings table is the result. Four lines of it at 52 columns showed the
// closing caption and hid the ports, so the screen claimed evidence the reader
// could not see.
func TestFindingsTableShowsItsRowsAt52Columns(t *testing.T) {
	m := toolModel(t, 52)
	var out strings.Builder
	out.WriteString("findings: 4 total, 4 with evidence\n")
	for i, port := range []string{"22/tcp open (ssh)", "23/tcp open (telnet)", "8080/tcp open (http-proxy)", "http://10.0.0.5:8080 Acme admin"} {
		out.WriteString("  F-0")
		out.WriteByte(byte('a' + i))
		out.WriteString(" [info/observed] " + port + "\n")
		out.WriteString("    evidence: nmap -oX - -T3 -Pn 10.0.0.5\n")
	}
	out.WriteString("every line above is backed by a stored finding; quote the evidence when you report one.")
	m.blocks = []*block{{kind: bTool, name: "sec_findings", status: "ok", output: out.String()}}
	plain := ansiRE.ReplaceAllString(m.View(), "")

	for _, want := range []string{"22/tcp open (ssh)", "23/tcp open (telnet)", "8080/tcp open", "Acme admin"} {
		if !strings.Contains(plain, want) {
			t.Errorf("the findings table does not show %q:\n%s", want, plain)
		}
	}
}

// The same budget must not leak into ordinary tool output, where four lines is
// the point: a shell command's tail is what the user reads.
func TestOrdinaryToolBlockStaysShort(t *testing.T) {
	m := toolModel(t, 52)
	var out strings.Builder
	for i := 0; i < 20; i++ {
		out.WriteString("line ")
		out.WriteByte(byte('a' + i%26))
		out.WriteByte('\n')
	}
	m.blocks = []*block{{kind: bTool, name: "run_shell", status: "ok", output: out.String()}}
	plain := ansiRE.ReplaceAllString(m.View(), "")
	if n := strings.Count(plain, "line "); n > 6 {
		t.Errorf("an ordinary block drew %d output lines; the budget did not stay at four:\n%s", n, plain)
	}
	if !strings.Contains(plain, "more lines") {
		t.Errorf("the ordinary block does not mark its hidden lines:\n%s", plain)
	}
}

// A wrapped line belongs to the line it came from. When the block trims its
// middle, a continuation that survives on its own reads as garbage: a screen
// once showed `admin"` with nothing above it.
func TestTrimmedBlockNeverShowsAHalfLine(t *testing.T) {
	m := toolModel(t, 52)
	var out strings.Builder
	out.WriteString("findings: 3 total, 3 with evidence\n")
	out.WriteString("STARTTOKEN " + strings.Repeat("padding words here ", 6) + "ENDTOKEN\n")
	for i := 0; i < 24; i++ {
		out.WriteString("  F-0000 [info/observed] 22/tcp open (ssh)\n")
	}
	out.WriteString("every line above is backed by a stored finding; quote the evidence when you report one.")
	m.blocks = []*block{{kind: bTool, name: "sec_findings", status: "ok", output: out.String()}}
	plain := ansiRE.ReplaceAllString(m.View(), "")

	hasStart := strings.Contains(plain, "STARTTOKEN")
	hasEnd := strings.Contains(plain, "ENDTOKEN")
	if hasEnd && !hasStart {
		t.Errorf("a wrapped line was drawn without the line it came from:\n%s", plain)
	}
	// It may be one of the hidden lines, as long as the block says lines are
	// hidden rather than dropping it silently.
	if !hasStart && !hasEnd && !strings.Contains(plain, "more lines") {
		t.Errorf("the long line vanished without the block saying lines are hidden:\n%s", plain)
	}
}
