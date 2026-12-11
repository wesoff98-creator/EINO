package secui

import (
	"os"
	"strings"

	"github.com/wesoff98-creator/eino/internal/sec"
	"path/filepath"
	"testing"
)

// TestDumpScreens writes the console screens for a person to look at. It writes
// nothing unless EINO_DUMP_DIR is set.
func TestDumpScreens(t *testing.T) {
	dir := os.Getenv("EINO_DUMP_DIR")
	eng := os.Getenv("EINO_DUMP_ENG")
	if dir == "" || eng == "" {
		t.Skip("set EINO_DUMP_DIR and EINO_DUMP_ENG to write screens")
	}
	c, err := Load(eng)
	if err != nil {
		t.Fatal(err)
	}
	finding := sec.Finding{}
	if len(c.Findings) > 0 {
		finding = c.Findings[0]
	}
	engagements := []Engagement{{
		Name: c.Engagement, Dir: eng, Targets: strings.Join(c.Targets, ", "),
		Window: c.Window, AuthorizedBy: "ahmed", SignedAt: c.Window, Signed: true, Findings: len(c.Findings),
	}}
	scope := ScopeView{
		Dir: eng, Engagement: c.Engagement, Targets: c.Targets,
		Techniques: []string{"bola", "idor"}, Classes: []string{"proof.bola"},
		StartsAt: "2026-12-11", EndsAt: "2026-12-25", AuthorizedBy: "ahmed",
		Signed: true, SignedAt: "2026-12-11", RecordSeq: 12, RecordHMAC: "8ad4ddb7e33e05d3",
		ScopeSHA: "f411ea58b1840a96", MaxAgeDays: 14,
	}
	export := ExportView{
		Dir: eng, Engagement: c.Engagement, Set: "report-2026-12-11",
		// A real export carries a hash per file: the fixture gives one, because a
		// column of nothing under a heading is only the screen's fault when the
		// data had something to put there.
		Files: []ExportFile{
			{Name: "report.md", Bytes: 4821, SHA: "73cc36c3e6c144df", Sections: 6, Mod: "md"},
			{Name: "evidence.json", Bytes: 9102, SHA: "7b40c796674ea828", Sections: 2, Mod: "json"},
		},
		Findings: len(c.Findings), Runs: len(c.Runs), Headline: "1 high finding, confirmed with a replay",
		AuditHd: c.AuditHead, Command: "eino sec export --set report-2026-12-11",
	}
	for _, size := range [][2]int{{52, 30}, {80, 24}} {
		w, h := size[0], size[1]
		screens := map[string]string{
			"console": RenderRun(c, w, h),
			"finding": RenderFinding(c, finding, w, h),
			"engage":  RenderEngagements(engagements, 0, w, h),
			"scope":   RenderScope(scope, w, h),
			"export":  RenderExport(export, w, h),
		}
		for kind, frame := range screens {
			name := kind + "-" + itoa(w) + "x" + itoa(h) + ".txt"
			if err := os.WriteFile(filepath.Join(dir, name), []byte(frame), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func itoa(n int) string {
	s := ""
	if n == 0 {
		return "0"
	}
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
