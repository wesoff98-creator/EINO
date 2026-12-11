package tools

import (
	"context"
	"fmt"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// secReportTool writes the engagement report: Markdown for a person to read on
// a phone, and the same content as JSON for a machine. It runs without a
// session because a report is not a step in a plan, it is the output of one.
func secReportTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_report",
		Description: "Write the engagement report to <engagement>/reports/report-YYYYMMDD-HHMMSS.md plus the " +
			"same content as JSON. Confirmed and unconfirmed findings are kept apart, every finding carries " +
			"its request, control and observed effect, and the run appendix lists every command, exit and refusal. " +
			"Returns the path and the counts.",
		Schema: obj(map[string]any{
			"why": str("one line: what this report is for"),
		}),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			fs, err := h.Store.All()
			if err != nil {
				return Result{}, err
			}
			recs, err := sec.ReadRecords(sec.AuditPathFor(h.Eng.Dir))
			if err != nil {
				return Result{}, err
			}
			now := time.Now()
			d := sec.BuildReport(h.Eng.Guard, fs, recs, sec.ReportOptions{Version: sec.ReportVersion, BuildDate: sec.ReportBuildDate, Now: now})
			md, js, err := sec.WriteReport(h.Eng.Dir, d, now)
			if err != nil {
				return Result{}, err
			}
			return Result{Output: fmt.Sprintf("%s\n%s\n%s\n%s\n",
				sec.ReportSummary(d), "markdown: "+md, "json:     "+js,
				"the report is built from runs.jsonl and findings.jsonl; nothing in it is written from memory.")}, nil
		},
	}
}
