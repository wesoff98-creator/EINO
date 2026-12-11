package tools

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// nucleiScanTool runs nuclei's templates against one in-scope URL. A template
// hit is evidence, not a conclusion: it is stored as an observation with the
// template id and the severity the template declares, and the report cites the
// template, so a reader can open the same file and see what it checks.
func nucleiScanTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "nuclei_scan",
		Description: "Run nuclei templates against one in-scope URL and store each template hit as an observation " +
			"with the template id, the severity the template declares and the matched URL.",
		Schema: obj(map[string]any{
			"target":      str("one in-scope URL"),
			"severity":    str("comma separated severities to run: info,low,medium,high,critical (default all)"),
			"tags":        str("comma separated template tags, e.g. cve,exposure,misconfig"),
			"timeout_sec": num("give up after this many seconds (default 240, max 900)"),
		}, "target"),
		PlanStep: true,
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			p := sec.NucleiParams{
				Target:   Str(args, "target"),
				Severity: splitList(Str(args, "severity")),
				Tags:     splitList(Str(args, "tags")),
				Timeout:  secondsArg(args, "timeout_sec", 240, 900),
			}
			t, err := h.Eng.Check(sec.TechWeb, p.Target)
			if err != nil {
				return Result{}, err
			}
			ver, err := h.Runner.Verify(ctx, "nuclei")
			if err != nil {
				h.refuse("nuclei", t, err)
				return Result{Output: "nuclei was refused before it ran: " + err.Error()}, err
			}
			h.recordToolVersion("nuclei", ver.Version)
			argv, err := sec.NucleiArgv(p, t)
			if err != nil {
				return Result{}, err
			}
			seq, err := h.Eng.RecordRun("nuclei", argv, t, sec.TechWeb)
			if err != nil {
				return Result{}, err
			}
			run, _ := h.Runner.Exec(ctx, "nuclei", argv, p.Timeout)
			hits, parseErr := sec.ParseNucleiJSONL(run.Output)

			// A template run that failed cleared nothing: saying "0 hit" over a
			// failed run is the silent zero this tool exists to avoid.
			if run.Exit != 0 {
				detail := "template run failed: exit " + fmt.Sprint(run.Exit)
				if msg := strings.TrimSpace(run.ErrOutput); msg != "" {
					detail += ": " + clip(msg, 400)
				}
				_ = h.Eng.RecordResult(seq, "nuclei", t, run.Exit, detail)
				var b strings.Builder
				fmt.Fprintf(&b, "nuclei FAILED on %s (exit %d, %s)\n", t.URL, run.Exit, run.Elapsed.Round(time.Millisecond))
				if msg := strings.TrimSpace(run.ErrOutput); msg != "" {
					fmt.Fprintf(&b, "stderr: %s\n", clip(msg, 600))
				}
				b.WriteString("nothing was found and nothing was ruled out: these templates were not run.")
				return Result{Output: b.String()}, fmt.Errorf("nuclei failed: %s", detail)
			}

			var obs []sec.Observation
			for _, hit := range hits {
				obs = append(obs, sec.NucleiObservation(hit, t.Host))
			}
			stored, seenAgain, addErr := h.storeObservations(obs, run, t, sec.TechWeb, seq)
			_ = h.Eng.RecordResult(seq, "nuclei", t, run.Exit, fmt.Sprintf("%d template hit(s), %d stored", len(hits), stored))

			var b strings.Builder
			fmt.Fprintf(&b, "nuclei on %s (exit %d, %s)\n", t.URL, run.Exit, run.Elapsed.Round(time.Millisecond))
			if parseErr != nil {
				fmt.Fprintf(&b, "%v\n", parseErr)
			}
			if len(hits) == 0 {
				b.WriteString("no template matched. Say which severities and tags ran; do not call the target clean.\n")
			}
			for _, hit := range hits {
				fmt.Fprintf(&b, "  %s\n", sec.NucleiLine(hit))
			}
			fmt.Fprintf(&b, "%d observation(s) stored (audit seq %d, tool %s)\n", stored, seq, ver.Version)
			if seenAgain > 0 {
				fmt.Fprintf(&b, "%d observation(s) seen again, recorded as sightings rather than new rows\n", seenAgain)
			}
			if addErr != nil {
				fmt.Fprintf(&b, "warning: %v\n", addErr)
			}
			return Result{Output: b.String()}, nil
		},
	}
}

// splitList turns a comma separated argument into a clean list.
func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// urlsArg reads a URL set from either shape a model will reach for: a JSON
// array under "urls", or a comma separated string. It also accepts the single
// "url" argument, first, so a call that names one URL keeps working.
func urlsArg(args map[string]any) []string {
	var out []string
	if s := strings.TrimSpace(Str(args, "url")); s != "" {
		out = append(out, s)
	}
	switch v := args["urls"].(type) {
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	case []string:
		for _, s := range v {
			if strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	case string:
		out = append(out, splitList(v)...)
	}
	// Deduplicate: the same URL twice is the same request twice, and a proof
	// that spends its budget on a duplicate proves nothing new.
	seen := map[string]bool{}
	uniq := out[:0]
	for _, u := range out {
		if seen[u] {
			continue
		}
		seen[u] = true
		uniq = append(uniq, u)
	}
	return uniq
}
