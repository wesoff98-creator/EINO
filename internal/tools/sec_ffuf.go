package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// ffufFuzzTool is the directory brute: one base URL with FUZZ in it, one
// wordlist, and the hits stored as observations so sec_params has pages to read
// and the coverage ledger can say the paths were tried.
func ffufFuzzTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "ffuf_fuzz",
		Description: "Brute-force paths under one in-scope URL with ffuf: the URL carries FUZZ where the word goes. " +
			"Hits are stored as observations with the word that found them, so a hit can be re-requested by name.",
		Schema: obj(map[string]any{
			"target":      str("an in-scope URL containing FUZZ, e.g. http://127.0.0.1:5000/FUZZ"),
			"wordlist":    str("wordlist path; leave empty for the built-in common list"),
			"extensions":  str("extra extensions to try, comma separated, e.g. .php,.bak"),
			"threads":     num("concurrent requests (default 10, max 40)"),
			"timeout_sec": num("give up after this many seconds (default 180, max 900)"),
		}, "target"),
		PlanStep: true,
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			p := sec.FfufParams{
				Target:   Str(args, "target"),
				Wordlist: Str(args, "wordlist"),
				Ext:      Str(args, "extensions"),
				Threads:  intArg(args, "threads", 10),
				Timeout:  intArg(args, "timeout_sec", 180),
			}
			if p.Threads > 40 {
				p.Threads = 40
			}
			base, err := sec.FfufBase(p.Target)
			if err != nil {
				return Result{}, err
			}
			t, err := h.Eng.Check(sec.TechWeb, base)
			if err != nil {
				return Result{}, err
			}
			// The built-in list is written once, under the engagement, so the
			// run is reproducible from the record instead of depending on a
			// file somebody had on their laptop.
			if strings.TrimSpace(p.Wordlist) == "" {
				path, werr := sec.EnsureWordlist()
				if werr != nil {
					return Result{}, werr
				}
				p.Wordlist = path
			}
			ver, err := h.Runner.Verify(ctx, "ffuf")
			if err != nil {
				h.refuse("ffuf", t, err)
				return Result{Output: "ffuf was refused before it ran: " + err.Error()}, err
			}
			h.recordToolVersion("ffuf", ver.Version)
			argv, err := sec.FfufArgv(p)
			if err != nil {
				return Result{}, err
			}
			seq, err := h.Eng.RecordRun("ffuf", argv, t, sec.TechWeb)
			if err != nil {
				return Result{}, err
			}
			run, _ := h.Runner.Exec(ctx, "ffuf", argv, time.Duration(p.Timeout)*time.Second)
			hits, parseErr := sec.ParseFfufJSONL(run.Output)

			// A brute that failed did not clear the paths: saying "0 hits" would
			// be a clean-looking zero over an unrun scan.
			if run.Exit != 0 {
				detail := "brute failed: exit " + fmt.Sprint(run.Exit)
				if msg := strings.TrimSpace(run.ErrOutput); msg != "" {
					detail += ": " + clip(msg, 400)
				}
				_ = h.Eng.RecordResult(seq, "ffuf", t, run.Exit, detail)
				var b strings.Builder
				fmt.Fprintf(&b, "ffuf FAILED on %s (exit %d, %s)\n", p.Target, run.Exit, run.Elapsed.Round(time.Millisecond))
				if msg := strings.TrimSpace(run.ErrOutput); msg != "" {
					fmt.Fprintf(&b, "stderr: %s\n", clip(msg, 600))
				}
				b.WriteString("nothing was found and nothing was ruled out: these paths were not tried.")
				return Result{Output: b.String()}, fmt.Errorf("ffuf failed: %s", detail)
			}

			var obs []sec.Observation
			for _, hit := range hits {
				obs = append(obs, sec.FfufObservation(hit, base))
			}
			stored, seenAgain, addErr := h.storeObservations(obs, run, t, sec.TechWeb, seq)
			_ = h.Eng.RecordResult(seq, "ffuf", t, run.Exit, fmt.Sprintf("%d hit(s), %d stored", len(hits), stored))

			var b strings.Builder
			fmt.Fprintf(&b, "ffuf on %s with %s (exit %d, %s)\n", p.Target, filepath.Base(p.Wordlist), run.Exit, run.Elapsed.Round(time.Millisecond))
			if parseErr != nil {
				fmt.Fprintf(&b, "%v\n", parseErr)
			}
			if len(hits) == 0 {
				b.WriteString("no path answered. Say which wordlist ran and how many words it held; do not call the host empty.\n")
			}
			for _, hit := range hits {
				fmt.Fprintf(&b, "  %s  %s\n", sec.FfufHitLine(hit), hit.URL)
			}
			fmt.Fprintf(&b, "%d observation(s) stored (audit seq %d, tool %s)\n", stored, seq, ver.Version)
			if seenAgain > 0 {
				fmt.Fprintf(&b, "%d observation(s) seen again, recorded as sightings rather than new rows\n", seenAgain)
			}
			if addErr != nil {
				fmt.Fprintf(&b, "warning: %v\n", addErr)
			}
			if len(hits) > 0 {
				b.WriteString("next: sec_params on a hit that takes input, then sec_proof with the class you mean to prove.\n")
			}
			return Result{Output: b.String()}, nil
		},
	}
}

// ensure the file compiles even where os is only used by helpers below.
var _ = os.Stat
