package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// The phase 2 wrappers: nmap and httpx. They are plan steps, so they run only
// as an approved step, and the guard is asked again at execution time.
//
// What they may claim is deliberately narrow. Phase 2 reports facts a scanner
// produced (a port is open, a URL answered) with the exact line that says it.
// Vulnerabilities come later, and only after verification.

// nmapScanTool is the port and service scan.
func nmapScanTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "nmap_scan",
		Description: "Scan one in-scope host for open ports and service versions with nmap. " +
			"Profiles: ping (host up, no ports), quick (fast, top 100), top (default, top 1000), " +
			"full (all ports, slow), custom (needs ports). Every result is stored as a finding with its evidence.",
		Schema: obj(map[string]any{
			"target":      str("one in-scope host or IP"),
			"profile":     str("ping, quick, top, full or custom (default top)"),
			"ports":       str("only with profile custom, for example 22,80,443 or 1-1000"),
			"timeout_sec": num("give up after this many seconds (default 300, max 900)"),
		}, "target"),
		PlanStep: true,
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			p := sec.NmapParams{
				Target:  Str(args, "target"),
				Profile: Str(args, "profile"),
				Ports:   Str(args, "ports"),
				Timeout: secondsArg(args, "timeout_sec", 300, 900),
			}
			technique := sec.NmapTechnique(p.Profile)
			t, err := h.Eng.Check(technique, p.Target)
			if err != nil {
				return Result{}, err
			}
			if err := h.Eng.Guard.CheckPorts(sec.NmapPorts(p)); err != nil {
				return Result{}, err
			}
			wantVersion := p.Profile != "ping" && !h.Runner.NSEMissing()
			argv, err := sec.NmapArgvMode(p, t, wantVersion)
			if err != nil {
				return Result{}, err
			}
			ver, err := h.Runner.Verify(ctx, "nmap")
			if err != nil {
				h.refuse("nmap", t, err)
				return Result{Output: "nmap was refused before it ran: " + err.Error()}, err
			}
			// The version the tool printed goes into the log, so a report can
			// say which build of nmap produced these rows.
			h.recordToolVersion("nmap", ver.Version)
			seq, err := h.Eng.RecordRun("nmap", argv, t, technique)
			if err != nil {
				return Result{}, err
			}
			run, execErr := h.Runner.Exec(ctx, "nmap", argv, p.Timeout)
			obs, parseErr := sec.ParseNmapXML(run.Output)
			note := ""

			// Version detection needs the NSE engine, and a static nmap build
			// does not ship it. That is a property of the tool, not a fact
			// about the host, so the scan is re-run without -sV instead of
			// being reported as a host with no open ports.
			var scanErr *sec.ScanError
			if parseErr != nil && errors.As(parseErr, &scanErr) && scanErr.ScriptEngine() && wantVersion {
				_ = h.Eng.RecordResult(seq, "nmap", t, run.Exit, "version detection failed: "+scanErr.Error())
				h.Runner.MarkNSEMissing()
				if argv2, aerr := sec.NmapArgvMode(p, t, false); aerr == nil {
					if seq2, rerr := h.Eng.RecordRun("nmap", argv2, t, technique); rerr == nil {
						run2, _ := h.Runner.Exec(ctx, "nmap", argv2, p.Timeout)
						obs2, parseErr2 := sec.ParseNmapXML(run2.Output)
						if parseErr2 == nil {
							run, obs, parseErr, seq, argv = run2, obs2, nil, seq2, argv2
							note = "version detection is unavailable on this nmap (the NSE script engine is missing), so this scan ran without -sV: the open ports are real, the service versions are not there\n"
						}
					}
				}
			}

			if parseErr != nil {
				// A scan that did not run must never look like a scan that
				// found nothing: no count line, no "ports are in", an error.
				_ = h.Eng.RecordResult(seq, "nmap", t, run.Exit, "scan failed: "+parseErr.Error())
				var b strings.Builder
				fmt.Fprintf(&b, "nmap %s on %s FAILED (exit %d, %s)\n", p.Profile, t.Host, run.Exit, run.Elapsed.Round(time.Millisecond))
				fmt.Fprintf(&b, "%v\n", parseErr)
				if run.ErrOutput != "" {
					fmt.Fprintf(&b, "stderr: %s\n", clip(run.ErrOutput, 600))
				}
				b.WriteString("nothing was found and nothing was ruled out: this host was not scanned. Do not describe it as clean, and do not retry the same command.")
				return Result{Output: b.String()}, fmt.Errorf("nmap scan failed: %v", parseErr)
			}

			stored, seenAgain, addErr := h.storeObservations(obs, run, t, technique, seq)
			_ = h.Eng.RecordResult(seq, "nmap", t, run.Exit, fmt.Sprintf("%d open port(s), %d finding(s)", len(obs), stored))

			var b strings.Builder
			fmt.Fprintf(&b, "nmap %s on %s (exit %d, %s)\n", p.Profile, t.Host, run.Exit, run.Elapsed.Round(time.Millisecond))
			if len(obs) == 0 {
				b.WriteString("no open ports were reported. That is a result, not a failure: do not describe the host as clean, describe what was scanned.\n")
			}
			for _, o := range obs {
				fmt.Fprintf(&b, "  %s\n", o.Title_())
			}
			fmt.Fprintf(&b, "%s stored with evidence (audit seq %d, tool %s)\n", sec.Plural(stored, "finding", "findings"), seq, ver.Version)
			if seenAgain > 0 {
				fmt.Fprintf(&b, "%s seen again on a finding that was already stored, and recorded as a sighting rather than a second finding\n", sec.Plural(seenAgain, "issue", "issues"))
			}
			if execErr != nil {
				fmt.Fprintf(&b, "%v\n", execErr)
			}
			if run.Truncated {
				b.WriteString("note: output was truncated at the capture limit\n")
			}
			if addErr != nil {
				fmt.Fprintf(&b, "warning: %v\n", addErr)
			}
			// The caveat goes last: a block that is clipped shows its end, and
			// "these ports are real but the versions are not" must not be the
			// line that disappears.
			if note != "" {
				b.WriteString(note)
			}
			return Result{Output: b.String()}, nil
		},
	}
}

// httpxProbeTool is the HTTP probe.
func httpxProbeTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "httpx_probe",
		Description: "Probe one in-scope URL or host over HTTP with httpx: status, title, server and detected " +
			"technologies. Results are stored as findings with the exact JSON line as evidence.",
		Schema: obj(map[string]any{
			"target":      str("one in-scope host or URL"),
			"timeout_sec": num("give up after this many seconds (default 120, max 600)"),
		}, "target"),
		PlanStep: true,
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			p := sec.HttpxParams{
				Target:  Str(args, "target"),
				Timeout: secondsArg(args, "timeout_sec", 120, 600),
			}
			t, err := h.Eng.Check(sec.TechWeb, p.Target)
			if err != nil {
				return Result{}, err
			}
			ver, err := h.Runner.Verify(ctx, "httpx")
			if err != nil {
				h.refuse("httpx", t, err)
				return Result{Output: "httpx was refused before it ran: " + err.Error()}, err
			}
			h.recordToolVersion("httpx", ver.Version)
			// A probe that follows a port scan is built from the ports that
			// scan found. With none stored, this refuses instead of guessing
			// port 80 and reporting a clean-looking zero.
			known, kerr := h.Store.All()
			if kerr != nil {
				return Result{}, kerr
			}
			targets, terr := sec.HTTPProbeTargets(p.Target, known)
			if terr != nil {
				return Result{}, terr
			}
			argv, err := sec.HttpxArgvInput(p, t)
			if err != nil {
				return Result{}, err
			}
			var urls []string
			for _, pt := range targets {
				urls = append(urls, pt.URL)
			}
			seq, err := h.Eng.RecordRun("httpx", argv, t, sec.TechWeb)
			if err != nil {
				return Result{}, err
			}
			run, _ := h.Runner.ExecInput(ctx, "httpx", argv, strings.Join(urls, "\n")+"\n", p.Timeout)
			obs, parseErr := sec.ParseHttpxJSONL(run.Output)

			// A probe that exited non-zero did not do its job, and saying "0
			// endpoint(s)" would be the same silent zero as a failed scan.
			if run.Exit != 0 {
				detail := "probe failed: exit " + fmt.Sprint(run.Exit)
				if msg := strings.TrimSpace(run.ErrOutput); msg != "" {
					detail += ": " + clip(msg, 400)
				}
				_ = h.Eng.RecordResult(seq, "httpx", t, run.Exit, detail)
				var b strings.Builder
				fmt.Fprintf(&b, "httpx FAILED on %d url(s) for %s (exit %d, %s)\n", len(urls), t.Host, run.Exit, run.Elapsed.Round(time.Millisecond))
				for _, pt := range targets {
					fmt.Fprintf(&b, "  was probing %s (%s)\n", pt.URL, pt.Why)
				}
				if msg := strings.TrimSpace(run.ErrOutput); msg != "" {
					fmt.Fprintf(&b, "stderr: %s\n", clip(msg, 600))
				}
				if run.Output != "" {
					fmt.Fprintf(&b, "stdout: %s\n", clip(run.Output, 600))
				}
				b.WriteString("nothing was found and nothing was ruled out: these URLs were not probed.")
				return Result{Output: b.String()}, fmt.Errorf("httpx probe failed: %s", detail)
			}

			stored, seenAgain, addErr := h.storeObservations(obs, run, t, sec.TechWeb, seq)
			_ = h.Eng.RecordResult(seq, "httpx", t, run.Exit, fmt.Sprintf("%d url(s) probed, %d endpoint(s), %d finding(s)", len(urls), len(obs), stored))

			var b strings.Builder
			fmt.Fprintf(&b, "httpx on %d url(s) for %s (exit %d, %s)\n", len(urls), t.Host, run.Exit, run.Elapsed.Round(time.Millisecond))
			for _, pt := range targets {
				fmt.Fprintf(&b, "  probing %s (%s)\n", pt.URL, pt.Why)
			}
			if parseErr != nil {
				fmt.Fprintf(&b, "%v\n", parseErr)
			}
			if len(obs) == 0 {
				b.WriteString("no HTTP response was reported for those URLs. Say which URLs were probed; do not call the host down.\n")
			}
			for _, o := range obs {
				fmt.Fprintf(&b, "  %s\n", o.Title_())
				if len(o.Tech) > 0 {
					fmt.Fprintf(&b, "      tech: %s\n", strings.Join(o.Tech, ", "))
				}
			}
			fmt.Fprintf(&b, "%d finding(s) stored with evidence (audit seq %d, tool %s)\n", stored, seq, ver.Version)
			if seenAgain > 0 {
				fmt.Fprintf(&b, "%d issue(s) seen again, recorded as sightings rather than second findings\n", seenAgain)
			}
			if addErr != nil {
				fmt.Fprintf(&b, "warning: %v\n", addErr)
			}
			return Result{Output: b.String()}, nil
		},
	}
}

// secFindingsTool shows what the engagement has stored.
func secFindingsTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_findings",
		Description: "Show the findings stored for this engagement, ranked by severity and confidence. " +
			"Each one carries the tool, the command line and the raw output that support it.",
		Schema: obj(map[string]any{
			"min_severity": str("info, low, medium, high or critical (default info)"),
			"limit":        num("show at most this many (default 40)"),
		}),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			fs, err := h.Store.Ranked()
			if err != nil {
				return Result{}, err
			}
			min := strings.ToLower(Str(args, "min_severity"))
			if min == "" {
				min = "info"
			}
			limit := intArg(args, "limit", 40)
			var kept []sec.Finding
			for _, f := range fs {
				if severityAtLeast(f.Severity, min) {
					kept = append(kept, f)
				}
			}
			c := sec.Counts(fs)
			var b strings.Builder
			fmt.Fprintf(&b, "findings: %d total, %d with evidence (critical %d, high %d, medium %d, low %d, info %d)\n",
				c["total"], c["with_evidence"], c["critical"], c["high"], c["medium"], c["low"], c["info"])
			if len(kept) == 0 {
				b.WriteString("nothing at or above " + min + "\n")
				return Result{Output: b.String()}, nil
			}
			if len(kept) > limit {
				kept = kept[:limit]
			}
			for _, line := range sec.RenderFindings(kept) {
				b.WriteString(line + "\n")
			}
			for _, f := range kept {
				fmt.Fprintf(&b, "  %s [%s/%s] %s\n", f.ID, f.Severity, f.Confidence, f.Title)
				fmt.Fprintf(&b, "    evidence: %s %s (exit %d, audit %d)\n", f.Evidence.Tool, strings.Join(f.Evidence.Argv, " "), f.Evidence.Exit, f.Evidence.AuditSeq)
			}
			// The caption closes the block. Above the rows it read backwards,
			// and a clipped block would show it as if it were a heading.
			b.WriteString("every line above is backed by a stored finding; quote the evidence when you report one.\n")
			return Result{Output: b.String()}, nil
		},
	}
}

// storeObservations turns scanner output into findings, one per observation,
// each carrying the run that produced it.
func (h *SecHooks) storeObservations(obs []sec.Observation, run sec.Run, t sec.Target, technique string, seq int64) (stored, sightings int, err error) {
	if h.Store == nil {
		return 0, 0, fmt.Errorf("no findings store is open")
	}
	var firstErr error
	for _, o := range obs {
		sev, why := sec.SeverityOf(o)
		f := sec.Finding{
			Title:      o.Title_(),
			Severity:   sev,
			Confidence: sec.ConfidenceObserved,
			Target:     t.Host,
			TargetURL:  o.URL,
			Port:       o.Port,
			Service:    o.Service,
			Technique:  technique,
			Tool:       run.Tool,
			Detail:     why,
			Tags:       tagsFor(o),
			Evidence: sec.Evidence{
				Tool:     run.Tool,
				Argv:     run.Argv,
				Exit:     run.Exit,
				Target:   t.String(),
				Captured: time.Now().UTC().Format(time.RFC3339),
				AuditSeq: seq,
				Raw:      o.Raw,
				Note:     "re-run: " + run.Command(),
			},
		}
		// The same issue on a later day is a sighting, not a second finding.
		_, seen, err := h.Store.AddOrSight(f, "seen again by "+run.Tool+" (audit seq "+fmt.Sprint(seq)+")")
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if seen {
			sightings++
			continue
		}
		stored++
	}
	return stored, sightings, firstErr
}

func tagsFor(o sec.Observation) []string {
	switch o.Kind {
	case "port":
		if o.Service != "" {
			return []string{"port", o.Service}
		}
		return []string{"port"}
	case "http":
		tags := []string{"http"}
		if o.Status > 0 {
			tags = append(tags, fmt.Sprint(o.Status))
		}
		return tags
	}
	return nil
}

func severityAtLeast(sev, min string) bool {
	order := map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
	return order[strings.ToLower(sev)] >= order[min]
}

func secondsArg(args map[string]any, key string, def, max int) time.Duration {
	n := intArg(args, key, def)
	if n <= 0 {
		n = def
	}
	if n > max {
		n = max
	}
	return time.Duration(n) * time.Second
}

func intArg(args map[string]any, key string, def int) int {
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil {
			return n
		}
	}
	return def
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
