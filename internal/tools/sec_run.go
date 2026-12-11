package tools

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// sec_run is the general runner: any binary on the machine, not only the four
// wrappers. The condition that makes it safe is the one thing it does before it
// executes anything: it reads the target out of the command and puts it in front
// of the guard. A command whose target cannot be determined does not run, and
// the refusal says which kind of nothing it was.
//
// The four shipped tools keep their own argv builders and parsers; this is for
// everything else, and for a tool with no parser the model reads the raw output
// itself. Either way the run, its target, its exit code and its category land in
// the ledger.
func secRunTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_run",
		Description: "Run one command from a tool on this machine, with its target checked before it executes. " +
			"Give the command line as one string, without pipes or redirection: the runner takes a command and its " +
			"arguments, not a shell. The target is read from a URL, a target flag, or a bare host; if none can be " +
			"found the command does not run. Prefer the specific tools when one exists: their output is parsed and " +
			"their findings are structured, and this returns raw text.",
		Schema: obj(map[string]any{
			"command":     str("the command line, for example: whatweb -a 3 http://127.0.0.1:8098/"),
			"technique":   str("recon, enum, vuln or web (default web)"),
			"timeout_sec": num("give up after this many seconds (default 120, max 900)"),
		}, "command"),
		PlanStep: true,
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			line := strings.TrimSpace(Str(args, "command"))
			if line == "" {
				return Result{}, fmt.Errorf("sec_run: needs a command")
			}
			argv, err := sec.SplitCommand(line)
			if err != nil {
				// A shell line is refused before anything is looked up: the
				// runner is not a shell, and pretending otherwise would let a
				// pipe carry a second command past the target check.
				_ = h.Eng.RecordRefusal("sec_run", "", sec.Target{Raw: line}, Str(args, "technique"), err.Error())
				return Result{Output: "sec_run refused: " + err.Error()}, err
			}
			tool := argv[0]
			if _, lerr := exec.LookPath(tool); lerr != nil {
				return Result{Output: fmt.Sprintf("sec_run: %s is not installed or not on PATH, so nothing ran.", tool)}, lerr
			}
			rawTarget, ok, why := sec.ExtractTarget(argv)
			if !ok {
				// The refusal names the reason, and nothing is executed.
				_ = h.Eng.RecordRefusal("sec_run", "", sec.Target{Raw: line}, Str(args, "technique"), why)
				return Result{Output: fmt.Sprintf("sec_run refused: %s.\nNo target means no check, and a run the guard cannot check is not a run this tool will start. Name the target with a URL or the tool's own target flag.", why)},
					fmt.Errorf("sec_run: %s", why)
			}
			technique := Str(args, "technique")
			if technique == "" {
				technique = sec.TechWeb
			}
			t, cerr := h.Eng.Check(technique, rawTarget)
			if cerr != nil {
				// Outside the scope is a different problem from no target, and
				// it says so in its own words.
				return Result{Output: "sec_run refused: the target " + rawTarget + " is not allowed: " + cerr.Error()}, cerr
			}
			seq, rerr := h.Eng.RecordRun(tool, argv, t, technique)
			if rerr != nil {
				return Result{}, rerr
			}
			timeout := secondsArg(args, "timeout_sec", 120, 900)
			run, execErr := h.Runner.Exec(ctx, tool, argv[1:], timeout)
			_ = h.Eng.RecordResult(seq, tool, t, run.Exit, fmt.Sprintf("exit %d, %d bytes", run.Exit, len(run.Output)))
			var b strings.Builder
			fmt.Fprintf(&b, "%s on %s (exit %d, %s", tool, t.String(), run.Exit, run.Elapsed.Round(1000*1000*1000/1000))
			if t.Local {
				b.WriteString(", local pass")
			}
			b.WriteString(")\n")
			if run.Output != "" {
				b.WriteString(clip(run.Output, 4000))
				if !strings.HasSuffix(run.Output, "\n") {
					b.WriteString("\n")
				}
			}
			if run.ErrOutput != "" {
				fmt.Fprintf(&b, "stderr: %s\n", clip(run.ErrOutput, 800))
			}
			b.WriteString("raw output: no parser read this, so nothing here is a finding until something checks it.\n")
			if execErr != nil {
				fmt.Fprintf(&b, "%v\n", execErr)
			}
			return Result{Output: b.String()}, nil
		},
	}
}
