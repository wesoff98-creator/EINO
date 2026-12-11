package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// fakeRunnerTool writes a stand-in binary that leaves a marker when it runs, so
// a test can prove the command was never invoked rather than only that an error
// came back.
func fakeRunnerTool(t *testing.T, dir, name string) (string, string) {
	t.Helper()
	marker := filepath.Join(dir, name+".ran")
	path := filepath.Join(dir, name)
	script := "#!/bin/sh\n" +
		"echo run >> '" + marker + "'\n" +
		"echo '" + name + " output for '$*'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, marker
}

// The whole reason the runner is safe to have: a command whose target cannot be
// determined does not execute, and the refusal names that reason.
func TestSecRunRefusesACommandWithNoDeterminableTargetAndNeverExecutesIt(t *testing.T) {
	binDir := t.TempDir()
	_, marker := fakeRunnerTool(t, binDir, "whatweb")
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store

	res, err := secRunTool(hooks).Run(context.Background(), map[string]any{
		"command": "whatweb --aggressive --quiet",
	}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatal("a command with no target was allowed to run")
	}
	if !strings.Contains(res.Output, sec.TargetNoFlag) {
		t.Fatalf("the refusal does not name the reason:\n%s", res.Output)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("the binary ran even though its target could not be determined")
	}
}

// A target flag with nothing after it is a different problem from no target at
// all, and the refusal says which one it is.
func TestSecRunNamesAMissingFlagValueSeparately(t *testing.T) {
	binDir := t.TempDir()
	_, marker := fakeRunnerTool(t, binDir, "whatweb")
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store
	res, err := secRunTool(hooks).Run(context.Background(), map[string]any{
		"command": "whatweb --url",
	}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatal("a dangling target flag was allowed to run")
	}
	if !strings.Contains(res.Output, sec.TargetFlagNeedsValue) {
		t.Fatalf("the refusal does not distinguish a missing flag value:\n%s", res.Output)
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("the binary ran on a dangling target flag")
	}
}

// A private address inside a confirmed engagement that does not name it is
// refused under the scope. This is the /16 rule: one signed host is not a
// licence for the other sixty-five thousand.
func TestSecRunRefusesAPrivateTargetOutsideAConfirmedScope(t *testing.T) {
	binDir := t.TempDir()
	_, marker := fakeRunnerTool(t, binDir, "whatweb")
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	eng, hooks := testEng(t, []string{"127.0.0.1"}) // names loopback only
	hooks.Store = eng.Store
	_, err := secRunTool(hooks).Run(context.Background(), map[string]any{
		"command": "whatweb http://10.0.0.6:8080/",
	}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatal("a private address outside the confirmed scope was allowed to run")
	}
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("the binary ran against a host the scope does not name")
	}
}

// And a target the scope does name runs, records its run and its result, and
// hands the raw output back with the caveat that nothing parsed it.
func TestSecRunExecutesAnInScopeTargetAndRecordsIt(t *testing.T) {
	binDir := t.TempDir()
	_, marker := fakeRunnerTool(t, binDir, "whatweb")
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store
	res, err := secRunTool(hooks).Run(context.Background(), map[string]any{
		"command": "whatweb http://127.0.0.1:8098/",
	}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("an in-scope command was refused: %v\n%s", err, res.Output)
	}
	if _, serr := os.Stat(marker); serr != nil {
		t.Fatal("the command was allowed but never executed")
	}
	if !strings.Contains(res.Output, "no parser read this") {
		t.Fatalf("the output does not say that nothing parsed it:\n%s", res.Output)
	}
	recs, rerr := sec.ReadRecords(sec.AuditPathFor(eng.Dir))
	if rerr != nil {
		t.Fatal(rerr)
	}
	var runs, results int
	for _, r := range recs {
		switch r.Kind {
		case "run":
			runs++
		case "result":
			results++
		}
	}
	if runs == 0 || results == 0 {
		t.Fatalf("the run left %d run line(s) and %d result line(s)", runs, results)
	}
}
