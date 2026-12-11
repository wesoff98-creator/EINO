package tools

import (
	"context"
	"strings"
	"testing"
)

// A cap that loses the head or the tail is worse than no cap: the head says
// what ran and the tail says what failed.
func TestCapOutputKeepsBothEndsAndSaysWhatItCut(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 5000; i++ {
		b.WriteString("line ")
		b.WriteString(strings.Repeat("x", 20))
		b.WriteString("\n")
	}
	b.WriteString("FAIL: the thing that matters\n")
	big := "first line\n" + b.String()

	out, cut := CapOutput(big, 4000)
	if !cut {
		t.Fatal("a 100KB result was not capped")
	}
	if len(out) > 4000 {
		t.Errorf("capped output is %d bytes, over the 4000 budget", len(out))
	}
	if !strings.HasPrefix(out, "first line\n") {
		t.Errorf("the head was lost:\n%.120s", out)
	}
	if !strings.Contains(out, "FAIL: the thing that matters") {
		t.Errorf("the tail was lost, so the model cannot see the failure")
	}
	if !strings.Contains(out, "cut from the middle") {
		t.Errorf("the cut was not stated, so the model thinks it saw everything")
	}
	// A result inside the budget must come back untouched, byte for byte.
	small := "ok\n"
	if got, cut := CapOutput(small, 4000); got != small || cut {
		t.Errorf("small output was changed: %q cut=%v", got, cut)
	}
}

// The real tool, on a real command, with a real failing test suite that prints
// far more than the budget.
func TestRunTestsCapsAHugeFailureLog(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "go.mod", "module noisy\n\ngo 1.21\n")
	write(t, dir, "noisy_test.go", `package noisy

import (
	"fmt"
	"testing"
)

func TestNoisy(t *testing.T) {
	for i := 0; i < 4000; i++ {
		fmt.Println("noise line", i, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	}
	t.Fatal("the real failure")
}
`)
	tool, _ := New().Get("run_tests")
	res, err := tool.Run(context.Background(), map[string]any{}, &Ctx{Root: dir})
	if err != nil {
		t.Fatalf("run_tests: %v", err)
	}
	if len(res.Output) > DefaultOutputCap+200 {
		t.Errorf("run_tests returned %d bytes, over the %d cap", len(res.Output), DefaultOutputCap)
	}
	if !strings.Contains(res.Output, "the real failure") {
		t.Errorf("the failure message was cut away, which makes the cap useless:\n%s", tail(res.Output, 400))
	}
	if !strings.Contains(res.Output, "[tests fail") {
		t.Errorf("the verdict line was cut away:\n%s", tail(res.Output, 300))
	}
	if !strings.Contains(res.Output, "cut from the middle") {
		t.Errorf("no cut marker in a capped result")
	}
}

// The same for the shell tool: a log dump must not ride along in the
// conversation on every later round trip.
func TestShellCapsHugeOutput(t *testing.T) {
	dir := t.TempDir()
	tool, _ := New().Get("run_shell")
	res, err := tool.Run(context.Background(),
		map[string]any{"command": "awk 'BEGIN{for(i=0;i<20000;i++) print \"line \" i}'; echo END-MARKER"},
		&Ctx{Root: dir})
	if err != nil {
		t.Fatalf("run_shell: %v", err)
	}
	if len(res.Output) > DefaultOutputCap+200 {
		t.Errorf("shell returned %d bytes, over the %d cap", len(res.Output), DefaultOutputCap)
	}
	if !strings.Contains(res.Output, "END-MARKER") || !strings.Contains(res.Output, "[exit 0]") {
		t.Errorf("the tail of the command output was lost:\n%s", tail(res.Output, 300))
	}
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}
