package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func run(t *testing.T, name string, dir string, args map[string]any) (Result, error) {
	t.Helper()
	tool, ok := New().Get(name)
	if !ok {
		t.Fatalf("tool %q is not registered", name)
	}
	return tool.Run(context.Background(), args, &Ctx{Root: dir})
}

func TestApplyPatchChangesSeveralFilesInOneCall(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.go", "package a\n\nfunc Add(a, b int) int {\n\treturn a - b\n}\n")
	write(t, dir, "b.go", "package a\n\nvar Name = \"old\"\n")

	res, err := run(t, "apply_patch", dir, map[string]any{"edits": []any{
		map[string]any{"path": "a.go", "old_string": "return a - b", "new_string": "return a + b"},
		map[string]any{"path": "b.go", "old_string": `var Name = "old"`, "new_string": `var Name = "new"`},
		map[string]any{"path": "a.go", "old_string": "package a\n", "new_string": "// Package a does arithmetic.\npackage a\n"},
	}})
	if err != nil {
		t.Fatalf("apply_patch: %v", err)
	}
	if got := read(t, dir, "a.go"); !strings.Contains(got, "return a + b") || !strings.Contains(got, "does arithmetic") {
		t.Errorf("a.go = %q", got)
	}
	if got := read(t, dir, "b.go"); !strings.Contains(got, `"new"`) {
		t.Errorf("b.go = %q", got)
	}
	if !strings.Contains(res.Output, "applied 3 edits to 2 files") {
		t.Errorf("output = %q", res.Output)
	}
}

func TestApplyPatchIsAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.go", "package a\n\nconst X = 1\n")
	write(t, dir, "b.go", "package a\n\nconst Y = 2\n")

	_, err := run(t, "apply_patch", dir, map[string]any{"edits": []any{
		map[string]any{"path": "a.go", "old_string": "const X = 1", "new_string": "const X = 10"},
		map[string]any{"path": "b.go", "old_string": "const Z = 3", "new_string": "const Z = 30"},
	}})
	if err == nil {
		t.Fatal("a failing hunk was accepted")
	}
	if !strings.Contains(err.Error(), "b.go") {
		t.Errorf("the error does not name the failing file: %v", err)
	}
	if got := read(t, dir, "a.go"); !strings.Contains(got, "const X = 1") {
		t.Errorf("a.go was written even though the patch failed: %q", got)
	}
	if got := read(t, dir, "b.go"); !strings.Contains(got, "const Y = 2") {
		t.Errorf("b.go changed: %q", got)
	}
}

func TestApplyPatchRejectsAnAmbiguousMatch(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.go", "package a\n\nvar A = 1\nvar A = 1\n")
	_, err := run(t, "apply_patch", dir, map[string]any{"edits": []any{
		map[string]any{"path": "a.go", "old_string": "var A = 1", "new_string": "var A = 2"},
	}})
	if err == nil {
		t.Fatal("an ambiguous match was accepted")
	}
	if !strings.Contains(err.Error(), "2") {
		t.Errorf("the error should say how many matches it found: %v", err)
	}
}

func TestApplyPatchCreatesAFile(t *testing.T) {
	dir := t.TempDir()
	_, err := run(t, "apply_patch", dir, map[string]any{"edits": []any{
		map[string]any{"path": "internal/new/new.go", "old_string": "", "new_string": "package new\n", "create": true},
	}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := read(t, dir, "internal/new/new.go"); got != "package new\n" {
		t.Errorf("created file = %q", got)
	}
}

func TestFindFilesMatchesGlobsWithoutARegex(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "main.go", "package main\n")
	write(t, dir, "internal/agent/agent.go", "package agent\n")
	write(t, dir, "internal/agent/agent_test.go", "package agent\n")
	write(t, dir, "node_modules/x/y.go", "package x\n")

	cases := map[string][]string{
		"*.go":                {"internal/agent/agent.go", "internal/agent/agent_test.go", "main.go"},
		"**/*_test.go":        {"internal/agent/agent_test.go"},
		"internal/*/*.go":     {"internal/agent/agent.go", "internal/agent/agent_test.go"},
		"internal/agent/*.go": {"internal/agent/agent.go", "internal/agent/agent_test.go"},
	}
	for pattern, want := range cases {
		res, err := run(t, "find_files", dir, map[string]any{"pattern": pattern})
		if err != nil {
			t.Fatalf("%s: %v", pattern, err)
		}
		got := strings.Fields(res.Output)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s = %v, want %v", pattern, got, want)
		}
	}
}

func TestRunTestsDetectsGoAndReportsTheVerdict(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "go.mod", "module demo\n\ngo 1.21\n")
	write(t, dir, "x.go", "package demo\n\nfunc Add(a, b int) int { return a - b }\n")
	write(t, dir, "x_test.go", "package demo\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatalf(\"bad\")\n\t}\n}\n")

	res, err := run(t, "run_tests", dir, map[string]any{"timeout_sec": 60})
	if err != nil {
		t.Fatalf("run_tests: %v", err)
	}
	if res.Meta["verdict"] != "fail" {
		t.Errorf("verdict = %q, want fail: %s", res.Meta["verdict"], res.Output)
	}
	if !strings.Contains(res.Output, "FAIL") {
		t.Errorf("output does not show the failure: %s", res.Output)
	}

	write(t, dir, "x.go", "package demo\n\nfunc Add(a, b int) int { return a + b }\n")
	res, err = run(t, "run_tests", dir, map[string]any{"timeout_sec": 60})
	if err != nil {
		t.Fatalf("run_tests after fix: %v", err)
	}
	if res.Meta["verdict"] != "pass" {
		t.Errorf("verdict = %q, want pass: %s", res.Meta["verdict"], res.Output)
	}
}

func TestDetectTestCommand(t *testing.T) {
	cases := []struct{ file, content, want string }{
		{"go.mod", "module x\n", "go test -count=1 ./..."},
		{"Cargo.toml", "[package]\n", "cargo test"},
		{"pyproject.toml", "[tool.pytest]\n", "python3 -m pytest -q"},
		{"package.json", `{"scripts":{"test":"jest"}}`, "npm test --silent"},
		{"Makefile", "build:\n\tgo build\ntest:\n\tgo test ./...\n", "make test"},
	}
	for _, c := range cases {
		dir := t.TempDir()
		write(t, dir, c.file, c.content)
		got, _ := DetectTestCommand(dir)
		if got != c.want {
			t.Errorf("%s -> %q, want %q", c.file, got, c.want)
		}
	}
	if got, _ := DetectTestCommand(t.TempDir()); got != "" {
		t.Errorf("empty dir -> %q, want none", got)
	}
}

func TestGitStatusAndDiff(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.txt", "one\n")
	for _, cmd := range []string{
		"git init -q",
		"git add -A",
		"git -c user.email=t@example.com -c user.name=t commit -qm first",
	} {
		if _, code, err := runIn(context.Background(), dir, cmd, 30e9, nil); err != nil || code != 0 {
			t.Fatalf("%s: %v (exit %d)", cmd, err, code)
		}
	}
	write(t, dir, "a.txt", "one\ntwo\n")

	res, err := run(t, "git_status", dir, map[string]any{})
	if err != nil {
		t.Fatalf("git_status: %v", err)
	}
	if !strings.Contains(res.Output, "a.txt") {
		t.Errorf("status does not mention the modified file: %q", res.Output)
	}

	res, err = run(t, "git_diff", dir, map[string]any{})
	if err != nil {
		t.Fatalf("git_diff: %v", err)
	}
	if !strings.Contains(res.Output, "+two") {
		t.Errorf("diff does not show the added line: %q", res.Output)
	}
}

func TestTodoWriteStoresAndValidates(t *testing.T) {
	dir := t.TempDir()
	list := &TodoList{}
	tool, _ := New().Get("todo_write")

	res, err := tool.Run(context.Background(), map[string]any{"todos": []any{
		map[string]any{"content": "read the failing test", "status": "done"},
		map[string]any{"content": "fix Add", "status": "in_progress"},
		map[string]any{"content": "run the tests", "status": "pending"},
	}}, &Ctx{Root: dir, Todos: list})
	if err != nil {
		t.Fatalf("todo_write: %v", err)
	}
	if !strings.Contains(res.Output, "1/3 done") || !strings.Contains(res.Output, "▸ fix Add") {
		t.Errorf("output = %q", res.Output)
	}
	if done, total := list.Counts(); done != 1 || total != 3 {
		t.Errorf("stored list = %d/%d, want 1/3", done, total)
	}

	_, err = tool.Run(context.Background(), map[string]any{"todos": []any{
		map[string]any{"content": "a", "status": "in_progress"},
		map[string]any{"content": "b", "status": "in_progress"},
	}}, &Ctx{Root: dir, Todos: list})
	if err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Errorf("two in_progress items should be rejected, got %v", err)
	}

	_, err = tool.Run(context.Background(), map[string]any{"todos": []any{
		map[string]any{"content": "a", "status": "doing"},
	}}, &Ctx{Root: dir, Todos: list})
	if err == nil {
		t.Error("an invalid status was accepted")
	}
	if done, total := list.Counts(); done != 1 || total != 3 {
		t.Errorf("a rejected write changed the list: %d/%d", done, total)
	}
}

// A half-written regex from a model should search for the text it typed, not
// fail with a syntax error the model cannot act on.
func TestSearchFallsBackToLiteralWhenTheRegexIsInvalid(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("func Reverse(s string) string {\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := New()
	tool, _ := reg.Get("search")
	res, err := tool.Run(context.Background(), map[string]any{"pattern": "Reverse("}, &Ctx{Root: dir})
	if err != nil {
		t.Fatalf("an invalid regex was fatal: %v", err)
	}
	if !strings.Contains(res.Output, "a.go:1") {
		t.Errorf("the literal fallback found nothing: %q", res.Output)
	}
	if !strings.Contains(res.Output, "literally") {
		t.Errorf("the output does not say it searched literally: %q", res.Output)
	}
}
