package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// runIn runs a command in root and returns combined output and the exit code.
// The process group is killed on timeout or cancel, so a stuck child cannot
// outlive the turn.
func runIn(ctx context.Context, root, cmdline string, timeout time.Duration, emit func(string)) (string, int, error) {
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, "bash", "-lc", cmdline)
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return "", 0, err
	}
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		return "", 0, err
	}
	pw.Close()

	var mu sync.Mutex
	sb := newStreamBuf(128<<10, 128<<10)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, err := pr.Read(buf)
			if n > 0 {
				chunk := string(buf[:n])
				mu.Lock()
				sb.Write(buf[:n])
				mu.Unlock()
				if emit != nil {
					emit(chunk)
				}
			}
			if err != nil {
				return
			}
		}
	}()
	werr := cmd.Wait()
	<-done
	pr.Close()
	mu.Lock()
	out := sb.String()
	mu.Unlock()

	code := 0
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if cctx.Err() == context.DeadlineExceeded {
		return out, code, fmt.Errorf("timed out after %s", timeout)
	}
	if werr != nil && code == 0 {
		code = 1
	}
	return out, code, nil
}

// matchSegments matches slash-separated path segments, where ** spans any
// number of them.
func matchSegments(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(name); i++ {
			if matchSegments(pat[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	ok, err := filepath.Match(pat[0], name[0])
	if err != nil || !ok {
		return false
	}
	return matchSegments(pat[1:], name[1:])
}

func matchGlob(pattern, rel string) bool {
	pat := strings.Split(strings.Trim(filepath.ToSlash(pattern), "/"), "/")
	if !strings.Contains(pattern, "/") {
		// A bare pattern like *.go should find matches at any depth.
		pat = append([]string{"**"}, pat...)
	}
	return matchSegments(pat, strings.Split(filepath.ToSlash(rel), "/"))
}

func findFiles() *Tool {
	return &Tool{
		Name:        "find_files",
		Description: "Find files by name or glob pattern, without needing a regex. Supports *, ? and **, for example **/*.go or internal/*/*_test.go. Returns paths relative to the project root.",
		Schema: obj(map[string]any{
			"pattern": str("glob pattern, for example **/*.go"),
			"path":    str("directory to search, defaults to the project root"),
			"max":     num("maximum results (default 200)"),
		}, "pattern"),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			pattern := s(args, "pattern")
			if strings.TrimSpace(pattern) == "" {
				return Result{}, fmt.Errorf("pattern is required")
			}
			root := tc.Root
			if p := s(args, "path"); p != "" {
				r, err := Resolve(tc.Root, p)
				if err != nil {
					return Result{}, err
				}
				root = r
			}
			max := i(args, "max", 200)
			if max <= 0 {
				max = 200
			}
			var hits []string
			err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					if skipDirs[d.Name()] && p != root {
						return filepath.SkipDir
					}
					return nil
				}
				rel, err := filepath.Rel(tc.Root, p)
				if err != nil {
					return nil
				}
				if matchGlob(pattern, rel) {
					hits = append(hits, rel)
					if len(hits) >= max {
						return filepath.SkipAll
					}
				}
				return nil
			})
			if err != nil {
				return Result{}, err
			}
			sort.Strings(hits)
			if len(hits) == 0 {
				return Result{Output: "no files match " + pattern}, nil
			}
			return Result{Output: strings.Join(hits, "\n"), Meta: map[string]string{"files": fmt.Sprint(len(hits))}}, nil
		},
	}
}

// DetectTestCommand works out how a project runs its tests.
func DetectTestCommand(root string) (string, string) {
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(root, name))
		return err == nil
	}
	switch {
	case exists("go.mod"):
		return "go test -count=1 ./...", "go.mod"
	case exists("Cargo.toml"):
		return "cargo test", "Cargo.toml"
	case exists("pyproject.toml") || exists("pytest.ini") || exists("tox.ini"):
		return "python3 -m pytest -q", "python project"
	case exists("package.json"):
		var pkg struct {
			Scripts map[string]string `json:"scripts"`
		}
		if b, err := os.ReadFile(filepath.Join(root, "package.json")); err == nil {
			_ = json.Unmarshal(b, &pkg)
		}
		if _, ok := pkg.Scripts["test"]; ok {
			switch {
			case exists("pnpm-lock.yaml"):
				return "pnpm test", "package.json"
			case exists("yarn.lock"):
				return "yarn test", "package.json"
			default:
				return "npm test --silent", "package.json"
			}
		}
	case exists("Makefile"):
		if b, err := os.ReadFile(filepath.Join(root, "Makefile")); err == nil && strings.Contains(string(b), "\ntest:") {
			return "make test", "Makefile"
		}
	}
	return "", ""
}

func runTests() *Tool {
	return &Tool{
		Name: "run_tests",
		Description: "Run the project's tests and report the result. The command is detected from the project " +
			"(go.mod, Cargo.toml, package.json, pyproject.toml, Makefile) unless you pass one. Use this after every change.",
		NeedsApproval: true,
		Schema: obj(map[string]any{
			"command":     str("override the detected test command"),
			"path":        str("directory to run in, defaults to the project root"),
			"timeout_sec": num("timeout in seconds, default 300"),
		}),
		Preview: func(args map[string]any, root string) (*Approval, error) {
			cmd := s(args, "command")
			why := "given"
			if cmd == "" {
				cmd, why = DetectTestCommand(root)
				if cmd == "" {
					return nil, fmt.Errorf("no test command detected; pass one explicitly")
				}
			}
			return &Approval{Tool: "run_tests", Title: "run tests: " + cmd, Body: fmt.Sprintf("%s\n(detected from %s)", cmd, why)}, nil
		},
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			root := tc.Root
			if p := s(args, "path"); p != "" {
				r, err := Resolve(tc.Root, p)
				if err != nil {
					return Result{}, err
				}
				root = r
			}
			cmd := s(args, "command")
			if cmd == "" {
				detected, _ := DetectTestCommand(root)
				if detected == "" {
					return Result{}, fmt.Errorf("no test command detected in %s; pass command explicitly", Rel(tc.Root, root))
				}
				cmd = detected
			}
			timeout := i(args, "timeout_sec", 300)
			out, code, err := runIn(ctx, root, cmd, time.Duration(timeout)*time.Second, tc.Emit)
			// A failing suite can print hundreds of kilobytes, and every byte is
			// re-sent on each later round trip of the same turn.
			out, _ = CapOutput(out, tc.OutputCap())
			verdict := "pass"
			if code != 0 {
				verdict = "fail"
			}
			if strings.TrimSpace(out) == "" {
				out = "(no output)"
			}
			res := Result{
				Output: out + fmt.Sprintf("\n[tests %s · exit %d · %s]", verdict, code, cmd),
				Meta:   map[string]string{"exit": fmt.Sprint(code), "verdict": verdict},
			}
			if err != nil {
				return res, err
			}
			return res, nil
		},
	}
}

func gitStatus() *Tool {
	return &Tool{
		Name:        "git_status",
		Description: "Show the working tree status: branch, staged and unstaged changes, untracked files.",
		Schema:      obj(map[string]any{}),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			out, code, err := runIn(ctx, tc.Root, "git status --porcelain=v1 -b", 30*time.Second, nil)
			if err != nil {
				return Result{}, err
			}
			if code != 0 {
				return Result{Output: strings.TrimSpace(out) + "\n[not a git repository, or git failed]"}, nil
			}
			if strings.TrimSpace(out) == "" {
				return Result{Output: "clean working tree"}, nil
			}
			return Result{Output: out}, nil
		},
	}
}

func gitDiff() *Tool {
	return &Tool{
		Name:        "git_diff",
		Description: "Show a diff of uncommitted changes, optionally staged or limited to one path.",
		Schema: obj(map[string]any{
			"path":   str("limit the diff to this path"),
			"staged": map[string]any{"type": "boolean", "description": "show staged changes instead of unstaged"},
			"stat":   map[string]any{"type": "boolean", "description": "summary of changed files only"},
		}),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			cmd := "git diff --no-color"
			if b, ok := args["staged"].(bool); ok && b {
				cmd = "git diff --no-color --cached"
			}
			if b, ok := args["stat"].(bool); ok && b {
				cmd += " --stat"
			}
			if p := s(args, "path"); p != "" {
				cmd += " -- " + p
			}
			out, code, err := runIn(ctx, tc.Root, cmd, 60*time.Second, nil)
			if err != nil {
				return Result{}, err
			}
			if code != 0 {
				return Result{Output: strings.TrimSpace(out) + "\n[git diff failed]"}, nil
			}
			if strings.TrimSpace(out) == "" {
				return Result{Output: "no changes"}, nil
			}
			if len(out) > 64000 {
				out = out[:64000] + "\n… [diff truncated]"
			}
			return Result{Output: out}, nil
		},
	}
}

// RunVerification runs a project's test command for the agent's own check,
// with a fixed generous timeout and no approval prompt.
func RunVerification(ctx context.Context, root, cmdline string) (string, int, error) {
	return runIn(ctx, root, cmdline, 300*time.Second, nil)
}
