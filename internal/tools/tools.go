// Package tools is EINO's hands: read, write, edit, shell and search.
package tools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/wesoff98-creator/eino/internal/diff"
	"github.com/wesoff98-creator/eino/internal/gateway"
)

// Approval describes a change or command the user has to see before it runs.
type Approval struct {
	Tool  string
	Title string
	Path  string
	Body  string
	Diff  *diff.Result
	// Kind names the question: empty for a file change, or plan, step and
	// deviation in the security profile.
	Kind string
}

// Ctx is the runtime a tool gets: working root and an output stream.
type Ctx struct {
	// Todos is the agent's plan, shared with the interface.
	Todos *TodoList
	Root  string
	Emit  func(string)
	// Spawn runs a helper agent on a question and returns its conclusion.
	Spawn func(ctx context.Context, question string) (string, error)
	// Cap is how many bytes of command output the model may see. Zero means
	// DefaultOutputCap.
	Cap int
	// SecHooks is set in the security profile: the engagement and the session
	// callbacks the security tools need.
	SecHooks *SecHooks
}

// OutputCap is the byte budget for this run's command output.
func (c *Ctx) OutputCap() int {
	if c == nil || c.Cap <= 0 {
		return DefaultOutputCap
	}
	return c.Cap
}

// Result is what a tool hands back to the model.
type Result struct {
	Output string
	Meta   map[string]string
}

// Tool is one capability.
type Tool struct {
	Name          string
	Description   string
	Schema        map[string]any
	NeedsApproval bool
	// NeverAuto marks a tool whose approval a person must give: it is refused
	// even under --yes, because it changes the authorization itself.
	NeverAuto bool
	// PlanStep marks a tool that may only run as an approved step of a plan.
	PlanStep bool
	Preview  func(args map[string]any, root string) (*Approval, error)
	// PreviewSec builds the approval question for a security tool. A security
	// preview needs the engagement, and the engagement belongs to the session,
	// not to the registry the tool was registered in: a tool registered with no
	// hooks would otherwise refuse every plan with "no engagement is loaded".
	PreviewSec func(args map[string]any, root string, hooks *SecHooks) (*Approval, error)
	Run        func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error)
}

// Registry holds the tool set.
type Registry struct {
	tools map[string]*Tool
	order []string
}

// New builds the default tool set.
func New() *Registry {
	r := &Registry{tools: map[string]*Tool{}}
	for _, t := range []*Tool{readFile(), writeFile(), editFile(), applyPatch(), listDir(), searchTool(),
		findFiles(), runTests(), gitStatus(), gitDiff(), todoWrite(), shellTool()} {
		r.tools[t.Name] = t
		r.order = append(r.order, t.Name)
	}
	return r
}

// WithExplore adds the sub-agent tool. It is off by default: on a small
// repository the model reads directly and the helper only adds a round trip,
// so it has to be turned on deliberately.
func WithExplore(r *Registry) *Registry {
	t := ExploreTool()
	if _, ok := r.tools[t.Name]; !ok {
		r.tools[t.Name] = t
		r.order = append(r.order, t.Name)
	}
	return r
}

// Register adds a tool. It is how the security profile puts its own tools in
// and how a test swaps in a scanner that does not exist.
func (r *Registry) Register(t *Tool) {
	if t == nil || t.Name == "" {
		return
	}
	if _, ok := r.tools[t.Name]; !ok {
		r.order = append(r.order, t.Name)
	}
	r.tools[t.Name] = t
}

// Get returns a tool by name.
func (r *Registry) Get(name string) (*Tool, bool) {
	t, ok := r.tools[name]
	return t, ok
}

// Names lists tool names in a stable order.
// Remove drops a tool from the registry.
func (r *Registry) Remove(name string) {
	if _, ok := r.tools[name]; !ok {
		return
	}
	delete(r.tools, name)
	for i, n := range r.order {
		if n == name {
			r.order = append(r.order[:i], r.order[i+1:]...)
			break
		}
	}
}

func (r *Registry) Names() []string { return append([]string(nil), r.order...) }

// Defs converts the registry into the schema the model sees.
// DefsFor is Defs narrowed to a named set, in the registry's own order. The
// weak-model layer uses it to offer exactly one tool on the turn where only one
// tool is legal: a list of one is a different request from a list of twenty
// with a sentence asking for the right one.
func (r *Registry) DefsFor(names []string) []gateway.ToolDef {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	out := make([]gateway.ToolDef, 0, len(names))
	for _, n := range r.order {
		if !want[n] {
			continue
		}
		t := r.tools[n]
		out = append(out, gateway.ToolDef{
			Type: "function",
			Function: gateway.FunctionDef{
				Name:        t.Name,
				Description: t.Description,
				Parameters:  t.Schema,
			},
		})
	}
	return out
}

func (r *Registry) Defs() []gateway.ToolDef {
	out := make([]gateway.ToolDef, 0, len(r.order))
	for _, n := range r.order {
		t := r.tools[n]
		out = append(out, gateway.ToolDef{
			Type: "function",
			Function: gateway.FunctionDef{
				Name:        t.Name,
				Description: t.Description,
				Parameters:  t.Schema,
			},
		})
	}
	return out
}

// obj builds a JSON Schema object. "required" is left out when there is
// nothing required: a nil slice marshals to null, and strict validators (Groq)
// reject null there instead of treating the parameter list as optional.
func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func str(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func num(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

// list is an array of strings. It exists so a tool can take a set of URLs in
// one step instead of making the model call it once per URL.
func list(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

func s(args map[string]any, key string) string {
	if v, ok := args[key]; ok {
		if sv, ok := v.(string); ok {
			return sv
		}
	}
	return ""
}

func i(args map[string]any, key string, def int) int {
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// Resolve turns a tool path into a path inside the root.
func Resolve(root, p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("path is required")
	}
	if filepath.IsAbs(p) {
		return p, nil
	}
	return filepath.Join(root, p), nil
}

// Rel makes paths pretty in the UI.
func Rel(root, p string) string {
	if r, err := filepath.Rel(root, p); err == nil && !strings.HasPrefix(r, "..") {
		return r
	}
	return p
}

func readFile() *Tool {
	return &Tool{
		Name:        "read_file",
		Description: "Read a text file from the project. Returns numbered lines. Use offset/limit for large files.",
		Schema: obj(map[string]any{
			"path":   str("file path, relative to the project root"),
			"offset": num("1-based first line to read"),
			"limit":  num("how many lines to read (default 400)"),
		}, "path"),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			p, err := Resolve(tc.Root, s(args, "path"))
			if err != nil {
				return Result{}, err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return Result{}, err
			}
			lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
			off := i(args, "offset", 1)
			if off < 1 {
				off = 1
			}
			lim := i(args, "limit", 400)
			if lim <= 0 {
				lim = 400
			}
			end := off - 1 + lim
			if end > len(lines) {
				end = len(lines)
			}
			if off-1 >= len(lines) {
				return Result{Output: "(offset past end of file)"}, nil
			}
			var sb strings.Builder
			for n := off - 1; n < end; n++ {
				fmt.Fprintf(&sb, "%5d  %s\n", n+1, lines[n])
			}
			if end < len(lines) {
				fmt.Fprintf(&sb, "… %d more lines\n", len(lines)-end)
			}
			return Result{Output: sb.String(), Meta: map[string]string{"lines": strconv.Itoa(end - off + 1)}}, nil
		},
	}
}

func writeFile() *Tool {
	return &Tool{
		Name:          "write_file",
		Description:   "Create or overwrite a file with the given content.",
		NeedsApproval: true,
		Schema: obj(map[string]any{
			"path":    str("file path, relative to the project root"),
			"content": str("full file content"),
		}, "path", "content"),
		Preview: func(args map[string]any, root string) (*Approval, error) {
			p, err := Resolve(root, s(args, "path"))
			if err != nil {
				return nil, err
			}
			old, _ := os.ReadFile(p)
			d := diff.Unified(Rel(root, p), string(old), s(args, "content"), 3)
			title := "create"
			if len(old) > 0 {
				title = "overwrite"
			}
			return &Approval{Tool: "write_file", Title: title + " " + Rel(root, p), Path: Rel(root, p), Diff: &d, Body: d.Text()}, nil
		},
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			p, err := Resolve(tc.Root, s(args, "path"))
			if err != nil {
				return Result{}, err
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return Result{}, err
			}
			content := s(args, "content")
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				return Result{}, err
			}
			return Result{Output: fmt.Sprintf("wrote %d bytes to %s", len(content), Rel(tc.Root, p))}, nil
		},
	}
}

func editFile() *Tool {
	return &Tool{
		Name:          "edit_file",
		Description:   "Replace one exact, unique snippet in a file. old_string must match the file byte for byte and appear exactly once.",
		NeedsApproval: true,
		Schema: obj(map[string]any{
			"path":       str("file path, relative to the project root"),
			"old_string": str("exact text to replace"),
			"new_string": str("replacement text"),
		}, "path", "old_string", "new_string"),
		Preview: func(args map[string]any, root string) (*Approval, error) {
			p, err := Resolve(root, s(args, "path"))
			if err != nil {
				return nil, err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			next, err := diff.Apply(string(b), s(args, "old_string"), s(args, "new_string"))
			if err != nil {
				return nil, err
			}
			d := diff.Unified(Rel(root, p), string(b), next, 3)
			return &Approval{Tool: "edit_file", Title: "edit " + Rel(root, p), Path: Rel(root, p), Diff: &d, Body: d.Text()}, nil
		},
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			p, err := Resolve(tc.Root, s(args, "path"))
			if err != nil {
				return Result{}, err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return Result{}, err
			}
			next, err := diff.Apply(string(b), s(args, "old_string"), s(args, "new_string"))
			if err != nil && strings.Contains(err.Error(), "not found") {
				// Models routinely send spaces where the file has tabs. If the
				// only difference is indentation and the match is unique, apply
				// it instead of making the model guess again.
				if loose, ok := diff.ApplyLoose(string(b), s(args, "old_string"), s(args, "new_string")); ok {
					if werr := os.WriteFile(p, []byte(loose), 0o644); werr == nil {
						d := diff.Unified(Rel(tc.Root, p), string(b), loose, 0)
						return Result{Output: fmt.Sprintf("edited %s (%s; matched ignoring indentation)", Rel(tc.Root, p), d.Stats())}, nil
					}
				}
			}
			if err != nil {
				// A miss is the most common small-model failure. Show the text
				// that is actually there instead of only saying it did not
				// match, so the next attempt can succeed.
				if line, block, ok := diff.ClosestBlock(string(b), s(args, "old_string")); ok {
					return Result{}, fmt.Errorf("%w. The closest text in the file is at line %d:\n%s\nUse it exactly as written, or use write_file for a larger change.", err, line, block)
				}
				return Result{}, err
			}
			if err := os.WriteFile(p, []byte(next), 0o644); err != nil {
				return Result{}, err
			}
			d := diff.Unified(Rel(tc.Root, p), string(b), next, 0)
			return Result{Output: fmt.Sprintf("edited %s (%s)", Rel(tc.Root, p), d.Stats())}, nil
		},
	}
}

func listDir() *Tool {
	return &Tool{
		Name:        "list_dir",
		Description: "List files and directories under a path. Set depth above 1 for a recursive tree; this is the tree view, there is no separate tree tool.",
		Schema: obj(map[string]any{
			"path":  str("directory path, defaults to the project root"),
			"depth": num("how many levels to list, default 1 (one directory), max 4"),
		}, "path"),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			p := s(args, "path")
			if p == "" {
				p = "."
			}
			abs, err := Resolve(tc.Root, p)
			if err != nil {
				return Result{}, err
			}
			if depth := i(args, "depth", 1); depth > 1 {
				if depth > 4 {
					depth = 4
				}
				var sb strings.Builder
				count := 0
				var walk func(dir, prefix string, level int)
				walk = func(dir, prefix string, level int) {
					ents, err := os.ReadDir(dir)
					if err != nil || count > 400 {
						return
					}
					for _, e := range ents {
						if count > 400 {
							sb.WriteString(prefix + "… (truncated)\n")
							return
						}
						name := e.Name()
						if strings.HasPrefix(name, ".git") {
							continue
						}
						count++
						if e.IsDir() {
							sb.WriteString(prefix + name + "/\n")
							if level < depth {
								walk(filepath.Join(dir, name), prefix+"  ", level+1)
							}
							continue
						}
						sb.WriteString(prefix + name + "\n")
					}
				}
				walk(abs, "", 1)
				return Result{Output: sb.String()}, nil
			}
			ents, err := os.ReadDir(abs)
			if err != nil {
				return Result{}, err
			}
			var sb strings.Builder
			for _, e := range ents {
				name := e.Name()
				if e.IsDir() {
					sb.WriteString(name + "/\n")
					continue
				}
				info, _ := e.Info()
				size := int64(0)
				if info != nil {
					size = info.Size()
				}
				fmt.Fprintf(&sb, "%s  (%d B)\n", name, size)
			}
			if sb.Len() == 0 {
				sb.WriteString("(empty)\n")
			}
			return Result{Output: sb.String()}, nil
		},
	}
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, ".venv": true, "__pycache__": true, ".next": true,
	"target": true, ".idea": true, ".cache": true,
}

func searchTool() *Tool {
	return &Tool{
		Name:        "search",
		Description: "Search file contents with a regular expression. Returns path:line: text matches.",
		Schema: obj(map[string]any{
			"pattern": str("Go regular expression"),
			"path":    str("directory to search, defaults to the project root"),
			"glob":    str("only files whose name matches this glob, e.g. *.go"),
			"max":     num("maximum matches (default 40)"),
		}, "pattern"),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			pat := s(args, "pattern")
			re, err := regexp.Compile(pat)
			literal := false
			if err != nil {
				// Models send half-written regexes ("Reverse("). Searching for
				// the text they typed is far more useful than a syntax error.
				re = regexp.MustCompile(regexp.QuoteMeta(pat))
				literal = true
			}
			root := tc.Root
			if p := s(args, "path"); p != "" {
				root, err = Resolve(tc.Root, p)
				if err != nil {
					return Result{}, err
				}
			}
			glob := s(args, "glob")
			max := i(args, "max", 40)
			if max <= 0 {
				max = 40
			}
			var sb strings.Builder
			hits := 0
			filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					if skipDirs[d.Name()] {
						return filepath.SkipDir
					}
					return nil
				}
				if glob != "" {
					if ok, _ := filepath.Match(glob, d.Name()); !ok {
						return nil
					}
				}
				info, err := d.Info()
				if err != nil || info.Size() > 2_000_000 {
					return nil
				}
				b, err := os.ReadFile(p)
				if err != nil {
					return nil
				}
				for n, line := range strings.Split(string(b), "\n") {
					if re.MatchString(line) {
						fmt.Fprintf(&sb, "%s:%d: %s\n", Rel(tc.Root, p), n+1, strings.TrimRight(line, "\r"))
						hits++
						if hits >= max {
							fmt.Fprintf(&sb, "… stopped at %d matches\n", max)
							return filepath.SkipAll
						}
					}
				}
				return nil
			})
			if hits == 0 {
				if literal {
					return Result{Output: fmt.Sprintf("no matches for %q (searched literally: it is not a valid regular expression)", pat)}, nil
				}
				return Result{Output: "no matches"}, nil
			}
			if literal {
				sb.WriteString("(searched for that text literally: it is not a valid regular expression)\n")
			}
			return Result{Output: sb.String(), Meta: map[string]string{"matches": strconv.Itoa(hits)}}, nil
		},
	}
}

func shellTool() *Tool {
	return &Tool{
		Name:          "run_shell",
		Description:   "Run a shell command in the project root and return its combined output.",
		NeedsApproval: true,
		Schema: obj(map[string]any{
			"command":     str("shell command to run"),
			"timeout_sec": num("timeout in seconds, default 120"),
		}, "command"),
		Preview: func(args map[string]any, root string) (*Approval, error) {
			cmd := s(args, "command")
			return &Approval{Tool: "run_shell", Title: cmd, Body: cmd}, nil
		},
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			cmdline := s(args, "command")
			timeout := i(args, "timeout_sec", 120)
			if timeout <= 0 {
				timeout = 120
			}
			cctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
			defer cancel()

			cmd := exec.CommandContext(cctx, "bash", "-lc", cmdline)
			cmd.Dir = tc.Root
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Cancel = func() error {
				if cmd.Process != nil {
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
				return nil
			}
			pr, pw, err := os.Pipe()
			if err != nil {
				return Result{}, err
			}
			cmd.Stdout = pw
			cmd.Stderr = pw
			if err := cmd.Start(); err != nil {
				pw.Close()
				pr.Close()
				return Result{}, err
			}
			pw.Close()

			var mu sync.Mutex
			sb := newStreamBuf(64<<10, 64<<10)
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
						if tc.Emit != nil {
							tc.Emit(chunk)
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
				return Result{Output: out + fmt.Sprintf("\n[timeout after %ds]", timeout)}, fmt.Errorf("timed out after %ds", timeout)
			}
			if werr != nil && code == 0 {
				code = 1
			}
			if strings.TrimSpace(out) == "" {
				out = "(no output)"
			}
			// Same reason as run_tests: a log dump must not ride along in the
			// conversation for every later round trip.
			out, _ = CapOutput(out, tc.OutputCap())
			return Result{
				Output: out + fmt.Sprintf("\n[exit %d]", code),
				Meta:   map[string]string{"exit": strconv.Itoa(code)},
			}, nil
		},
	}
}

// SortedNames is a helper for help output.
func SortedNames(r *Registry) []string {
	n := r.Names()
	sort.Strings(n)
	return n
}
