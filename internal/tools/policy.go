package tools

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// Mode is how much the agent is allowed to change without a person saying yes.
type Mode string

const (
	// ModeReadOnly lets the agent look and think, and changes nothing.
	ModeReadOnly Mode = "read-only"
	// ModeAsk asks before every change. In a non-interactive run there is
	// nobody to ask, so the change is refused.
	ModeAsk Mode = "ask"
	// ModeAuto applies changes without asking. It is only ever entered on
	// purpose, by --yes or by permission_mode: auto in the config.
	ModeAuto Mode = "auto"
)

// ParseMode reads a mode from a config or flag value.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "ask":
		return ModeAsk, nil
	case "read-only", "readonly", "read_only", "ro":
		return ModeReadOnly, nil
	case "auto", "auto-approve", "yolo", "yes":
		return ModeAuto, nil
	}
	return ModeAsk, fmt.Errorf("unknown permission mode %q: use read-only, ask or auto", s)
}

// Block is one action the policy refused, kept so the run can report it.
type Block struct {
	Tool   string
	Target string
	Reason string
}

// Change is one action a dry run would have taken.
type Change struct {
	Tool  string
	Title string
	Path  string
	Diff  string
	Note  string
}

// Policy decides what the agent may do, and remembers what it refused.
type Policy struct {
	Mode             Mode
	DryRun           bool
	AllowDestructive bool
	// Interactive means a person is watching and can answer a prompt. When it
	// is false, anything that needs an answer is refused instead.
	Interactive bool

	mu      sync.Mutex
	blocked []Block
	changes []Change
}

// NewPolicy builds a policy in the given mode.
func NewPolicy(mode Mode) *Policy { return &Policy{Mode: mode} }

// Block records a refusal.
func (p *Policy) Block(tool, target, reason string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.blocked = append(p.blocked, Block{Tool: tool, Target: target, Reason: reason})
	p.mu.Unlock()
}

// Blocks returns what was refused, in order.
func (p *Policy) Blocks() []Block {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Block(nil), p.blocked...)
}

// Record notes a change a dry run would have made.
func (p *Policy) Record(c Change) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.changes = append(p.changes, c)
	p.mu.Unlock()
}

// Changes returns the dry-run changes, in order.
func (p *Policy) Changes() []Change {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Change(nil), p.changes...)
}

// allowMutate says whether a file change may happen, and why not when it may
// not. The reason names the exact flag or config key that would allow it.
func (p *Policy) allowMutate() (bool, string) {
	if p == nil {
		return true, ""
	}
	switch p.Mode {
	case ModeReadOnly:
		return false, "read-only mode: no file may change. Start with --yes, or set permission_mode: auto in config.json, to allow edits."
	case ModeAsk:
		// A person watching can answer the prompt, and the agent asks before it
		// gets here. Refusing anyway made the interface a wall: the approval
		// frame appeared, the person pressed apply, and the edit was still
		// thrown away as if nobody were there.
		if p.Interactive {
			return true, ""
		}
		return false, "ask mode in a non-interactive run: nobody can approve this. Start with --yes, or set permission_mode: auto in config.json, to allow edits."
	}
	return true, ""
}

// AllowFileChange is the check for a write, an edit or a patch.
func (p *Policy) AllowFileChange(tool string, paths []string) (bool, string) {
	ok, why := p.allowMutate()
	if ok {
		return true, ""
	}
	target := strings.Join(paths, ", ")
	if len(paths) > 3 {
		target = strings.Join(paths[:3], ", ") + fmt.Sprintf(" and %d more", len(paths)-3)
	}
	p.Block(tool, target, why)
	return false, why
}

// NeedsApprovalReason explains a refusal for a tool that would have prompted,
// and names the way to allow it.
func (p *Policy) NeedsApprovalReason(tool string) string {
	if p == nil {
		return "needs approval"
	}
	if ok, why := p.allowMutate(); !ok {
		return why
	}
	return fmt.Sprintf("%s needs approval and there is nobody to ask. Start with --yes, or set permission_mode: auto in config.json.", tool)
}

// destructivePatterns are commands that remove or rewrite things in a way a
// person would want to know about before it happens.
var destructivePatterns = []struct {
	re     *regexp.Regexp
	reason string
}{
	{regexp.MustCompile(`\brm\s+(-[a-zA-Z]*[rR]|--recursive)`), "removes files recursively (rm -r)"},
	{regexp.MustCompile(`\bmkfs(\.\w+)?\b`), "formats a filesystem (mkfs)"},
	{regexp.MustCompile(`\bdd\s+[^|]*\bof=/dev/`), "writes raw bytes to a device (dd of=/dev/...)"},
	{regexp.MustCompile(`\b(shutdown|reboot|halt|poweroff)\b`), "shuts the machine down"},
	{regexp.MustCompile(`\bgit\s+push\b`), "publishes commits (git push)"},
	{regexp.MustCompile(`\bgit\s+reset\s+--hard\b`), "discards uncommitted work (git reset --hard)"},
	{regexp.MustCompile(`\bgit\s+clean\s+-[a-zA-Z]*[fd]`), "deletes untracked files (git clean -f)"},
	{regexp.MustCompile(`\bfind\b[^|]*-delete\b`), "deletes files (find -delete)"},
	{regexp.MustCompile(`\btruncate\s+-s\s*0\b`), "empties a file (truncate -s 0)"},
	{regexp.MustCompile(`\bchmod\s+-R\s+[0-7]*777\b`), "makes files world-writable (chmod -R 777)"},
	{regexp.MustCompile(`\bsudo\b`), "runs with root privileges (sudo)"},
	{regexp.MustCompile(`(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh`), "pipes a download into a shell"},
	{regexp.MustCompile(`:\(\)\s*\{`), "fork bomb"},
}

// DestructiveReason says why a shell command is dangerous, or "" when it is not.
func DestructiveReason(cmd string) string {
	flat := strings.Join(strings.Fields(cmd), " ")
	for _, p := range destructivePatterns {
		if p.re.MatchString(flat) {
			return p.reason
		}
	}
	return ""
}

// safeShellVerbs are commands that only read: they may run even in read-only
// mode, because looking is the point of that mode.
var safeShellVerbs = map[string]bool{
	"ls": true, "cat": true, "head": true, "tail": true, "wc": true, "file": true,
	"grep": true, "rg": true, "ag": true, "find": true, "tree": true, "pwd": true,
	"echo": true, "which": true, "type": true, "stat": true, "du": true, "df": true,
	"sort": true, "uniq": true, "cut": true, "awk": true, "sed": true, "jq": true,
	"diff": true, "comm": true, "basename": true, "dirname": true, "realpath": true,
	"go": true, "cargo": true, "npm": true, "pnpm": true, "yarn": true, "pytest": true,
	"python3": true, "python": true, "node": true, "git": true,
	"uname": true, "date": true, "env": true,
}

// safeSubverbs narrows the tools that can both read and write.
var safeSubverbs = map[string]map[string]bool{
	"go":      {"test": true, "build": true, "vet": true, "list": true, "version": true, "env": true, "doc": true},
	"cargo":   {"test": true, "check": true, "build": true, "tree": true, "--version": true},
	"npm":     {"ls": true, "test": true, "--version": true},
	"pnpm":    {"ls": true, "test": true, "--version": true},
	"yarn":    {"list": true, "test": true, "--version": true},
	"git":     {"status": true, "diff": true, "log": true, "show": true, "branch": true, "remote": true, "rev-parse": true, "ls-files": true, "blame": true, "describe": true},
	"python":  {"--version": true, "-V": true},
	"python3": {"--version": true, "-V": true},
	"node":    {"--version": true, "-v": true},
}

// readOnlyShell reports whether a command only looks at things. It is
// deliberately conservative: a redirect, a destructive pattern or an unknown
// verb means "no", because a false no costs a refusal and a false yes costs a
// repository.
func readOnlyShell(cmd string) bool {
	flat := strings.Join(strings.Fields(cmd), " ")
	if flat == "" || strings.ContainsAny(flat, ">") || DestructiveReason(flat) != "" {
		return false
	}
	for _, seg := range regexp.MustCompile(`(&&|\|\||;|\|)`).Split(flat, -1) {
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		verb := fields[0]
		if !safeShellVerbs[verb] {
			return false
		}
		// Some verbs can both read and write: only their reading
		// subcommands pass.
		if allowed, ok := safeSubverbs[verb]; ok {
			if len(fields) < 2 || !allowed[fields[1]] {
				return false
			}
		}
	}
	return true
}

// IsReadOnlyShell reports whether a command only reads, so an ask-mode run
// without a person can still look around and run tests.
func (p *Policy) IsReadOnlyShell(cmd string) bool { return readOnlyShell(cmd) }

// AllowShell is the check for a shell command. Destructive commands need
// allow_destructive, whatever the mode, because "auto" is about edits, not
// about wiping a machine.
func (p *Policy) AllowShell(cmd string) (bool, string) {
	if p == nil {
		return true, ""
	}
	if why := DestructiveReason(cmd); why != "" && !p.AllowDestructive {
		reason := fmt.Sprintf("blocked: %s. Set allow_destructive: true in config.json if that is really what you want.", why)
		p.Block("run_shell", cmd, reason)
		return false, reason
	}
	ok, why := p.allowMutate()
	if ok {
		return true, ""
	}
	if readOnlyShell(cmd) {
		// Reading is always allowed: that is what read-only means.
		return true, ""
	}
	reason := why + " This command is not a read-only one, so it is refused too."
	p.Block("run_shell", cmd, reason)
	return false, reason
}
