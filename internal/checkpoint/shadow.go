package checkpoint

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Shadow is a whole-tree snapshot kept in its own git directory. It never
// touches the user's repository: the objects live under EINO's checkpoint
// directory, GIT_DIR points there, and the user's HEAD, index and history are
// left exactly as they were. It works in a directory that is not a repo at all,
// which is the case that matters: his project may have no git.
type Shadow struct {
	GitDir   string
	WorkTree string
}

// NewShadow points a shadow at a git dir and the tree it should watch.
func NewShadow(gitDir, workTree string) *Shadow {
	return &Shadow{GitDir: gitDir, WorkTree: workTree}
}

// Available reports whether git can be used at all. No git means no shadow:
// the per-file checkpoints still work, so this is an extra net, not the only one.
func (s *Shadow) Available() bool {
	if s == nil {
		return false
	}
	_, err := exec.LookPath("git")
	return err == nil
}

func (s *Shadow) run(args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = s.WorkTree
	cmd.Env = append(os.Environ(),
		"GIT_DIR="+s.GitDir,
		"GIT_WORK_TREE="+s.WorkTree,
		"GIT_AUTHOR_NAME=EINO", "GIT_AUTHOR_EMAIL=eino@localhost",
		"GIT_COMMITTER_NAME=EINO", "GIT_COMMITTER_EMAIL=eino@localhost",
		"GIT_CONFIG_NOSYSTEM=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Init creates the shadow repository if it does not exist yet.
func (s *Shadow) Init() error {
	if err := os.MkdirAll(s.GitDir, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(s.GitDir, "HEAD")); err == nil {
		return nil
	}
	if _, err := s.run("init", "--quiet"); err != nil {
		return err
	}
	// Nothing from the user's own ignore rules should decide what a safety
	// snapshot keeps: everything in the tree is captured.
	if _, err := s.run("config", "core.excludesFile", os.DevNull); err != nil {
		return err
	}
	if _, err := s.run("config", "core.autocrlf", "false"); err != nil {
		return err
	}
	// The shadow usually lives inside the tree it watches (.eino/checkpoints),
	// so it must not try to snapshot its own index: that corrupts it.
	var excl []string
	if rel, err := filepath.Rel(s.WorkTree, s.GitDir); err == nil && !strings.HasPrefix(rel, "..") {
		excl = append(excl, "/"+filepath.ToSlash(rel)+"/")
	}
	excl = append(excl, "/.eino/")
	infoDir := filepath.Join(s.GitDir, "info")
	if err := os.MkdirAll(infoDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(infoDir, "exclude"), []byte(strings.Join(excl, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return nil
}

// Commit records the whole tree under a message naming the turn.
func (s *Shadow) Commit(turn int, note string) error {
	if err := s.Init(); err != nil {
		return err
	}
	if _, err := s.run("add", "-A", "."); err != nil {
		return err
	}
	msg := fmt.Sprintf("turn %d: %s (%s)", turn, note, time.Now().Format("15:04:05"))
	// --allow-empty: a turn that changed nothing is still a point in the log,
	// so turn numbers in the shadow line up with the turns undo talks about.
	if _, err := s.run("commit", "--quiet", "--allow-empty", "-m", msg); err != nil {
		return err
	}
	return nil
}

// ShadowCommit is one recorded turn.
type ShadowCommit struct {
	Hash string
	Turn int
	When string
	Note string
}

// Log lists the recorded turns, newest first.
func (s *Shadow) Log() ([]ShadowCommit, error) {
	out, err := s.run("log", "--format=%H%x09%s")
	if err != nil {
		return nil, err
	}
	var commits []ShadowCommit
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		c := ShadowCommit{Hash: parts[0]}
		if len(parts) > 1 {
			c.Note = parts[1]
			fmt.Sscanf(parts[1], "turn %d:", &c.Turn)
		}
		commits = append(commits, c)
	}
	return commits, nil
}

// RestoreTurn puts the tree back to how it looked before the given turn, using
// the shadow commit made at the start of it. Tracked files are rewritten; files
// the turn created are removed because they do not exist in that commit.
func (s *Shadow) RestoreTurn(turn int) error {
	commits, err := s.Log()
	if err != nil {
		return err
	}
	var target string
	for _, c := range commits {
		if c.Turn == turn {
			target = c.Hash // newest first: the last commit of that turn wins
		}
	}
	if target == "" {
		return fmt.Errorf("no shadow snapshot for turn %d", turn)
	}
	// Read the tree out of that commit rather than resetting: reset would also
	// move HEAD and could delete files the user made outside the turn.
	if _, err := s.run("checkout", target, "--", "."); err != nil {
		return err
	}
	return nil
}

// DiffTurn shows what a turn changed, as a git diff of that commit against its
// parent.
func (s *Shadow) DiffTurn(turn int) (string, error) {
	commits, err := s.Log()
	if err != nil {
		return "", err
	}
	for _, c := range commits {
		if c.Turn == turn {
			return s.run("show", "--format=", "--no-color", c.Hash)
		}
	}
	return "", fmt.Errorf("no shadow snapshot for turn %d", turn)
}
