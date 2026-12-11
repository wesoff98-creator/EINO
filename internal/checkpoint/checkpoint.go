// Package checkpoint keeps a copy of every file an edit touches, so a bad
// change is reversible. One entry per mutating tool call, newest last.
package checkpoint

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// File is one path captured before it was changed.
type File struct {
	Path    string `json:"path"`    // absolute path
	Existed bool   `json:"existed"` // false means the tool created it
	Backup  string `json:"backup"`  // file inside the entry dir, empty when !Existed
}

// Entry is one mutating tool call.
type Entry struct {
	ID    int       `json:"id"`
	Time  time.Time `json:"time"`
	Tool  string    `json:"tool"`
	Files []File    `json:"files"`
	// Turn groups the entries of one user turn, so undo walks back a turn at a
	// time rather than a tool call at a time. A turn that edited four files is
	// one undo, and it is still one undo when the model switched mid-turn.
	Turn int `json:"turn,omitempty"`
}

// Store is a directory of entries.
type Store struct {
	Dir string
}

// NewStore returns a store rooted at dir, creating it on first write.
func NewStore(dir string) *Store { return &Store{Dir: dir} }

func (s *Store) nextID() (int, error) {
	entries, err := s.List()
	if err != nil {
		return 0, err
	}
	max := 0
	for _, e := range entries {
		if e.ID > max {
			max = e.ID
		}
	}
	return max + 1, nil
}

// Snap records the current content of every path that exists. Paths that do
// not exist are recorded as absent, so undoing a creation removes the file.
func (s *Store) Snap(tool string, turn int, paths []string) (*Entry, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	id, err := s.nextID()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(s.Dir, fmt.Sprintf("%04d", id))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	e := &Entry{ID: id, Time: time.Now(), Tool: tool, Turn: turn}
	seen := map[string]bool{}
	for i, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			if os.IsNotExist(err) {
				e.Files = append(e.Files, File{Path: abs})
				continue
			}
			return nil, err
		}
		backup := filepath.Join(dir, fmt.Sprintf("%d.bak", i))
		if err := os.WriteFile(backup, data, 0o600); err != nil {
			return nil, err
		}
		e.Files = append(e.Files, File{Path: abs, Existed: true, Backup: backup})
	}
	blob, _ := json.MarshalIndent(e, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "entry.json"), blob, 0o600); err != nil {
		return nil, err
	}
	return e, nil
}

// List returns every entry, oldest first.
func (s *Store) List() ([]Entry, error) {
	des, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Entry
	for _, de := range des {
		if !de.IsDir() {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(s.Dir, de.Name(), "entry.json"))
		if err != nil {
			continue
		}
		var e Entry
		if json.Unmarshal(blob, &e) == nil {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Last returns the newest entry, or nil when there is nothing to undo.
func (s *Store) Last() (*Entry, error) {
	all, err := s.List()
	if err != nil || len(all) == 0 {
		return nil, err
	}
	return &all[len(all)-1], nil
}

// Restore puts every file in the entry back the way it was and drops the entry.
// It returns the paths it touched.
func (s *Store) Restore(e *Entry) ([]string, error) {
	var touched []string
	for _, f := range e.Files {
		if f.Existed {
			data, err := os.ReadFile(f.Backup)
			if err != nil {
				return touched, fmt.Errorf("cannot read backup for %s: %w", f.Path, err)
			}
			if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
				return touched, err
			}
			if err := os.WriteFile(f.Path, data, 0o644); err != nil {
				return touched, err
			}
		} else {
			if err := os.Remove(f.Path); err != nil && !os.IsNotExist(err) {
				return touched, err
			}
		}
		touched = append(touched, f.Path)
	}
	if err := os.RemoveAll(filepath.Join(s.Dir, fmt.Sprintf("%04d", e.ID))); err != nil {
		return touched, err
	}
	return touched, nil
}

// LastTurn is the newest turn number in the store, or 0 when it is empty.
func (s *Store) LastTurn() (int, error) {
	all, err := s.List()
	if err != nil || len(all) == 0 {
		return 0, err
	}
	max := 0
	for _, e := range all {
		if e.Turn > max {
			max = e.Turn
		}
	}
	return max, nil
}

// UndoTurn puts every file touched in one turn back the way it was before that
// turn started, and drops those entries. Newest entry first, so the earliest
// copy of each path wins and a file created during the turn is removed again.
func (s *Store) UndoTurn(turn int) ([]string, error) {
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var touched []string
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Turn != turn {
			continue
		}
		paths, err := s.Restore(&all[i])
		if err != nil {
			return touched, err
		}
		for _, p := range paths {
			if !seen[p] {
				seen[p] = true
				touched = append(touched, p)
			}
		}
	}
	return touched, nil
}

// Undo restores the newest entry. It reports how many files it put back.
func (s *Store) Undo() (int, *Entry, error) {
	e, err := s.Last()
	if err != nil || e == nil {
		return 0, nil, err
	}
	touched, err := s.Restore(e)
	return len(touched), e, err
}

// TurnChanges describes what one turn changed, as unified diffs against the
// state the turn started from. It reads the backups, so it works with no git
// repository anywhere and never touches one.
func (s *Store) TurnChanges(turn int) ([]TurnChange, error) {
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	// The earliest entry of the turn holds the pre-turn copy of each path.
	first := map[string]File{}
	var order []string
	for _, e := range all {
		if e.Turn != turn {
			continue
		}
		for _, f := range e.Files {
			if _, ok := first[f.Path]; !ok {
				first[f.Path] = f
				order = append(order, f.Path)
			}
		}
	}
	sort.Strings(order)
	var out []TurnChange
	for _, p := range order {
		f := first[p]
		before := ""
		if f.Existed {
			if data, err := os.ReadFile(f.Backup); err == nil {
				before = string(data)
			}
		}
		after := ""
		if data, err := os.ReadFile(p); err == nil {
			after = string(data)
		}
		if before == after {
			continue
		}
		out = append(out, TurnChange{Path: p, Existed: f.Existed, Before: before, After: after})
	}
	return out, nil
}

// TurnChange is one file's change in a turn.
type TurnChange struct {
	Path    string
	Existed bool
	Before  string
	After   string
}
