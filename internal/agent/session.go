package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// agentsFile is the project instructions file, read at startup.
const agentsFile = "AGENTS.md"

// maxAgentsBytes keeps a huge instructions file from eating the window.
const maxAgentsBytes = 16000

// LoadAgentsFile reads AGENTS.md from the project root. Missing is not an error.
func LoadAgentsFile(root string) (string, error) {
	b, err := os.ReadFile(filepath.Join(root, agentsFile))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	s := string(b)
	if len(s) > maxAgentsBytes {
		s = s[:maxAgentsBytes] + "\n… [AGENTS.md truncated]"
	}
	return s, nil
}

// Saved is a conversation on disk.
type Saved struct {
	Name     string            `json:"name"`
	Root     string            `json:"root"`
	Updated  time.Time         `json:"updated"`
	Messages []gateway.Message `json:"messages"`
	// Internal lists the indexes in Messages that the user never wrote, so a
	// resumed session does not put words in his mouth.
	Internal []int         `json:"internal,omitempty"`
	Todos    []tools.Todo  `json:"todos,omitempty"`
	Total    gateway.Usage `json:"total"`
	Last     string        `json:"last_model,omitempty"`
}

// SessionsDir is where conversations live.
func SessionsDir(home string) string { return filepath.Join(home, "sessions") }

// Save writes the conversation so it can be resumed later.
func (s *Session) Save(path, name string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	saved := Saved{
		Name:     name,
		Root:     s.Root,
		Updated:  time.Now(),
		Messages: s.Msgs,
		Internal: s.internalIndexes(),
		Todos:    s.Todos.Items(),
		Total:    s.Total,
		Last:     s.LastModel,
	}
	b, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Resume restores a saved conversation into this session. It returns how many
// messages came back.
func (s *Session) Resume(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var saved Saved
	if err := json.Unmarshal(b, &saved); err != nil {
		return 0, fmt.Errorf("session %s is not readable: %w", path, err)
	}
	if len(saved.Messages) == 0 {
		return 0, nil
	}
	// Keep this session's own system prompt: it carries the current root and
	// the current instructions, which may have changed since the save.
	rest := saved.Messages
	shift := 0
	if rest[0].Role == "system" {
		rest = rest[1:]
		shift = 1
	}
	// The nudges stay in the conversation for the model, but the replay has
	// to know which of them they are so it does not show them as his words.
	flags := make([]bool, len(rest))
	for _, i := range saved.Internal {
		i -= shift
		if i >= 0 && i < len(flags) {
			flags[i] = true
		}
	}
	// Pad the flags to the messages already here first: the new ones go on
	// the end, in step with the messages.
	base := s.paddedHidden()
	s.hidden = append(append([]bool{}, base...), flags...)
	s.Msgs = append(s.Msgs, rest...)
	s.Todos.Set(saved.Todos)
	s.Total = saved.Total
	s.LastModel = saved.Last
	return len(rest), nil
}

// add appends a message that is part of the conversation the user sees.
func (s *Session) add(m gateway.Message) {
	s.hidden = append(s.paddedHidden(), false)
	s.Msgs = append(s.Msgs, m)
}

// appendInternal records a message the user never wrote. It goes to the model,
// but it is not part of the conversation the user sees or resumes into.
func (s *Session) appendInternal(m gateway.Message) {
	s.hidden = append(s.paddedHidden(), true)
	s.Msgs = append(s.Msgs, m)
}

// paddedHidden returns the hidden flags, padded or cut to the message count so
// the two slices can never disagree about which message is which.
func (s *Session) paddedHidden() []bool {
	h := s.hidden
	if len(h) < len(s.Msgs) {
		h = append(h, make([]bool, len(s.Msgs)-len(h))...)
	}
	if len(h) > len(s.Msgs) {
		h = h[:len(s.Msgs)]
	}
	s.hidden = h
	return h
}

// IsInternal reports whether message i was written by the agent, not the user.
func (s *Session) IsInternal(i int) bool {
	h := s.paddedHidden()
	return i >= 0 && i < len(h) && h[i]
}

// internalIndexes is the sorted list of internal message indexes, for saving.
func (s *Session) internalIndexes() []int {
	var out []int
	for i, hid := range s.paddedHidden() {
		if hid {
			out = append(out, i)
		}
	}
	sort.Ints(out)
	return out
}

// Transcript is the conversation as the user experienced it: his messages and
// the assistant's, without the system prompt or the agent's own nudges. This
// is what a resumed session puts back on screen.
func (s *Session) Transcript() []gateway.Message {
	h := s.paddedHidden()
	out := make([]gateway.Message, 0, len(s.Msgs))
	for i, m := range s.Msgs {
		if m.Role == "system" || h[i] {
			continue
		}
		out = append(out, m)
	}
	return out
}

// ListSessions returns the saved conversations in a directory.
func ListSessions(home string) ([]Saved, error) {
	dir := SessionsDir(home)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Saved
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var s Saved
		if json.Unmarshal(b, &s) == nil {
			if s.Name == "" {
				s.Name = strings.TrimSuffix(e.Name(), ".json")
			}
			out = append(out, s)
		}
	}
	return out, nil
}
