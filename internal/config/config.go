// Package config holds EINO's on-disk configuration: providers and routing.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Provider is one OpenAI-compatible endpoint EINO can talk to.
type Provider struct {
	Name    string `json:"name"`
	Kind    string `json:"kind,omitempty"` // omniroute | freellmapi | openrouter | openai | custom
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key,omitempty"`
	// Model is the model name used when a route says "provider/auto".
	Model string `json:"model,omitempty"`
	Note  string `json:"note,omitempty"`
}

// Config is the whole file.
type Config struct {
	Providers []Provider          `json:"providers"`
	Routes    map[string][]string `json:"routes"`
	Model     string              `json:"model,omitempty"` // global default override
	// AutoApprove lists tools that run without asking. Empty means edit/write/shell ask.
	AutoApprove []string `json:"auto_approve,omitempty"`
	Theme       string   `json:"theme,omitempty"`
	MaxSteps    int      `json:"max_steps,omitempty"`
	// PermissionMode is read-only, ask or auto. Empty means ask.
	PermissionMode string `json:"permission_mode,omitempty"`
	// RepoMap puts a ranked map of the repository in the system prompt. It is
	// off unless turned on: measured on the 26-file benchmark it did not cut
	// tokens or round trips, so it has to earn its place in a given repo.
	RepoMap *bool `json:"repo_map,omitempty"`
	// RepoMapBudget is the map's size in bytes (default 1000).
	RepoMapBudget int `json:"repo_map_budget,omitempty"`
	// Explore turns on the sub-agent tool (a helper that reads on its own
	// budget and returns a paragraph).
	Explore bool `json:"explore,omitempty"`
	// AllowDestructive lets even auto mode run commands like rm -rf or git push.
	AllowDestructive bool `json:"allow_destructive,omitempty"`
	// NoVerify turns off the automatic test run after edits.
	NoVerify bool `json:"no_verify,omitempty"`
	// VerifyCommand overrides the detected test command for verification.
	VerifyCommand string `json:"verify_command,omitempty"`
	// OutputCap is how many bytes of a command's output reach the model
	// (default 12000). Bigger means a verbose failing suite rides along in
	// every later round trip of the turn.
	OutputCap int `json:"output_cap,omitempty"`
	// Profile is "coding" (the default) or "security". The security profile
	// removes the write, edit, patch and shell tools and loads an engagement.
	Profile string `json:"profile,omitempty"`
	// ScopePath is the engagement directory, or its scope.json, used by the
	// security profile.
	ScopePath string `json:"scope_path,omitempty"`
	// ContextTokens is the context window used when trimming the conversation.
	// Providers do not advertise it, so it is configured, not discovered.
	ContextTokens int `json:"context_tokens,omitempty"`
}

// RepoMapOn reports whether the ranked repository map is injected. Off by
// default: the measurement on the 26-file benchmark showed no cut in tokens or
// round trips, so it is opt-in until a repo shows it earns the prompt space.
func (c *Config) RepoMapOn() bool {
	if c == nil || c.RepoMap == nil {
		return false
	}
	return *c.RepoMap
}

// CapBytes is the byte budget for command output (default 12000).
func (c *Config) CapBytes() int {
	if c == nil || c.OutputCap <= 0 {
		return 12000
	}
	return c.OutputCap
}

// MapBudget is how many bytes of repository map the prompt may carry.
func (c *Config) MapBudget() int {
	if c == nil || c.RepoMapBudget <= 0 {
		return 1000
	}
	return c.RepoMapBudget
}

// Route names.
const (
	TaskSmallEdit     = "small_edit"
	TaskLongReasoning = "long_reasoning"
	TaskToolHeavy     = "tool_heavy"
	TaskChat          = "chat"
)

// Default returns the config a fresh install starts with: the two aggregators
// the user chose, both OpenAI-compatible and both self-hosted.
func Default() *Config {
	return &Config{
		Providers: []Provider{
			{Name: "omniroute", Kind: "omniroute", BaseURL: "http://127.0.0.1:20128/v1", Model: "auto"},
			{Name: "freellmapi", Kind: "freellmapi", BaseURL: "http://127.0.0.1:3001/v1", Model: "auto"},
		},
		Routes: map[string][]string{
			TaskSmallEdit:     {"omniroute/auto", "freellmapi/auto"},
			TaskLongReasoning: {"freellmapi/auto", "omniroute/auto"},
			TaskToolHeavy:     {"omniroute/auto", "freellmapi/auto"},
			TaskChat:          {"omniroute/auto", "freellmapi/auto"},
		},
		MaxSteps:      30,
		ContextTokens: 32000,
	}
}

// Home is the directory holding config, sessions and logs.
func Home() string {
	if h := os.Getenv("EINO_HOME"); h != "" {
		return h
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		// A proot or a stripped Termux shell can run without HOME. Falling back
		// to a relative path keeps the tool working, but a person has to know
		// where their scopes and audit logs went, so the fallback says so once,
		// out loud, rather than writing into whatever directory they happened to
		// be standing in without a word.
		warnHomeOnce.Do(func() {
			fmt.Fprintf(os.Stderr, "eino: HOME is not set, so everything this tool keeps lives in ./.eino under the current directory. Set EINO_HOME to choose the place yourself.\n")
		})
		return ".eino"
	}
	return filepath.Join(home, ".eino")
}

// warnHomeOnce keeps the missing-HOME warning to one line per process: the
// fallback is used by nearly every command, and a warning on each call would
// bury the output it is meant to protect.
var warnHomeOnce sync.Once

// Path is the config file location.
func Path() string { return filepath.Join(Home(), "config.json") }

// KeysDir holds one file per provider, each 0600. Keys never sit in the
// config file, because that file gets copied and shared.
func KeysDir() string { return filepath.Join(Home(), "keys") }

func keyPath(name string) string { return filepath.Join(KeysDir(), name+".key") }

// writeKey stores a provider key at 0600.
func writeKey(name, key string) error {
	if err := os.MkdirAll(KeysDir(), 0o700); err != nil {
		return err
	}
	return os.WriteFile(keyPath(name), []byte(key+"\n"), 0o600)
}

// readKey returns the stored key for a provider, or "".
func readKey(name string) string {
	b, err := os.ReadFile(keyPath(name))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Load reads the config, creating the default one when it is missing.
// Save writes the config back to the default path, owner-readable only.
func Save(c *Config) error { return SaveTo(c, Path()) }

// SaveTo writes the config to path.
func SaveTo(c *Config, path string) error {
	// Keys go to their own files; the config keeps none of them.
	out := *c
	out.Providers = make([]Provider, len(c.Providers))
	copy(out.Providers, c.Providers)
	for i, pr := range out.Providers {
		if pr.APIKey != "" {
			if err := writeKey(pr.Name, pr.APIKey); err != nil {
				return err
			}
			out.Providers[i].APIKey = ""
		}
	}
	b, err := json.MarshalIndent(&out, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func Load(path string) (*Config, error) {
	if path == "" {
		path = Path()
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		c := Default()
		_ = c.Save(path)
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	c.normalize()
	for i := range c.Providers {
		if c.Providers[i].APIKey == "" {
			c.Providers[i].APIKey = readKey(c.Providers[i].Name)
		}
	}
	return &c, nil
}

// VerifyEnabled reports whether edits should be checked automatically.
func (c *Config) VerifyEnabled() bool { return !c.NoVerify }

// ContextWindow returns the token budget for a conversation.
func (c *Config) ContextWindow() int {
	if c.ContextTokens > 1000 {
		return c.ContextTokens
	}
	return 32000
}

func (c *Config) normalize() {
	if len(c.Providers) == 0 {
		c.Providers = Default().Providers
	}
	if c.Routes == nil {
		c.Routes = Default().Routes
	}
	for _, k := range []string{TaskSmallEdit, TaskLongReasoning, TaskToolHeavy, TaskChat} {
		if _, ok := c.Routes[k]; !ok {
			c.Routes[k] = Default().Routes[k]
		}
	}
	if c.MaxSteps <= 0 {
		c.MaxSteps = 30
	}
	for i := range c.Providers {
		c.Providers[i].BaseURL = strings.TrimRight(c.Providers[i].BaseURL, "/")
		if c.Providers[i].Model == "" {
			c.Providers[i].Model = "auto"
		}
	}
}

// Save writes the config with 0600 permissions (it can hold API keys).
func (c *Config) Save(path string) error {
	if path == "" {
		path = Path()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Provider looks a provider up by name.
func (c *Config) Provider(name string) (Provider, bool) {
	for _, p := range c.Providers {
		if p.Name == name {
			return p, true
		}
	}
	return Provider{}, false
}

// SplitRef splits "provider/model" into its two halves. Model names may
// themselves contain slashes, so only the first slash counts.
func SplitRef(ref string) (provider, model string) {
	if i := strings.Index(ref, "/"); i >= 0 {
		return ref[:i], ref[i+1:]
	}
	return ref, "auto"
}

// SplitRefString returns just the provider half of a reference.
func SplitRefString(ref string) string {
	p, _ := SplitRef(ref)
	return p
}

// Chain returns the ordered model chain for a task.
func (c *Config) Chain(task string) []string {
	if ch, ok := c.Routes[task]; ok && len(ch) > 0 {
		return ch
	}
	return c.Routes[TaskChat]
}

// RouteTo makes sure every task chain ends with ref, so a provider that was
// just added can actually answer. It appends rather than replaces: an existing
// chain keeps its priority, and the new provider becomes the last resort.
func (c *Config) RouteTo(ref string) bool {
	changed := false
	for _, task := range []string{TaskSmallEdit, TaskLongReasoning, TaskToolHeavy, TaskChat} {
		chain := c.Routes[task]
		seen := false
		for _, r := range chain {
			if r == ref {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		c.Routes[task] = append(append([]string(nil), chain...), ref)
		changed = true
	}
	return changed
}

// PromoteProvider puts ref at the head of every task chain. This is what
// adding a provider has to do: the person just configured it, and the defaults
// in a fresh config point at two local gateways that most machines do not run.
// Leaving it out of the chains entirely was the worst version of that bug: the
// provider was saved, the run never tried it, and the failure said nothing about
// why. RouteTo appends a last resort; this one makes it the first choice.
func (c *Config) PromoteProvider(ref string) bool {
	if c.Routes == nil {
		c.Routes = Default().Routes
	}
	changed := false
	for _, task := range []string{TaskSmallEdit, TaskLongReasoning, TaskToolHeavy, TaskChat} {
		chain := c.Routes[task]
		out := []string{ref}
		for _, r := range chain {
			if r != ref {
				out = append(out, r)
			}
		}
		if len(chain) == 0 || chain[0] != ref {
			changed = true
		}
		c.Routes[task] = out
	}
	return changed
}

// AddProvider inserts or replaces a provider by name.
func (c *Config) AddProvider(p Provider) {
	p.BaseURL = strings.TrimRight(p.BaseURL, "/")
	if p.Model == "" {
		p.Model = "auto"
	}
	for i := range c.Providers {
		if c.Providers[i].Name == p.Name {
			c.Providers[i] = p
			return
		}
	}
	c.Providers = append(c.Providers, p)
}
