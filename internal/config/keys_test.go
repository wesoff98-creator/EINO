package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKeysLiveOutsideConfig: the key must not appear in config.json, must be
// 0600 in its own file, and must load back into the provider.
func TestKeysLiveOutsideConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EINO_HOME", dir)
	path := filepath.Join(dir, "config.json")

	c := &Config{
		Providers: []Provider{{Name: "staging", BaseURL: "http://127.0.0.1:1/v1", APIKey: "sk-secret-value"}},
		Routes:    map[string][]string{},
	}
	if err := SaveTo(c, path); err != nil {
		t.Fatalf("save: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if strings.Contains(string(b), "sk-secret-value") {
		t.Fatal("the key is still in config.json")
	}
	fi, err := os.Stat(filepath.Join(dir, "keys", "staging.key"))
	if err != nil {
		t.Fatalf("key file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file mode %o, want 600", perm)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.Providers[0].APIKey != "sk-secret-value" {
		t.Fatalf("key did not load back, got %q", loaded.Providers[0].APIKey)
	}
}
