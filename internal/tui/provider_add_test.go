package tui

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
)

func readConfig(t *testing.T) config.Config {
	t.Helper()
	b, err := os.ReadFile(config.Path())
	if err != nil {
		t.Fatalf("config was not written: %v", err)
	}
	var c config.Config
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatalf("config is not readable: %v", err)
	}
	return c
}

// The bug this test exists for: a provider that probes green, saved with model
// "auto" and routed nowhere, so every task still goes to the dead local
// services underneath it. Adding the only usable provider must route to it.
func TestAddingTheOnlyUsableProviderPointsEveryRouteAtIt(t *testing.T) {
	t.Setenv("EINO_HOME", t.TempDir())
	m := newConnectModel(t, 52, 30)
	m.connect.probes = []gateway.Probe{
		{Name: "omniroute", OK: false, Err: "connection refused"},
		{Name: "freellmapi", OK: false, Err: "connection refused"},
	}

	ref, err := m.adoptProvider(
		config.Provider{Name: "groq", BaseURL: "https://api.groq.com/openai/v1", Model: "auto"},
		gateway.Probe{Name: "groq", OK: true, Models: []string{"openai/gpt-oss-120b", "llama"}},
	)
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	if ref != "groq/openai/gpt-oss-120b" {
		t.Errorf("route is %q, want the first real model id the probe reported", ref)
	}

	saved := readConfig(t)
	for _, task := range []string{config.TaskChat, config.TaskSmallEdit, config.TaskLongReasoning, config.TaskToolHeavy} {
		if got := saved.Routes[task]; len(got) != 1 || got[0] != ref {
			t.Errorf("route %s is %v, want exactly [%s]", task, got, ref)
		}
	}
	var model string
	for _, p := range saved.Providers {
		if p.Name == "groq" {
			model = p.Model
		}
	}
	if model != "openai/gpt-oss-120b" {
		t.Errorf("provider saved with model %q, want a real id, never \"auto\"", model)
	}
	// The running conversation has to see it too, not just the config file.
	m.reloadPool()
	if _, _, _, err := m.sess.Pool.Ref(ref); err != nil {
		t.Errorf("the live session cannot reach the provider it just added: %v", err)
	}
}

// When something else already answers, the new provider joins the end of each
// chain instead of taking the routing over.
func TestAddingASecondProviderJoinsTheEndOfEachChain(t *testing.T) {
	t.Setenv("EINO_HOME", t.TempDir())
	m := newConnectModel(t, 52, 30)
	m.connect.probes = []gateway.Probe{
		{Name: "localgood", OK: true, Models: []string{"good-model"}},
		{Name: "dead", OK: false, Err: "connection refused"},
	}
	// Start from a chain that already has a live provider in front.
	for _, task := range []string{config.TaskChat, config.TaskSmallEdit, config.TaskLongReasoning, config.TaskToolHeavy} {
		m.cfg.Routes[task] = []string{"localgood/good-model"}
	}

	if _, err := m.adoptProvider(
		config.Provider{Name: "groq", BaseURL: "https://api.groq.com/openai/v1", Model: "auto"},
		gateway.Probe{Name: "groq", OK: true, Models: []string{"openai/gpt-oss-120b"}},
	); err != nil {
		t.Fatalf("adopt: %v", err)
	}

	saved := readConfig(t)
	chain := saved.Routes[config.TaskSmallEdit]
	if len(chain) != 2 || chain[0] != "localgood/good-model" || chain[1] != "groq/openai/gpt-oss-120b" {
		t.Fatalf("chain is %v, want [localgood/good-model groq/openai/gpt-oss-120b]", chain)
	}
}

// At 52 columns the footer used to drop the one key that opens the form.
func TestConnectFooterShowsTheAddKeyAt52Columns(t *testing.T) {
	m := newConnectModel(t, 52, 30)
	view := m.connect.View()
	if !strings.Contains(view, "a add") {
		t.Errorf("the add-provider key is not on screen at 52 columns:\n%s", view)
	}
}
