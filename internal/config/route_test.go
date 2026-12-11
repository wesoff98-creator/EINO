package config

import "testing"

// The bug this pins: `provider add` saved the provider and never put it on a
// route, so a run walked two local gateways that do not exist and failed without
// ever trying the provider the person had just configured.
func TestAddingAProviderToAnEmptyConfigPutsItFirstOnEveryRoute(t *testing.T) {
	cfg := Default()
	cfg.Providers = nil
	cfg.Routes = nil

	cfg.AddProvider(Provider{Name: "groq", BaseURL: "https://api.groq.com/openai/v1", Model: "llama-3.3-70b"})
	if !cfg.PromoteProvider("groq/llama-3.3-70b") {
		t.Fatal("adding a provider must change the routes")
	}

	for _, task := range []string{TaskChat, TaskLongReasoning, TaskToolHeavy, TaskSmallEdit} {
		chain := cfg.Chain(task)
		if len(chain) == 0 || chain[0] != "groq/llama-3.3-70b" {
			t.Fatalf("route %s = %v, want the added provider first", task, chain)
		}
	}
}

func TestUnreachableDefaultsStayBehindTheAddedProvider(t *testing.T) {
	// A fresh config routes to two local gateways. On a machine that runs
	// neither, the chain must still reach the provider that was added.
	cfg := Default()
	cfg.AddProvider(Provider{Name: "groq", BaseURL: "https://api.groq.com/openai/v1", Model: "auto"})
	cfg.PromoteProvider("groq/auto")

	for _, task := range []string{TaskChat, TaskLongReasoning, TaskToolHeavy, TaskSmallEdit} {
		chain := cfg.Chain(task)
		if chain[0] != "groq/auto" {
			t.Fatalf("route %s starts with %q, so a run would try the local defaults first", task, chain[0])
		}
		seenDefault := false
		for _, ref := range chain {
			if SplitRefString(ref) == "omniroute" || SplitRefString(ref) == "freellmapi" {
				seenDefault = true
			}
		}
		if !seenDefault {
			t.Fatalf("route %s lost the defaults entirely: %v", task, chain)
		}
	}
}

func TestPromotingTheSameProviderTwiceDoesNotDuplicateIt(t *testing.T) {
	cfg := Default()
	cfg.AddProvider(Provider{Name: "groq", BaseURL: "https://api.groq.com/openai/v1", Model: "auto"})
	cfg.PromoteProvider("groq/auto")
	if cfg.PromoteProvider("groq/auto") {
		t.Fatal("promoting a provider already first must not report a change")
	}
	for _, task := range []string{TaskChat, TaskLongReasoning, TaskToolHeavy, TaskSmallEdit} {
		n := 0
		for _, ref := range cfg.Chain(task) {
			if ref == "groq/auto" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("route %s holds the provider %d times", task, n)
		}
	}
}
