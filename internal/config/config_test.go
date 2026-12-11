package config

import "testing"

// RouteTo puts a newly added provider at the end of every task chain, once,
// without displacing what is already there.
func TestRouteToAppendsTheRefOnceAndKeepsPriority(t *testing.T) {
	c := Default()
	for _, task := range []string{TaskChat, TaskSmallEdit, TaskLongReasoning, TaskToolHeavy} {
		c.Routes[task] = []string{"a/auto"}
	}
	if !c.RouteTo("groq/openai/gpt-oss-120b") {
		t.Fatal("RouteTo reported no change")
	}
	for _, task := range []string{TaskChat, TaskSmallEdit, TaskLongReasoning, TaskToolHeavy} {
		got := c.Routes[task]
		if len(got) != 2 || got[0] != "a/auto" || got[1] != "groq/openai/gpt-oss-120b" {
			t.Errorf("route %s is %v, want [a/auto groq/openai/gpt-oss-120b]", task, got)
		}
	}
	if c.RouteTo("groq/openai/gpt-oss-120b") {
		t.Error("routing the same ref twice changed the config again")
	}
	for _, task := range []string{TaskChat, TaskSmallEdit} {
		if n := len(c.Routes[task]); n != 2 {
			t.Errorf("route %s has %d entries after a repeat, want 2", task, n)
		}
	}
}
