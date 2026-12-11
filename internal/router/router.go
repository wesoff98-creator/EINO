// Package router decides which model chain a task should use.
package router

import (
	"strings"

	"github.com/wesoff98-creator/eino/internal/config"
)

// Decision is a classification plus the reason shown in the UI.
type Decision struct {
	Task   string
	Reason string
}

var smallEditWords = []string{
	"rename", "typo", "fix the", "fix this", "small", "bump", "format",
	"lint", "comment", "one line", "add a test", "update the version",
}

var longReasoningWords = []string{
	"design", "architect", "why", "explain", "plan", "compare", "analyze",
	"analyse", "review", "strategy", "trade-off", "tradeoff", "research",
	"debug why", "root cause", "propose", "spec",
}

var toolHeavyWords = []string{
	"run ", "build", "install", "test", "grep", "search", "find", "migrate",
	"deploy", "bench", "profile", "scaffold", "refactor", "across the repo",
}

// Classify picks a route from the prompt alone. It is deliberately cheap and
// explainable: the UI shows the reason, so a wrong pick is visible.
func Classify(prompt string) Decision {
	p := strings.ToLower(prompt)
	words := len(strings.Fields(p))

	score := map[string]int{config.TaskSmallEdit: 0, config.TaskLongReasoning: 0, config.TaskToolHeavy: 0}
	hit := map[string]string{}

	for _, w := range smallEditWords {
		if strings.Contains(p, w) {
			score[config.TaskSmallEdit] += 2
			hit[config.TaskSmallEdit] = w
		}
	}
	for _, w := range longReasoningWords {
		if strings.Contains(p, w) {
			score[config.TaskLongReasoning] += 2
			hit[config.TaskLongReasoning] = w
		}
	}
	for _, w := range toolHeavyWords {
		if strings.Contains(p, w) {
			score[config.TaskToolHeavy] += 2
			hit[config.TaskToolHeavy] = w
		}
	}
	if words > 60 {
		score[config.TaskLongReasoning] += 3
		hit[config.TaskLongReasoning] = "long prompt"
	}
	if words < 12 {
		score[config.TaskSmallEdit]++
	}

	best, bestScore := config.TaskChat, 0
	for _, t := range []string{config.TaskSmallEdit, config.TaskLongReasoning, config.TaskToolHeavy} {
		if score[t] > bestScore {
			best, bestScore = t, score[t]
		}
	}
	if bestScore == 0 {
		return Decision{Task: config.TaskChat, Reason: "general request"}
	}
	return Decision{Task: best, Reason: "matched \"" + hit[best] + "\""}
}

// Chain returns the ordered model refs for a decision.
func Chain(cfg *config.Config, d Decision) []string {
	return cfg.Chain(d.Task)
}
