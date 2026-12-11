package tools

import (
	"context"
	"fmt"
	"strings"
)

// ExploreTool lets the main agent hand a question to a helper that reads the
// project on its own budget and comes back with a paragraph. The point is not
// the helper: it is that the search output never enters the main context.
func ExploreTool() *Tool {
	return &Tool{
		Name: "explore",
		Description: "Ask a helper to investigate the project and report back. Use it instead of reading many files yourself: " +
			"the helper searches, reads and reasons on its own budget, and you get one paragraph with file:line references. " +
			"The helper cannot change anything.",
		Schema: obj(map[string]any{
			"question": str("what you need to know, specific enough to answer in a paragraph"),
		}, "question"),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			q := strings.TrimSpace(s(args, "question"))
			if q == "" {
				return Result{}, fmt.Errorf("question is required")
			}
			if tc.Spawn == nil {
				return Result{}, fmt.Errorf("this build cannot spawn helpers")
			}
			answer, err := tc.Spawn(ctx, q)
			if err != nil {
				return Result{}, err
			}
			return Result{Output: answer}, nil
		},
	}
}

// ReadOnly is the registry a helper gets: it can look, not touch.
func ReadOnly() *Registry {
	r := New()
	keep := map[string]bool{"read_file": true, "list_dir": true, "search": true, "find_files": true, "git_status": true, "git_diff": true}
	for _, name := range r.Names() {
		if !keep[name] {
			r.Remove(name)
		}
	}
	return r
}
