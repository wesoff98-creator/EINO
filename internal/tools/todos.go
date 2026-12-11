package tools

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// Todo is one item on the agent's own plan.
type Todo struct {
	Content string `json:"content"`
	Status  string `json:"status"` // pending | in_progress | done
}

// TodoList is the agent's working plan, shared with the interface.
type TodoList struct {
	mu    sync.Mutex
	items []Todo
}

// Set replaces the whole list.
func (l *TodoList) Set(items []Todo) {
	l.mu.Lock()
	l.items = append([]Todo(nil), items...)
	l.mu.Unlock()
}

// Items returns a copy of the list.
func (l *TodoList) Items() []Todo {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Todo(nil), l.items...)
}

// Open reports how many items are still pending and how many are in progress.
func (l *TodoList) Open() (pending, inProgress int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, t := range l.items {
		switch t.Status {
		case "pending":
			pending++
		case "in_progress":
			inProgress++
		}
	}
	return pending, inProgress
}

// Counts reports how many items are done and how many there are.
func (l *TodoList) Counts() (done, total int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, t := range l.items {
		if t.Status == "done" {
			done++
		}
	}
	return done, len(l.items)
}

// Render draws the list as plain lines, used by both the interface and the
// tool result the model reads back.
func RenderTodos(items []Todo) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, t := range items {
		switch t.Status {
		case "done":
			out = append(out, "✓ "+t.Content)
		case "in_progress":
			out = append(out, "▸ "+t.Content)
		default:
			out = append(out, "○ "+t.Content)
		}
	}
	return out
}

func validStatus(s string) bool {
	return s == "pending" || s == "in_progress" || s == "done"
}

func todoWrite() *Tool {
	return &Tool{
		Name: "todo_write",
		Description: "Write or replace your plan for this task. Call it before starting multi-step work, " +
			"and again as you go: exactly one item in_progress at a time, mark items done as you finish them. " +
			"Keep it short, three to eight items, and rewrite the whole list each call.",
		Schema: obj(map[string]any{
			"todos": map[string]any{
				"type":        "array",
				"description": "the full list, in order",
				"items": obj(map[string]any{
					"content": str("what to do, one line"),
					"status":  str("pending, in_progress or done"),
				}, "content", "status"),
			},
		}, "todos"),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			raw, ok := args["todos"].([]any)
			if !ok {
				return Result{}, fmt.Errorf("todos must be an array of {content, status}")
			}
			items := make([]Todo, 0, len(raw))
			inProgress := 0
			for i, r := range raw {
				m, ok := r.(map[string]any)
				if !ok {
					return Result{}, fmt.Errorf("todo %d is not an object", i+1)
				}
				content := strings.TrimSpace(s(m, "content"))
				if content == "" {
					return Result{}, fmt.Errorf("todo %d has no content", i+1)
				}
				status := s(m, "status")
				if status == "" {
					status = "pending"
				}
				if !validStatus(status) {
					return Result{}, fmt.Errorf("todo %d has status %q; use pending, in_progress or done", i+1, status)
				}
				if status == "in_progress" {
					inProgress++
				}
				items = append(items, Todo{Content: content, Status: status})
			}
			if inProgress > 1 {
				return Result{}, fmt.Errorf("%d items are in_progress; keep exactly one", inProgress)
			}
			if tc.Todos != nil {
				tc.Todos.Set(items)
			}
			done, total := 0, len(items)
			for _, t := range items {
				if t.Status == "done" {
					done++
				}
			}
			body := strings.Join(RenderTodos(items), "\n")
			if body == "" {
				body = "(the list is empty)"
			}
			return Result{
				Output: fmt.Sprintf("%d/%d done\n%s", done, total, body),
				Meta:   map[string]string{"done": fmt.Sprint(done), "total": fmt.Sprint(total)},
			}, nil
		},
	}
}
