package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/wesoff98-creator/eino/internal/diff"
)

// patchEdit is one exact replacement inside one file.
type patchEdit struct {
	Path      string `json:"path"`
	OldString string `json:"old_string"`
	NewString string `json:"new_string"`
	Create    bool   `json:"create,omitempty"`
}

// parseEdits reads the edits array out of the tool arguments.
func parseEdits(args map[string]any) ([]patchEdit, error) {
	raw, ok := args["edits"]
	if !ok {
		return nil, fmt.Errorf("edits is required: an array of {path, old_string, new_string}")
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return nil, fmt.Errorf("edits must be a non-empty array")
	}
	out := make([]patchEdit, 0, len(list))
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("edit %d is not an object", i+1)
		}
		e := patchEdit{Path: s(m, "path"), OldString: s(m, "old_string"), NewString: s(m, "new_string")}
		if b, ok := m["create"].(bool); ok {
			e.Create = b
		}
		if strings.TrimSpace(e.Path) == "" {
			return nil, fmt.Errorf("edit %d has no path", i+1)
		}
		out = append(out, e)
	}
	return out, nil
}

// applyAll is the whole point of this tool: every edit is applied in memory
// first, and nothing is written unless every one of them succeeds. A patch that
// half applies leaves the project in a state nobody asked for.
func applyAll(root string, edits []patchEdit) (map[string]string, map[string]string, error) {
	original := map[string]string{} // abs path -> content before any edit
	current := map[string]string{}  // abs path -> content after applied edits
	order := []string{}

	read := func(p string) (string, error) {
		if c, ok := current[p]; ok {
			return c, nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		original[p] = string(b)
		current[p] = string(b)
		return string(b), nil
	}

	for i, e := range edits {
		p, err := Resolve(root, e.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("edit %d (%s): %w", i+1, e.Path, err)
		}
		base, err := read(p)
		if err != nil {
			if e.Create && os.IsNotExist(err) {
				original[p] = ""
				current[p] = ""
				order = append(order, p)
				base = ""
			} else {
				return nil, nil, fmt.Errorf("edit %d (%s): %w", i+1, e.Path, err)
			}
		} else if _, seen := current[p]; !seen {
			order = append(order, p)
		}
		if _, seen := current[p]; !seen {
			order = append(order, p)
		}
		if e.Create {
			current[p] = e.NewString
			continue
		}
		next, err := diff.Apply(base, e.OldString, e.NewString)
		if err != nil {
			return nil, nil, fmt.Errorf("edit %d (%s): %w", i+1, e.Path, err)
		}
		current[p] = next
	}
	return original, current, nil
}

func applyPatch() *Tool {
	return &Tool{
		Name: "apply_patch",
		Description: "Apply several exact replacements across one or more files in a single call. " +
			"Every edit must match exactly once, and the whole patch is all-or-nothing: if any edit fails, no file is written. " +
			"Use this instead of many edit_file calls. Set create=true to make a new file.",
		NeedsApproval: true,
		Schema: obj(map[string]any{
			"edits": map[string]any{
				"type":        "array",
				"description": "edits in the order they should be applied",
				"items": obj(map[string]any{
					"path":       str("file path, relative to the project root"),
					"old_string": str("exact text to replace; must appear exactly once"),
					"new_string": str("replacement text"),
					"create":     map[string]any{"type": "boolean", "description": "create the file with new_string"},
				}, "path", "old_string", "new_string"),
			},
		}, "edits"),
		Preview: func(args map[string]any, root string) (*Approval, error) {
			edits, err := parseEdits(args)
			if err != nil {
				return nil, err
			}
			original, current, err := applyAll(root, edits)
			if err != nil {
				return nil, err
			}
			var body strings.Builder
			files := make([]string, 0, len(current))
			for p := range current {
				files = append(files, p)
			}
			sort.Strings(files)
			for _, p := range files {
				d := diff.Unified(Rel(root, p), original[p], current[p], 3)
				body.WriteString(d.Text())
			}
			title := fmt.Sprintf("patch %d edits in %d files", len(edits), len(current))
			return &Approval{Tool: "apply_patch", Title: title, Path: strings.Join(files, ", "), Body: body.String()}, nil
		},
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			edits, err := parseEdits(args)
			if err != nil {
				return Result{}, err
			}
			original, current, err := applyAll(tc.Root, edits)
			if err != nil {
				return Result{}, err
			}
			files := make([]string, 0, len(current))
			for p := range current {
				files = append(files, p)
			}
			sort.Strings(files)

			var sb strings.Builder
			for _, p := range files {
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					return Result{}, err
				}
				if err := os.WriteFile(p, []byte(current[p]), 0o644); err != nil {
					return Result{}, err
				}
				d := diff.Unified(Rel(tc.Root, p), original[p], current[p], 0)
				fmt.Fprintf(&sb, "%s (%s)\n", Rel(tc.Root, p), d.Stats())
			}
			fmt.Fprintf(&sb, "applied %d edits to %d files\n", len(edits), len(files))
			return Result{Output: sb.String(), Meta: map[string]string{"files": fmt.Sprint(len(files)), "edits": fmt.Sprint(len(edits))}}, nil
		},
	}
}
