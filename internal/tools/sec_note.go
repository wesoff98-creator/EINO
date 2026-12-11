package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// secNoteTool writes down what the person looking at the target knows. It is not
// a scan and it does not need a plan: it is the one thing in the security
// profile that records a human observation rather than a tool's output, and it
// is what makes a report read like an analyst wrote it instead of a scanner.
//
// A note is never evidence for a finding. It is a note: the report prints it in
// its own section, next to the numbers, and never counts it as one.
func secNoteTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_note",
		Description: "Write an analyst note into the engagement: something you noticed that no scanner reported. " +
			"Tie it to a target or a service when it is about one. It is stored in the audit chain and appears " +
			"in the report as an analyst note; it never counts as a finding and never proves anything.",
		Schema: obj(map[string]any{
			"text":    str("the note itself, in the words of whoever noticed it"),
			"target":  str("optional: the host or URL the note is about"),
			"service": str("optional: the service, for example 5000/tcp http"),
			"author":  str("optional: who wrote it, when that is not obvious"),
		}, "text"),
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if h == nil || h.Eng == nil {
				return Result{}, errNoScope
			}
			text := strings.TrimSpace(Str(args, "text"))
			if text == "" {
				return Result{}, fmt.Errorf("sec_note: needs text")
			}
			target := strings.TrimSpace(Str(args, "target"))
			// A note about a target outside the scope is still allowed: it is a
			// note, not a request to touch anything. It is marked so the report
			// does not read it as part of the engagement's scope.
			outOfScope := false
			if target != "" && h.Eng.Guard != nil {
				if _, err := h.Eng.Guard.CheckURL(target); err != nil {
					if _, terr := h.Eng.Guard.Check(sec.TechWeb, target); terr != nil {
						outOfScope = true
					}
				}
			}
			note, err := h.Eng.RecordNoteFrom(target, strings.TrimSpace(Str(args, "service")), text, strings.TrimSpace(Str(args, "author")), sec.NoteOriginModel)
			if err != nil {
				return Result{Output: "sec_note could not be written: " + err.Error()}, err
			}
			var b strings.Builder
			fmt.Fprintf(&b, "note %d written at %s", note.Seq, note.At)
			if note.Target != "" {
				fmt.Fprintf(&b, " on %s", note.Target)
			}
			if note.Service != "" {
				fmt.Fprintf(&b, " (%s)", note.Service)
			}
			b.WriteString("\n")
			b.WriteString("  it is in the audit chain and it will appear in the report's analyst notes section.\n")
			b.WriteString("  a note is not a finding: it proves nothing and it counts for nothing in the coverage ledger.\n")
			if outOfScope {
				b.WriteString("  the target in this note is outside the engagement's scope; the note is kept as a note and nothing was sent to it.\n")
			}
			return Result{Output: b.String()}, nil
		},
	}
}
