package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/tools"
)

// explorerSteps is the budget a helper gets. Small on purpose: the point is to
// spend the helper's context instead of the main one.
const explorerSteps = 8

// spawn runs a helper agent on a question and returns its conclusion. The
// helper reads the project on its own message list, so none of its search
// output ever reaches the main context.
func (s *Session) spawn(ctx context.Context, question string) (string, error) {
	if s.depth > 0 {
		return "", fmt.Errorf("a helper cannot spawn another helper")
	}
	sub := New(s.Cfg, s.Pool, tools.ReadOnly(), s.Root)
	sub.depth = s.depth + 1
	sub.MaxSteps = explorerSteps
	sub.Window = s.Window
	if sub.Window > 12000 {
		sub.Window = 12000
	}
	sub.Auto = false
	sub.Policy = tools.NewPolicy(tools.ModeReadOnly)
	sub.Msgs[0].Content = "You are an exploration helper inside EINO. You answer one question about the project at " + s.Root + ".\n" +
		"Read what you need with read_file, list_dir, search and find_files, then answer in one paragraph of at most 120 words, " +
		"citing the files and line numbers you used. Do not propose patches. You cannot change anything."

	sctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	go sub.Run(sctx, question)

	var answer strings.Builder
	steps := 0
	for ev := range sub.Events {
		switch ev.Kind {
		case KindText:
			answer.WriteString(ev.Text)
		case KindToolStart:
			steps++
		case KindDone:
			s.Total.TotalTokens += sub.Total.TotalTokens
			s.Total.PromptTokens += sub.Total.PromptTokens
			s.Total.CompletionTokens += sub.Total.CompletionTokens
			s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("explorer: %d steps, %d tokens, %d bytes returned to the main thread", steps, sub.Total.TotalTokens, answer.Len())})
			out := strings.TrimSpace(answer.String())
			if out == "" {
				return "the helper found nothing to report", nil
			}
			if len(out) > 1600 {
				out = out[:1600] + "…"
			}
			return out, nil
		}
	}
	return "the helper stopped without an answer", nil
}
