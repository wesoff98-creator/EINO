// Package diff builds unified diffs for the edit tool and the approval view.
package diff

import (
	"fmt"
	"strings"
)

// Kind is what happened to a line.
type Kind int

const (
	Context Kind = iota
	Add
	Del
)

// Line is one line of a diff with both file line numbers.
type Line struct {
	Kind  Kind
	Text  string
	OldNo int
	NewNo int
}

// Hunk is a contiguous change with surrounding context.
type Hunk struct {
	OldStart, OldCount int
	NewStart, NewCount int
	Lines              []Line
}

// Result is a full diff for one file.
type Result struct {
	File    string
	Hunks   []Hunk
	Added   int
	Removed int
	Empty   bool
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

type op struct {
	kind Kind
	text string
}

// lcsOps is a plain LCS diff. Files here are source files a model just edited,
// so O(n*m) with an early bail for huge inputs is enough.
func lcsOps(a, b []string) []op {
	n, m := len(a), len(b)
	if n*m > 4_000_000 {
		// Too big to align cheaply: report a wholesale replacement.
		out := make([]op, 0, n+m)
		for _, l := range a {
			out = append(out, op{Del, l})
		}
		for _, l := range b {
			out = append(out, op{Add, l})
		}
		return out
	}
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	out := make([]op, 0, n+m)
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			out = append(out, op{Context, a[i]})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			out = append(out, op{Del, a[i]})
			i++
		default:
			out = append(out, op{Add, b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, op{Del, a[i]})
	}
	for ; j < m; j++ {
		out = append(out, op{Add, b[j]})
	}
	return out
}

// Unified diffs two file bodies with `ctx` lines of context.
func Unified(file, oldText, newText string, ctx int) Result {
	if ctx < 0 {
		ctx = 3
	}
	a, b := splitLines(oldText), splitLines(newText)
	ops := lcsOps(a, b)

	res := Result{File: file}
	oldNo, newNo := 1, 1
	for _, o := range ops {
		switch o.kind {
		case Add:
			res.Added++
		case Del:
			res.Removed++
		}
	}
	if res.Added == 0 && res.Removed == 0 {
		res.Empty = true
		return res
	}

	// Mark which op indexes are "interesting" plus context.
	keep := make([]bool, len(ops))
	for i, o := range ops {
		if o.kind == Context {
			continue
		}
		lo, hi := i-ctx, i+ctx
		if lo < 0 {
			lo = 0
		}
		if hi >= len(ops) {
			hi = len(ops) - 1
		}
		for k := lo; k <= hi; k++ {
			keep[k] = true
		}
	}

	oldNo, newNo = 1, 1
	var cur *Hunk
	flush := func() {
		if cur != nil && len(cur.Lines) > 0 {
			res.Hunks = append(res.Hunks, *cur)
		}
		cur = nil
	}
	for i, o := range ops {
		line := Line{Kind: o.kind, Text: o.text}
		if o.kind != Add {
			line.OldNo = oldNo
		}
		if o.kind != Del {
			line.NewNo = newNo
		}
		if o.kind != Add {
			oldNo++
		}
		if o.kind != Del {
			newNo++
		}
		if !keep[i] {
			flush()
			continue
		}
		if cur == nil {
			cur = &Hunk{OldStart: line.OldNo, NewStart: line.NewNo}
			if cur.OldStart == 0 {
				cur.OldStart = oldNo
			}
			if cur.NewStart == 0 {
				cur.NewStart = newNo
			}
		}
		cur.Lines = append(cur.Lines, line)
		switch o.kind {
		case Context:
			cur.OldCount++
			cur.NewCount++
		case Del:
			cur.OldCount++
		case Add:
			cur.NewCount++
		}
	}
	flush()
	return res
}

// Text renders a plain unified diff, the form tools and logs use.
func (r Result) Text() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- a/%s\n+++ b/%s\n", r.File, r.File)
	for _, h := range r.Hunks {
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", h.OldStart, h.OldCount, h.NewStart, h.NewCount)
		for _, l := range h.Lines {
			switch l.Kind {
			case Add:
				sb.WriteString("+" + l.Text + "\n")
			case Del:
				sb.WriteString("-" + l.Text + "\n")
			default:
				sb.WriteString(" " + l.Text + "\n")
			}
		}
	}
	return sb.String()
}

// Stats renders "+6 −3" style counts.
func (r Result) Stats() string {
	return fmt.Sprintf("+%d −%d", r.Added, r.Removed)
}

// Apply replaces oldStr with newStr in the file body, insisting that oldStr
// appears exactly once so a model cannot quietly patch the wrong spot.
func Apply(body, oldStr, newStr string) (string, error) {
	if oldStr == "" {
		return "", fmt.Errorf("old_string is empty")
	}
	n := strings.Count(body, oldStr)
	if n == 0 {
		return "", fmt.Errorf("old_string not found in file")
	}
	if n > 1 {
		return "", fmt.Errorf("old_string appears %d times; add surrounding lines to make it unique", n)
	}
	return strings.Replace(body, oldStr, newStr, 1), nil
}

// ClosestBlock finds the region of body that most resembles oldStr, so a failed
// edit can say what the file actually contains instead of only that it did not
// match. Comparison ignores runs of whitespace, which is the usual reason a
// model's old_string misses.
func ClosestBlock(body, oldStr string) (line int, text string, ok bool) {
	oldLines := strings.Split(strings.TrimRight(oldStr, "\n"), "\n")
	bodyLines := strings.Split(body, "\n")
	if len(oldLines) == 0 || len(bodyLines) == 0 {
		return 0, "", false
	}
	norm := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	oldNorm := make([]string, len(oldLines))
	for i, l := range oldLines {
		oldNorm[i] = norm(l)
	}
	width := len(oldNorm)
	best, bestScore := -1, 0
	for start := 0; start+width <= len(bodyLines); start++ {
		score := 0
		for i := 0; i < width; i++ {
			if norm(bodyLines[start+i]) == oldNorm[i] && oldNorm[i] != "" {
				score++
			}
		}
		if score > bestScore {
			best, bestScore = start, score
		}
	}
	if best < 0 || bestScore == 0 {
		return 0, "", false
	}
	end := best + width
	if end > len(bodyLines) {
		end = len(bodyLines)
	}
	return best + 1, strings.Join(bodyLines[best:end], "\n"), true
}

// ApplyLoose applies an edit whose only difference from the file is
// indentation: models often send spaces where the file has tabs. It matches on
// lines with leading whitespace stripped and requires a unique match, so it
// cannot silently edit the wrong place.
func ApplyLoose(body, oldStr, newStr string) (string, bool) {
	oldLines := strings.Split(strings.TrimRight(oldStr, "\n"), "\n")
	bodyLines := strings.Split(body, "\n")
	if len(oldLines) == 0 || len(bodyLines) == 0 || len(oldLines) > len(bodyLines) {
		return "", false
	}
	norm := func(s string) string { return strings.TrimSpace(s) }
	want := make([]string, len(oldLines))
	for i, l := range oldLines {
		want[i] = norm(l)
	}
	match := -1
	for start := 0; start+len(want) <= len(bodyLines); start++ {
		ok := true
		for i := range want {
			if norm(bodyLines[start+i]) != want[i] {
				ok = false
				break
			}
		}
		if ok {
			if match >= 0 {
				return "", false // ambiguous: refuse rather than guess
			}
			match = start
		}
	}
	if match < 0 {
		return "", false
	}
	out := append([]string{}, bodyLines[:match]...)
	out = append(out, strings.Split(strings.TrimRight(newStr, "\n"), "\n")...)
	out = append(out, bodyLines[match+len(want):]...)
	return strings.Join(out, "\n"), true
}
