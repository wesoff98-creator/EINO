package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/wesoff98-creator/eino/internal/gateway"
)

// Diagnose turns whatever the provider threw at us into one line a person can
// act on: which provider and model, what class of failure, what was tried, and
// what to do next.
func Diagnose(err error, ref string, tried []string) string {
	if err == nil {
		return ""
	}
	provider, model := splitRef(ref)
	head := ref
	if head == "" && len(tried) > 0 {
		head = tried[len(tried)-1]
		if i := strings.Index(head, " ("); i > 0 {
			head = head[:i]
		}
		provider, model = splitRef(head)
	}
	if head == "" {
		head = "no model"
	}
	trail := ""
	if len(tried) > 1 {
		trail = " Tried: " + strings.Join(tried, ", ") + "."
	}

	switch {
	case gateway.IsAuth(err):
		return fmt.Sprintf("%s · auth · the endpoint rejected the key (%s).%s Fix: put a working key in ~/.eino/keys/%s.key, then run `eino doctor`.",
			head, brief(err), trail, provider)

	case gateway.IsQuota(err):
		// The most likely first experience of a free-tier user is every route
		// being out of budget. A one-line error reads like a dead tool; this
		// says what was tried, what each one said, and the two ways forward.
		var b strings.Builder
		b.WriteString("no model in this route has budget left right now.\n")
		for _, t := range tried {
			ref, why := splitTried(t)
			fmt.Fprintf(&b, "  %-22s %s\n", ref, clampLine(budgetDetail(why), 84))
		}
		if len(tried) == 0 {
			fmt.Fprintf(&b, "  %-22s %s\n", head, clampLine(brief(err), 84))
		}
		if reset := resetHint(append(tried, brief(err))); reset != "" {
			b.WriteString("resets: " + reset + "\n")
		} else {
			b.WriteString("the provider did not say when this resets.\n")
		}
		b.WriteString("Fix: wait for the daily reset, or /connect to add another provider.")
		return b.String()

	case gateway.IsContextLength(err):
		return fmt.Sprintf("%s · context · the conversation did not fit %s's window even after trimming (%s).%s Fix: split the task, or raise context_tokens in config.json if the model really allows more.",
			head, model, brief(err), trail)

	case isTimeout(err):
		return fmt.Sprintf("%s · timeout · the provider accepted the connection but never finished an answer (%s).%s Fix: retry, or pick a faster model for this route.",
			head, brief(err), trail)

	case isNetwork(err):
		return fmt.Sprintf("%s · network · could not reach the endpoint (%s).%s Fix: check the provider base URL and that the machine is online.",
			head, brief(err), trail)

	case gateway.IsBadToolArgs(err):
		return fmt.Sprintf("%s · tool-call · the model's arguments did not match the tool schema (%s).%s Fix: retry the turn; if it repeats, the model is too small for this tool set - route tool work elsewhere.",
			head, brief(err), trail)

	case isNoTools(err):
		return fmt.Sprintf("%s · tools · this model answered but does not appear to accept tool calls (%s).%s Fix: route tool work to a model that supports tools.",
			head, brief(err), trail)

	case isEmpty(err):
		return fmt.Sprintf("%s · empty · the model returned nothing at all (%s).%s Fix: retry once; if it repeats, the model is not usable for this route.",
			head, brief(err), trail)

	default:
		return fmt.Sprintf("%s · failed · %s%s", head, brief(err), trail)
	}
}

// budgetDetail keeps the part of a quota error a person can act on: the
// numbers, if the provider gave any, rather than the sentence around them.
func budgetDetail(why string) string {
	if i := strings.Index(why, "Limit"); i >= 0 {
		out := why[i:]
		if j := strings.Index(out, ". "); j > 0 {
			out = out[:j]
		}
		if j := strings.Index(out, "Please"); j > 0 {
			out = out[:j]
		}
		return strings.TrimSpace(out)
	}
	return why
}

// splitTried pulls a provider/model and its reason out of one "ref (reason)"
// entry of the tried list.
func splitTried(t string) (string, string) {
	if i := strings.Index(t, " ("); i > 0 {
		return t[:i], strings.TrimSuffix(t[i+2:], ")")
	}
	return t, ""
}

// resetHint finds a reset time in anything the providers said. It reports only
// what the provider actually stated; nothing here guesses.
func resetHint(lines []string) string {
	for _, l := range lines {
		low := strings.ToLower(l)
		for _, w := range []string{"reset after", "resets in", "try again in", "retry after", "reset at", "available in"} {
			if i := strings.Index(low, w); i >= 0 {
				out := strings.TrimSpace(l[i:])
				if j := strings.Index(out, ")"); j > 0 {
					out = out[:j]
				}
				return clampLine(out, 90)
			}
		}
	}
	return ""
}

func clampLine(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func splitRef(ref string) (string, string) {
	if i := strings.Index(ref, "/"); i > 0 {
		return ref[:i], ref[i+1:]
	}
	if ref == "" {
		return "provider", "model"
	}
	return ref, ref
}

// brief keeps the error to something that fits on a line.
func brief(err error) string {
	s := strings.TrimSpace(err.Error())
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded") || strings.Contains(low, "no response")
}

func isNetwork(err error) bool {
	var ue *url.Error
	if errors.As(err, &ue) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, w := range []string{"connection refused", "no such host", "connection reset", "network is unreachable", "tls handshake", "eof"} {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

func isNoTools(err error) bool {
	low := strings.ToLower(err.Error())
	return (strings.Contains(low, "tool") && (strings.Contains(low, "not support") || strings.Contains(low, "unsupported") || strings.Contains(low, "no tool")))
}

func isEmpty(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "empty stream")
}
