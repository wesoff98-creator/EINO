package sec

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// pluralRE matches a count followed by a noun that carries a parenthesised
// suffix: "1 record(s)", "15 class(es)", "0 day(s)". Output that reads like a
// form letter is output people skim, and this text ends up pasted into
// transcripts and reports.
var pluralRE = regexp.MustCompile(`(\d+)((?: [a-z][a-z-]*){0,3}) ([a-z][a-z-]*)\((s|es)\)`)

// Pluralize rewrites "N noun(s)" / "N noun(es)" into the words a person would
// write: "1 record", "5 records", "15 classes", "0 days".
func Pluralize(s string) string {
	return pluralRE.ReplaceAllStringFunc(s, func(m string) string {
		g := pluralRE.FindStringSubmatch(m)
		n, err := strconv.Atoi(g[1])
		if err != nil {
			return m
		}
		// g[2] keeps any words between the number and the noun: "15 opened
		// class(es)" pluralises the noun, not the adjective.
		middle, word, suffix := g[2], g[3], g[4]
		if n == 1 {
			return g[1] + middle + " " + word
		}
		if suffix == "es" {
			return g[1] + middle + " " + word + "es"
		}
		return g[1] + middle + " " + word + "s"
	})
}

// PluralizeLines is Pluralize over a block of lines, which is how the CLI
// prints a report.
func PluralizeLines(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = Pluralize(l)
	}
	return out
}

// Plural writes a count and its noun directly, for code that builds the line
// itself.
func Plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// hasParenthesisedPlural reports whether a string still carries the tell. It
// exists for the tests that hold the CLI output to the same rule as the
// screens.
func hasParenthesisedPlural(s string) bool {
	return strings.Contains(s, "(s)") || strings.Contains(s, "(es)")
}

// ParseClassList turns a comma-separated --classes value into the class list a
// scope carries. It refuses a name the catalogue does not hold, and it refuses
// a class that no grant opens: narrowing the widest action a signature can take
// has to be as easy as widening it, and neither may be a text edit.
func ParseClassList(s string) ([]string, error) {
	known := AllProofClasses()
	lower := make([]string, len(known))
	for i, c := range known {
		lower[i] = strings.ToLower(c)
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		c := strings.ToLower(strings.TrimSpace(part))
		if c == "" {
			continue
		}
		if containsFold(RefusedProofClasses, c) {
			return nil, fmt.Errorf("%s is refused in code: no grant opens it, whatever the scope says", c)
		}
		if !containsFold(lower, c) {
			return nil, fmt.Errorf("%q is not a proof class; the ones that exist are: %s", c, strings.Join(known, ", "))
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--classes named no class; give one or more of: %s", strings.Join(known, ", "))
	}
	return out, nil
}
