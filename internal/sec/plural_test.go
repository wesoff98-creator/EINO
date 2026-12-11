package sec

import (
	"strings"
	"testing"
)

// The CLI's own text follows the same rule as the screens: a person's plural,
// not a form letter.
func TestPluralize(t *testing.T) {
	cases := map[string]string{
		"1 record(s)":         "1 record",
		"5 record(s)":         "5 records",
		"15 class(es)":        "15 classes",
		"1 class(es)":         "1 class",
		"0 day(s)":            "0 days",
		"15 opened class(es)": "15 opened classes",
		"1 of 4 request(s)":   "1 of 4 requests",
		"1 target(s), 15 opened class(es), 7 closed": "1 target, 15 opened classes, 7 closed",
		"no count here (s)":                          "no count here (s)",
		"http(s) URL":                                "http(s) URL",
	}
	for in, want := range cases {
		if got := Pluralize(in); got != want {
			t.Errorf("Pluralize(%q) = %q, want %q", in, got, want)
		}
	}
}

// A block of report lines is pluralized line by line, and nothing else changes.
func TestPluralizeLinesKeepsEveryLine(t *testing.T) {
	in := []string{"ok   chain: 1 record(s)", "ok   audit: 10 record(s), head abc"}
	out := PluralizeLines(in)
	if len(out) != len(in) {
		t.Fatalf("PluralizeLines changed the line count: %d -> %d", len(in), len(out))
	}
	if out[0] != "ok   chain: 1 record" || out[1] != "ok   audit: 10 records, head abc" {
		t.Fatalf("PluralizeLines gave %q", out)
	}
}

// Narrowing the widest action a signature can take is a flag, and the flag
// refuses what the catalogue does not hold and what no grant can open.
func TestParseClassList(t *testing.T) {
	got, err := ParseClassList("proof.bola, PROOF.AUTHZ ,proof.bola")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "proof.bola" || got[1] != "proof.authz" {
		t.Fatalf("got %v, want the two classes once each, lower-cased", got)
	}
	if _, err := ParseClassList("proof.nope"); err == nil || !strings.Contains(err.Error(), "proof.echo") {
		t.Fatalf("an unknown class must name the ones that exist, got %v", err)
	}
	if _, err := ParseClassList("proof.dos"); err == nil || !strings.Contains(err.Error(), "refused in code") {
		t.Fatalf("a refused class must carry the refusal sentence, got %v", err)
	}
	if _, err := ParseClassList(" , "); err == nil {
		t.Fatal("an empty list must be refused, not read as 'everything'")
	}
}
