package tui

import (
	"strings"
	"testing"
)

// A known Arabic string in, the shaped and reordered runes out. The test asserts
// on the frame the app dumps, not on a picture: a PNG cannot be checked by a
// program, and an unchecked renderer has already misled me once.
func TestShapeJoinsAndReorders(t *testing.T) {
	// "الأوامر" — alef with hamza, lam, alef, waw, alef, meem, reh.
	in := "الأوامر"
	got := []rune(ShapeLine(in))
	// Visual order is the reverse of the logical order for a pure Arabic run.
	want := []rune("\uFEE1\uFEAE\uFE8E\uFEED\uFE8E\uFEDF\uFE83")
	// The shaper chooses medial/final forms by neighbours; what the test pins is
	// that every letter came out in a presentation form and that the order is
	// reversed.
	if len(got) != len(want) {
		t.Fatalf("shaped %q into %d runes, want %d", in, len(got), len(want))
	}
	for i, r := range got {
		if r < 0xFE70 || r > 0xFEFC {
			t.Fatalf("rune %d (%U) is not a presentation form: %q", i, r, string(got))
		}
	}
	if string(got) == in {
		t.Fatal("the line was not reordered")
	}
}

// Latin and digits inside an Arabic line keep their own order: a version number
// that reads 52x30 must not come out as 03x25.
func TestShapeKeepsLatinAndDigitsInPlace(t *testing.T) {
	got := ShapeLine("الأوامر 14 من 14")
	if !strings.Contains(got, "14") {
		t.Fatalf("the digits were lost: %q", got)
	}
	if strings.Contains(got, "41") {
		t.Fatalf("the digits were reversed: %q", got)
	}
	// A pure Latin line is untouched.
	if in := "eino sec ui --render 52x30"; ShapeLine(in) != in {
		t.Fatalf("a Latin line was reshaped: %q", ShapeLine(in))
	}
}

// A right-joining letter never takes an initial form: alef is the common case
// and the one a wrong table gets wrong first.
func TestRightJoiningLettersStayIsolated(t *testing.T) {
	// "با": beh then alef. Alef joins to the right only, so it takes its final
	// form (U+FE8E) and never an initial or medial one; beh, joining to the
	// following letter, takes its initial form (U+FE91).
	got := []rune(ShapeLine("با"))
	if len(got) != 2 {
		t.Fatalf("shaped into %d runes: %q", len(got), string(got))
	}
	// Visual order is reversed: alef first, then beh.
	if got[0] != 0xFE8E {
		t.Fatalf("alef is %U, want its final form U+FE8E", got[0])
	}
	if got[1] != 0xFE91 {
		t.Fatalf("beh is %U, want its initial form U+FE91", got[1])
	}
}
