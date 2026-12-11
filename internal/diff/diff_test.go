package diff

import (
	"strings"
	"testing"
)

func TestClosestBlockShowsWhatIsActuallyThere(t *testing.T) {
	body := "package text\n\nfunc Reverse(s string) string {\n\tb := []byte(s)\n\tfor i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {\n"
	line, text, ok := ClosestBlock(body, "func Reverse(s string) string {\n    bytes := []byte(s)\n")
	if !ok {
		t.Fatal("no closest block found for an indentation-only difference")
	}
	if line != 3 {
		t.Errorf("closest block starts at line %d, want 3", line)
	}
	if !strings.Contains(text, "b := []byte(s)") {
		t.Errorf("the block does not show the real line: %q", text)
	}
	if _, _, ok := ClosestBlock(body, "completely unrelated text here\nand more\n"); ok {
		t.Error("an unrelated snippet should not produce a suggestion")
	}
}

func TestApplyLooseFixesIndentationOnly(t *testing.T) {
	body := "package x\n\nfunc F() {\n\tb := []byte(s)\n\treturn string(b)\n}\n"
	next, ok := ApplyLoose(body, "func F() {\n    b := []byte(s)\n    return string(b)\n}", "func F() {\n\tr := []rune(s)\n\treturn string(r)\n}")
	if !ok {
		t.Fatal("indentation-only difference was not applied")
	}
	if !strings.Contains(next, "r := []rune(s)") || strings.Contains(next, "b := []byte(s)") {
		t.Errorf("loose apply produced the wrong file:\n%s", next)
	}
	if _, ok := ApplyLoose(body, "nothing like this at all\nreally not", "x"); ok {
		t.Error("an unrelated snippet was applied")
	}
	// ambiguous matches must be refused, not guessed
	twice := "a\n\tx := 1\nb\n\tx := 1\nc\n"
	if _, ok := ApplyLoose(twice, "  x := 1\n", "y := 2\n"); ok {
		t.Error("an ambiguous loose match was applied")
	}
}
