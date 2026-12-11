package redact

import (
	"strings"
	"testing"
)

// Every shape in Cases must be gone from the output, and the placeholder must
// keep the shape so the model still knows something was there.
func TestEverySecretShapeIsRemoved(t *testing.T) {
	for _, c := range Cases() {
		out := Redact(c.Input)
		if strings.Contains(out, c.Secret) {
			t.Errorf("%s: the secret survived redaction: %q -> %q", c.Name, c.Input, out)
		}
		if !strings.Contains(out, "redacted") {
			t.Errorf("%s: nothing replaced the secret, the text was just lost: %q", c.Name, out)
		}
	}
}

// The placeholder keeps the kind and the size, so the tool still reasons about a
// header that existed instead of seeing a page with no header at all.
func TestThePlaceholderKeepsTheShape(t *testing.T) {
	out := Redact("Cookie: session=abc123; theme=dark")
	if !strings.Contains(out, "Cookie: ") {
		t.Fatalf("the header name was removed too: %q", out)
	}
	if !strings.Contains(out, "[cookie redacted:") {
		t.Fatalf("the placeholder does not say what was removed: %q", out)
	}
	if !strings.Contains(out, "chars]") {
		t.Fatalf("the placeholder does not say how much was removed: %q", out)
	}
}

// Redacting twice must not change anything: the text goes through more than one
// door on its way out (tool result, record, report).
func TestRedactionIsIdempotent(t *testing.T) {
	for _, c := range Cases() {
		once := Redact(c.Input)
		twice := Redact(once)
		if once != twice {
			t.Errorf("%s: redaction is not idempotent:\n once: %q\ntwice: %q", c.Name, once, twice)
		}
	}
}

// Ordinary text is untouched: a redaction that mangles normal findings is a
// redaction that gets turned off.
func TestOrdinaryTextSurvives(t *testing.T) {
	in := "wg-sqli-login detected by proof.differential on account_name; 200 OK, 117 bytes"
	if out := Redact(in); out != in {
		t.Fatalf("ordinary finding text was changed:\n in: %q\nout: %q", in, out)
	}
}

func TestCleanWalksEveryField(t *testing.T) {
	out := Clean(map[string]string{
		"headers": "Cookie: session=abc123",
		"url":     "https://h/x?token=SECRETVALUE",
		"plain":   "nothing here",
	})
	for k, v := range out {
		if strings.Contains(v, "abc123") || strings.Contains(v, "SECRETVALUE") {
			t.Fatalf("field %q was not cleaned: %q", k, v)
		}
	}
	if out["plain"] != "nothing here" {
		t.Fatalf("plain field changed: %q", out["plain"])
	}
}
