// Package redact is the single door every piece of text passes through before it
// leaves the machine or is written to the engagement record.
//
// Why one function: a redaction each caller implements is a redaction with as
// many holes as callers, and the hole is always the newest path. Everything here
// is one call - Redact(s) - so a new egress path either calls it or is caught by
// the test that walks the paths.
//
// What it replaces text with matters as much as what it removes. A secret is
// replaced by a placeholder that keeps the shape and says what was there, so the
// model still knows a header existed, of what kind, and how big it was. Deleting
// the text outright would change what the tool reasons about: a proof looking for
// a cookie would find nothing and report a false negative.
package redact

import (
	"fmt"
	"regexp"
	"strings"
)

// rules run in order. The specific ones come first (whole headers, whole key
// blocks) so the generic ones cannot mangle their placeholders.
var rules = []struct {
	name string
	re   *regexp.Regexp
	keep int
	kind string
}{
	{
		name: "private key block",
		re:   regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		kind: "private key",
	},
	{
		name: "set-cookie header",
		re:   regexp.MustCompile(`(?im)^(\s*set-cookie\s*:\s*)(.+)$`),
		keep: 1, kind: "cookie",
	},
	{
		name: "cookie header",
		re:   regexp.MustCompile(`(?im)^(\s*cookie\s*:\s*)(.+)$`),
		keep: 1, kind: "cookie",
	},
	{
		name: "authorization header",
		re:   regexp.MustCompile(`(?im)^(\s*(?:proxy-)?authorization\s*:\s*)(.+)$`),
		keep: 1, kind: "authorization",
	},
	{
		name: "bearer token",
		re:   regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/\-]{8,}=*`),
		keep: 1, kind: "bearer token",
	},
	{
		name: "basic credentials",
		re:   regexp.MustCompile(`(?i)\b(basic\s+)[A-Za-z0-9+/]{8,}=*`),
		keep: 1, kind: "basic credentials",
	},
	{
		name: "secret query parameter",
		re:   regexp.MustCompile(`(?i)([?&;](?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd|sig|signature|session[_-]?id|sessionid)=)([^&\s"'<>#\[]+)`),
		keep: 1, kind: "query value",
	},
	{
		name: "secret json field",
		re:   regexp.MustCompile(`(?i)("(?:api[_-]?key|access[_-]?token|token|secret|password|passwd|client[_-]?secret)"\s*:\s*")([^"]{4,})(")`),
		keep: 1, kind: "field value",
	},
	{
		name: "jwt",
		re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		kind: "jwt",
	},
	{
		name: "known token prefixes",
		re:   regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr|github_pat|xox[baprs]|sk|rk|pk)_[A-Za-z0-9_\-]{16,}\b`),
		kind: "token",
	},
	{
		name: "key=value pair",
		re:   regexp.MustCompile(`(?i)(\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|password|passwd|pwd|authorization|cookie|set-cookie)\b\s*[:=]\s*)("?[^\s",;\[]{3,}"?)`),
		keep: 1, kind: "credential",
	},
	{
		name: "session cookie pair",
		re:   regexp.MustCompile(`(?i)\b(session|sess|sid|csrf|xsrf|jwt|auth)[-_]?[A-Za-z0-9]*=[^;\s]{6,}`),
		kind: "cookie",
	},
	{
		name: "email address",
		re:   regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`),
		kind: "email",
	},
	{
		name: "aws access key id",
		re:   regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		kind: "access key id",
	},
}

// Redact replaces every secret it recognises with a placeholder that keeps the
// shape. It is idempotent: redacting already-redacted text changes nothing.
func Redact(s string) string {
	if s == "" {
		return s
	}
	for _, r := range rules {
		s = r.re.ReplaceAllStringFunc(s, func(m string) string {
			// A placeholder is never a secret. Without this the query rule
			// eats the first word of its own placeholder on the second pass and
			// redaction stops being idempotent, which matters because the same
			// text goes through more than one door.
			if strings.Contains(m, "redacted") {
				return m
			}
			if r.keep == 0 {
				return placeholder(r.kind, len(m))
			}
			sub := r.re.FindStringSubmatch(m)
			if len(sub) <= r.keep {
				return placeholder(r.kind, len(m))
			}
			kept := sub[r.keep]
			return kept + placeholder(r.kind, len(m)-len(kept))
		})
	}
	return s
}

// placeholder keeps the shape: what was removed and how much of it.
func placeholder(kind string, n int) string {
	if n <= 0 {
		return "[" + kind + " redacted]"
	}
	return fmt.Sprintf("[%s redacted: %d chars]", kind, n)
}

// Clean is the same door for a map of strings, so a caller that builds
// structured evidence does not have to remember each field.
func Clean(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = Redact(v)
	}
	return out
}

// Case is one shape that must never survive redaction.
type Case struct {
	Name   string
	Input  string
	Secret string
}

// Cases are the shapes the test plants. A new rule without a case here is a rule
// nobody proved.
func Cases() []Case {
	key := "-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + strings.Repeat("A", 64) + "\n-----END RSA PRIVATE KEY-----"
	return []Case{
		{"cookie header", "GET / HTTP/1.1\r\nCookie: session=abc123SECRETxyz; theme=dark\r\n", "abc123SECRETxyz"},
		{"set-cookie header", "Set-Cookie: sid=ZZtopSECRET99; HttpOnly\r\n", "ZZtopSECRET99"},
		{"authorization header", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLWhlcmU\r\n", "eyJhbGciOiJIUzI1NiJ9"},
		{"bearer token", "the header was bearer abcdefTOKEN123456 and it worked", "abcdefTOKEN123456"},
		{"basic credentials", "Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==", "dXNlcjpwYXNzd29yZDEyMw=="},
		{"query api key", "https://api.example.com/v1/items?api_key=SUPERSECRETKEY123&page=2", "SUPERSECRETKEY123"},
		{"query token", "https://example.com/cb?token=TOKENSECRETVALUE&x=1", "TOKENSECRETVALUE"},
		{"json field", `{"user":"a","password":"hunter2SECRET"}`, "hunter2SECRET"},
		{"jwt", "the cookie held eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijklmnop", "eyJhbGciOiJIUzI1NiJ9"},
		{"github token", "token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"},
		{"aws key id", "AKIAIOSFODNN7EXAMPLE was in the page", "AKIAIOSFODNN7EXAMPLE"},
		{"private key", "here it is\n" + key + "\nand nothing else", "MIIEow"},
	}
}
