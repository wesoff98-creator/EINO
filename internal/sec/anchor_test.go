package sec

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// newAnchoredEngagement builds a small engagement with n records and writes an
// anchor for it. The anchor lives outside the engagement directory by design, so
// the test points HOME at a temp dir and cleans it up.
func newAnchoredEngagement(t *testing.T, n int) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)

	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &Scope{
		Engagement: "anchor", AuthorizedBy: "Ahmed",
		StartsAt: now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:   now.Add(time.Hour).Format(time.RFC3339),
		Targets:  []string{"127.0.0.1"}, Techniques: []string{TechWeb},
		Confirmed: true, ConfirmedBy: "Ahmed",
	}
	sc.Authorization = &Authorization{AuthorizedBy: "Ahmed", Method: "typed",
		SignedAt: now.Format(time.RFC3339), MaxAgeDays: 90}
	sc.Authorization.ScopeSHA256 = ScopeHash(sc)
	if err := SignScope(dir, sc); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(sc, "", "  ")
	if err := os.WriteFile(ScopePathFor(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureAuthzKey(dir); err != nil {
		t.Fatal(err)
	}
	eng, err := OpenEng(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := eng.Audit.Append(Record{Kind: KindRun, Tool: "sec_proof", Detail: "record"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := eng.Audit.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteAnchor(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The whole point of the anchor: a tail removed cleanly leaves a chain that
// verifies on its own, and the anchor has to catch it.
func TestATruncatedTailFailsAgainstTheAnchor(t *testing.T) {
	dir := newAnchoredEngagement(t, 5)

	raw, err := os.ReadFile(AuditPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 records, got %d", len(lines))
	}
	short := strings.Join(lines[:3], "\n") + "\n"
	if err := os.WriteFile(AuditPathFor(dir), []byte(short), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, verr := verifyChain([]byte(short)); verr != nil {
		t.Fatalf("the truncated chain should still verify on its own, and it did not: %v", verr)
	}

	_, seq, _, verr := VerifyAgainstAnchor(dir)
	if verr == nil {
		t.Fatalf("a truncated tail passed verification (log at %d)", seq)
	}
	if !strings.Contains(verr.Error(), "removed from the tail") {
		t.Fatalf("the failure does not say what happened: %v", verr)
	}
}

// A rewrite that keeps the length is caught by the chain itself, and one that
// shortens it is caught by the anchor.
func TestARewrittenChainFailsAgainstTheAnchor(t *testing.T) {
	dir := newAnchoredEngagement(t, 4)
	raw, _ := os.ReadFile(AuditPathFor(dir))
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")

	edited := strings.Replace(lines[2], `"detail":"record"`, `"detail":"edited"`, 1)
	body := strings.Join([]string{lines[0], lines[1], edited, lines[3]}, "\n") + "\n"
	_ = os.WriteFile(AuditPathFor(dir), []byte(body), 0o600)
	if _, _, _, verr := VerifyAgainstAnchor(dir); verr == nil {
		t.Fatal("an edited record passed verification")
	}
}

// The anchor never moves backwards: a truncated log cannot be re-anchored to
// make itself look whole.
func TestAnAnchorCannotBeLowered(t *testing.T) {
	dir := newAnchoredEngagement(t, 4)
	raw, _ := os.ReadFile(AuditPathFor(dir))
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	_ = os.WriteFile(AuditPathFor(dir), []byte(strings.Join(lines[:2], "\n")+"\n"), 0o600)

	if _, err := WriteAnchor(dir); err == nil {
		t.Fatal("a truncated log was re-anchored, which is the hole the anchor exists to close")
	}
}

// The receipt is the value the operator keeps off the machine, and it is the one
// check an attacker with write access here cannot pass.
func TestTheReceiptCatchesWhatTheAnchorCannot(t *testing.T) {
	dir := newAnchoredEngagement(t, 3)
	a, err := ReadAnchor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckReceipt(dir, a.Seq, a.Head); err != nil {
		t.Fatalf("a fresh receipt did not verify: %v", err)
	}

	raw, _ := os.ReadFile(AuditPathFor(dir))
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	_ = os.WriteFile(AuditPathFor(dir), []byte(strings.Join(lines[:1], "\n")+"\n"), 0o600)
	if err := CheckReceipt(dir, a.Seq, a.Head); err == nil {
		t.Fatal("a truncated log passed the receipt check")
	} else if !strings.Contains(err.Error(), "tail was removed") {
		t.Fatalf("the receipt failure does not say what happened: %v", err)
	}
}

// An anchor from another key is refused rather than compared: a replaced
// authz.key must not read as an intact chain.
func TestAnAnchorFromAnotherKeyIsRefused(t *testing.T) {
	dir := newAnchoredEngagement(t, 2)
	a, err := ReadAnchor(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := fmt.Sprintf(`{"engagement":"anchor","seq":%d,"head":%q,"at":"now","key_id":"deadbeefdeadbeef"}`+"\n", a.Seq, a.Head)
	if err := os.WriteFile(AnchorPathFor(dir), []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, verr := VerifyAgainstAnchor(dir); verr == nil {
		t.Fatal("an anchor written with another key was accepted")
	}
}
