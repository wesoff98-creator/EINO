package sec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The record door: what a tool hands to the engagement log is written forever,
// so a token in a URL or in a detail line must not land there. This test drives
// the three record writers directly, which is the only way to prove the door
// rather than the whole turn.
func TestTheRecordWritersRedact(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &Scope{
		Engagement: "record", AuthorizedBy: "Ahmed",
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
	b, _ := json.MarshalIndent(sc, "", "  ")
	if err := os.WriteFile(ScopePathFor(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := OpenEng(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	const secret = "RECORDSECRETVALUE123"
	tgt := Target{Raw: "127.0.0.1", Host: "127.0.0.1"}
	if _, err := eng.RecordRequest("sec_proof", "GET", "http://127.0.0.1/x?api_key="+secret, 200, 10, 5, nil); err != nil {
		t.Fatal(err)
	}
	if err := eng.RecordResult(1, "sec_proof", tgt, 0, "saw header Cookie: session="+secret); err != nil {
		t.Fatal(err)
	}
	// A refusal carries whatever the guard said, and the guard often quotes the
	// request. The secret here has a shape (a bearer token); a bare opaque word
	// with no structure is not recognisable by pattern, and the tool does not
	// claim to catch one - that limitation is in the threat model.
	if err := eng.RecordRefusal("sec_proof", "", tgt, TechWeb, "refused: Authorization: Bearer "+secret+" not allowed"); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "runs.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("a secret reached runs.jsonl:\n%s", raw)
	}
	if !strings.Contains(string(raw), "redacted") {
		t.Fatalf("nothing was redacted, so this test proved nothing:\n%s", raw)
	}
}
