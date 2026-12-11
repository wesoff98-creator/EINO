package sec

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// A new engagement starts with a request cap, because "no cap" is not a
// decision, it is an omission. The number is generous enough for a day of work
// and small enough to bound a runaway loop.
func TestANewEngagementStartsWithARequestCap(t *testing.T) {
	sc := TemplateScope("cap", time.Now())
	if sc.MaxRequestsPerDay <= 0 {
		t.Fatal("a new engagement has no per-day request cap")
	}
	if sc.MaxRequestsPerDay > 20000 {
		t.Fatalf("the default cap (%d) is so high it bounds nothing", sc.MaxRequestsPerDay)
	}
	if sc.MaxRate != 0 {
		t.Fatalf("the template set a rate (%d) nobody asked for", sc.MaxRate)
	}
}

// The cap stops the request and says so by name, and the count comes from the
// log, so a second process on the same day sees what the first one spent.
func TestTheDayCapStopsRequestsAndNamesTheCap(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &Scope{
		Engagement: "cap", AuthorizedBy: "Ahmed",
		StartsAt: now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:   now.Add(time.Hour).Format(time.RFC3339),
		Targets:  []string{"127.0.0.1"}, Techniques: []string{TechWeb},
		Confirmed: true, ConfirmedBy: "Ahmed",
		MaxRequestsPerDay: 2,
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
	b, _ := json.Marshal(sc)
	if err := os.WriteFile(ScopePathFor(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := OpenEng(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.Now = func() time.Time { return now }

	if left, err := eng.BudgetLeft(); err != nil || left != 2 {
		t.Fatalf("a fresh engagement should have 2 left, got %d (%v)", left, err)
	}
	for i := 0; i < 2; i++ {
		if _, err := eng.RecordRequest("sec_proof", "GET", "http://127.0.0.1/x", 200, 1, 1, nil); err != nil {
			t.Fatal(err)
		}
	}
	left, err := eng.BudgetLeft()
	if err == nil {
		t.Fatalf("the cap did not stop the third request (left %d)", left)
	}
	if !strings.Contains(err.Error(), "2") || !strings.Contains(err.Error(), "request") {
		t.Fatalf("the refusal does not name the cap: %v", err)
	}
}
