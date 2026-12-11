package sec

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func canaryEngagement(t *testing.T, grant bool) (*Eng, string) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &Scope{
		Engagement: "canary", AuthorizedBy: "Ahmed",
		StartsAt: now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:   now.Add(time.Hour).Format(time.RFC3339),
		Targets:  []string{"127.0.0.1"}, Techniques: []string{TechWeb},
		Confirmed: true, ConfirmedBy: "Ahmed",
		PayloadClasses: []string{"proof.traversal", "proof.echo"},
		CanaryWrite:    grant,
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
	t.Cleanup(func() { eng.Close() })
	return eng, dir
}

// The whole point: plant a file with a random token, have the target read it
// back, and get a confirmed traversal.
func TestPlantReadConfirm(t *testing.T) {
	eng, _ := canaryEngagement(t, true)
	c, err := PlantCanary(eng.Guard, eng, 3, "traversal fixture for the proof")
	if err != nil {
		t.Fatalf("plant: %v", err)
	}
	t.Cleanup(func() { _ = CleanupCanary(eng, c, "test cleanup") })

	token, err := CanaryToken(c.Path)
	if err != nil {
		t.Fatalf("the planted file cannot be read back: %v", err)
	}
	if !strings.HasPrefix(token, "EINO-CANARY-") {
		t.Fatalf("the planted content is not a canary token: %q", token)
	}

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file := r.URL.Query().Get("file")
		if file == "" {
			w.Write([]byte("<html><body>nothing to see</body></html>"))
			return
		}
		// A vulnerable server resolves the climbed path and serves the file.
		if strings.Contains(file, "eino-canary-") {
			if b, err := os.ReadFile(c.Path); err == nil {
				w.Write(b)
				return
			}
		}
		http.Error(w, "not found", 404)
	}))
	defer site.Close()

	rec, _, perr := eng.RunProof(context.Background(), "proof.traversal",
		Target{Raw: "127.0.0.1", Host: "127.0.0.1"},
		ProofTarget{URL: site.URL + "/view?file=readme.txt", Param: "file", Value: "readme.txt", Payload: c.Payload, Canary: token},
		OriginModel, 0)
	if perr != nil {
		t.Fatalf("proof: %v", perr)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("a planted canary that the target read back did not confirm: %s", rec.Outcome)
	}

	if err := CleanupCanary(eng, c, "proof finished"); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if _, err := os.Stat(c.Path); !os.IsNotExist(err) {
		t.Fatalf("the canary is still on disk after cleanup: %v", err)
	}
	recs, err := ReadRecords(AuditPathFor(eng.Dir))
	if err != nil {
		t.Fatal(err)
	}
	var plant, clean bool
	for _, r := range recs {
		switch r.Kind {
		case KindCanaryPlant:
			plant = true
			if r.TokenSHA256 == "" {
				t.Error("the plant record does not carry the token hash")
			}
			if strings.Contains(r.Detail, token) {
				t.Error("the plant record carries the token itself")
			}
		case KindCanaryCleanup:
			clean = true
		}
	}
	if !plant || !clean {
		t.Fatalf("plant recorded %v, cleanup recorded %v", plant, clean)
	}
}

func TestAScopeWithoutTheCapabilityRefusesAndLogsIt(t *testing.T) {
	eng, _ := canaryEngagement(t, false)
	if _, err := PlantCanary(eng.Guard, eng, 3, "should be refused"); err == nil {
		t.Fatal("a scope without canary_write planted a file")
	} else if !strings.Contains(err.Error(), "canary_write") {
		t.Fatalf("the refusal does not name the capability: %v", err)
	}
	recs, _ := ReadRecords(AuditPathFor(eng.Dir))
	var logged bool
	for _, r := range recs {
		if r.Kind == KindRefusal && strings.Contains(r.Detail, "canary_write") {
			logged = true
		}
	}
	if !logged {
		t.Fatal("the refusal is not in runs.jsonl")
	}
}

func TestAWriteOutsideThePatternIsRefused(t *testing.T) {
	for _, bad := range []string{
		"/tmp/not-the-canary-dir/eino-canary-0123456789ab.txt",
		CanaryDir() + "/eino-canary-0123456789ab.sh",
		CanaryDir() + "/other.txt",
		CanaryDir() + "/../eino-canary-0123456789ab.txt",
	} {
		if err := checkCanaryPath(bad); err == nil {
			t.Errorf("a write to %q was allowed", bad)
		}
	}
	good := CanaryDir() + "/eino-canary-0123456789ab.txt"
	if err := checkCanaryPath(good); err != nil {
		t.Errorf("the canary path itself was refused: %v", err)
	}
}

func TestTheRefusedClassesStayRefused(t *testing.T) {
	eng, _ := canaryEngagement(t, true)
	for _, class := range []string{"proof.dos", "proof.destroy"} {
		if err := eng.Guard.AllowsProof(class); err == nil {
			t.Fatalf("%s was allowed with a canary capability granted", class)
		}
	}
}
