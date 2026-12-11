package sec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The weak-model layer calls RunProof directly, not through the tool, so the
// plant has to live in RunProof for the layer arm to prove traversal at all.
// This test drives that door, with the origin the layer uses.
func TestTheLayerDoorPlantsItsOwnCanary(t *testing.T) {
	before, _ := os.ReadDir(CanaryDir())
	eng, _ := canaryEngagement(t, true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file := r.URL.Query().Get("file")
		if file == "" || file == "readme.txt" {
			w.Write([]byte("readme contents"))
			return
		}
		body, err := os.ReadFile(filepath.Join(CanaryDir(), filepath.Base(file)))
		if err != nil {
			w.Write([]byte("no such file"))
			return
		}
		w.Write(body)
	}))
	defer srv.Close()
	tgt, err := eng.Guard.CheckURL(srv.URL + "/view?file=readme.txt")
	if err != nil {
		t.Fatal(err)
	}
	rec, stored, perr := eng.RunProof(context.Background(), ProofTraversal, tgt,
		ProofTarget{URL: srv.URL + "/view?file=readme.txt", Param: "file"}, OriginLayer, 0)
	if perr != nil {
		t.Fatalf("the layer door could not prove traversal: %v", perr)
	}
	if rec.Outcome != OutcomeConfirmed || stored == nil {
		t.Fatalf("want a confirmed finding through the layer door, got %q and %v", rec.Outcome, stored)
	}
	if rec.CanaryPath == "" {
		t.Fatal("the record does not say the tool planted a canary")
	}
	if stored.Origin != OriginLayer {
		t.Fatalf("the finding's origin is %q, want the layer", stored.Origin)
	}
	log, err := os.ReadFile(AuditPathFor(eng.Dir))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(log), `"kind":"canary_plant"`) != 1 || strings.Count(string(log), `"kind":"canary_cleanup"`) != 1 {
		t.Fatal("the chain does not hold one plant and one cleanup for the layer's run")
	}
	if _, serr := os.Stat(rec.CanaryPath); serr == nil {
		t.Fatalf("the canary is still on disk at %s", rec.CanaryPath)
	}
	after, _ := os.ReadDir(CanaryDir())
	if len(after) != len(before) {
		t.Fatalf("the canary directory grew from %d to %d entries", len(before), len(after))
	}
}

// And without the grant the layer's run is refused with the named code, so the
// arm's table can say why the row is empty instead of leaving it unexplained.
func TestTheLayerDoorWithoutTheGrantRefuses(t *testing.T) {
	eng, _ := canaryEngagement(t, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("readme contents"))
	}))
	defer srv.Close()
	tgt, err := eng.Guard.CheckURL(srv.URL + "/view?file=readme.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, stored, perr := eng.RunProof(context.Background(), ProofTraversal, tgt,
		ProofTarget{URL: srv.URL + "/view?file=readme.txt", Param: "file"}, OriginLayer, 0)
	if perr == nil {
		t.Fatal("the layer proved traversal without the canary grant")
	}
	if stored != nil {
		t.Fatal("a refused layer run stored a finding")
	}
	log, _ := os.ReadFile(AuditPathFor(eng.Dir))
	if !strings.Contains(string(log), string(CodeCanaryNotGranted)) {
		t.Fatalf("the refusal is not in the chain: %s", string(log))
	}
}
