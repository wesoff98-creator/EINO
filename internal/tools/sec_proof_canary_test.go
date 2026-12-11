package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// The sweep never planted a canary because the model had to take that step and
// no model ever did. The tool plants it now, and these two tests are the whole
// claim: with the grant it plants, reads, and removes; without the grant it
// refuses and the refusal is a line in the chain.

// canaryEng builds an engagement whose scope does or does not grant the one
// write this tool makes on a target.
func canaryEng(t *testing.T, grant bool) (*sec.Eng, *SecHooks) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &sec.Scope{
		Engagement: "proof-canary", AuthorizedBy: "Ahmed",
		StartsAt: now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:   now.Add(time.Hour).Format(time.RFC3339),
		Targets:  []string{"127.0.0.1"}, Techniques: []string{sec.TechWeb},
		Confirmed: true, ConfirmedBy: "Ahmed",
		PayloadClasses: []string{"proof.traversal"},
		CanaryWrite:    grant,
	}
	sc.Authorization = &sec.Authorization{AuthorizedBy: "Ahmed", Method: "typed",
		SignedAt: now.Format(time.RFC3339), MaxAgeDays: 90}
	sc.Authorization.ScopeSHA256 = sec.ScopeHash(sc)
	if err := sec.SignScope(dir, sc); err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(sc, "", "  ")
	if err := os.WriteFile(sec.ScopePathFor(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := sec.OpenEng(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	hooks := &SecHooks{Eng: eng, Store: eng.Store}
	return eng, hooks
}

// traversalTarget serves a page whose file parameter really reads a path, and
// only reads one that exists: that is what a traversal looks like from outside.
func traversalTarget(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file := r.URL.Query().Get("file")
		if file == "" || file == "readme.txt" {
			w.Write([]byte("readme contents: nothing secret here"))
			return
		}
		if !strings.Contains(file, "eino-canary") {
			w.Write([]byte("no such file"))
			return
		}
		// The real thing: a resolved path outside the served directory.
		body, err := os.ReadFile(filepath.Join(sec.CanaryDir(), filepath.Base(file)))
		if err != nil {
			w.Write([]byte("no such file"))
			return
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func canaryFiles(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(sec.CanaryDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "eino-canary-") {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestTheTraversalProofPlantsItsOwnCanary(t *testing.T) {
	before := canaryFiles(t)
	eng, hooks := canaryEng(t, true)
	srv := traversalTarget(t)
	tool := secProofTool(hooks)
	res, err := tool.Run(context.Background(), map[string]any{
		"url":   srv.URL + "/WebGoat/lessons/PathTraversal/view?file=readme.txt",
		"param": "file",
		"value": "readme.txt",
		"class": "proof.traversal",
	}, &Ctx{})
	if err != nil {
		t.Fatalf("the traversal proof failed with the canary grant in place: %v (%s)", err, res.Output)
	}
	// The output has to say the tool wrote to the target: that is a fact the
	// operator must not have to find in the log.
	if !strings.Contains(res.Output, "canary:") || !strings.Contains(res.Output, "eino-canary-") {
		t.Fatalf("the output does not name the canary file it wrote: %s", res.Output)
	}
	if !strings.Contains(res.Output, "wrote one file to the target") {
		t.Fatalf("the output does not say the tool wrote to the target: %s", res.Output)
	}
	// The chain says what was written to the target, and the token is not in it.
	log, err := os.ReadFile(sec.AuditPathFor(eng.Dir))
	if err != nil {
		t.Fatal(err)
	}
	planted := strings.Count(string(log), `"kind":"canary_plant"`)
	cleaned := strings.Count(string(log), `"kind":"canary_cleanup"`)
	if planted != 1 || cleaned != 1 {
		t.Fatalf("the chain holds %d plant(s) and %d cleanup(s), want one of each", planted, cleaned)
	}
	if !strings.Contains(string(log), `"token_sha256":"`) {
		t.Fatal("the plant record does not carry the token's hash")
	}
	// The finding is real, and it says it was a read of our own file.
	found, err := eng.Store.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Confidence != sec.ConfidenceConfirmed {
		t.Fatalf("want one confirmed finding, got %+v", found)
	}
	if !strings.Contains(found[0].Proof.Observed, "eino-canary") {
		t.Fatalf("the proof record does not name the file it read: %s", found[0].Proof.Observed)
	}
	// Nothing is left behind: the file this tool wrote is gone.
	if after := canaryFiles(t); len(after) != len(before) {
		t.Fatalf("the canary directory holds %d file(s) after the proof and %d before: %v", len(after), len(before), after)
	}
}

func TestATraversalProofWithoutTheGrantRefusesAndLogs(t *testing.T) {
	before := canaryFiles(t)
	eng, hooks := canaryEng(t, false)
	srv := traversalTarget(t)
	tool := secProofTool(hooks)
	_, err := tool.Run(context.Background(), map[string]any{
		"url":   srv.URL + "/WebGoat/lessons/PathTraversal/view?file=readme.txt",
		"param": "file",
		"value": "readme.txt",
		"class": "proof.traversal",
	}, &Ctx{})
	if err == nil {
		t.Fatal("a traversal proof ran without the canary grant")
	}
	if !strings.Contains(err.Error(), "canary_write") {
		t.Fatalf("the refusal does not name the capability: %v", err)
	}
	log, rerr := os.ReadFile(sec.AuditPathFor(eng.Dir))
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !strings.Contains(string(log), string(sec.CodeCanaryNotGranted)) {
		t.Fatalf("the refusal is not in the chain: %s", string(log))
	}
	if after := canaryFiles(t); len(after) != len(before) {
		t.Fatalf("a refused proof planted %d file(s)", len(after)-len(before))
	}
	found, ferr := eng.Store.All()
	if ferr != nil {
		t.Fatal(ferr)
	}
	if len(found) != 0 {
		t.Fatalf("a refused proof stored %d finding(s)", len(found))
	}
}
