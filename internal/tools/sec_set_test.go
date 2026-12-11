package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// A crawl returns a set of pages, and the next step should not be one call per
// page. These tests pin the set-shaped calls: discovery over a list, and a proof
// over a list.

func setServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/form", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><form action="/form"><input name="q"><input name="page"></form></body></html>`)
	})
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>nothing to fill in here</body></html>`)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body>you said %s</body></html>`, r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/mute", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>no reflection here</body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestSecParamsReadsASetOfPagesInOneStep(t *testing.T) {
	srv := setServer(t)
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store

	res, err := secParamsTool(hooks).Run(context.Background(), map[string]any{
		"urls": []any{srv.URL + "/form", srv.URL + "/plain"},
	}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("sec_params over a set: %v", err)
	}
	out := res.Output
	if !strings.Contains(out, "/form") || !strings.Contains(out, "q") {
		t.Fatalf("the page with a form was not reported with its parameters:\n%s", out)
	}
	if !strings.Contains(out, "/plain") || !strings.Contains(out, "no injectable input") {
		t.Fatalf("the page with no input was not reported as a result:\n%s", out)
	}
	if !strings.Contains(out, "2 page(s) read") || !strings.Contains(out, "1 with input") {
		t.Fatalf("the set summary does not count what happened:\n%s", out)
	}
	recs, err := sec.ReadRecords(sec.AuditPathFor(eng.Dir))
	if err != nil {
		t.Fatal(err)
	}
	discovers := 0
	for _, r := range recs {
		if r.Kind == sec.KindDiscover {
			discovers++
		}
	}
	if discovers != 2 {
		t.Fatalf("%d discovery record(s) for 2 pages: the ledger would lose the per-page answer", discovers)
	}
}

// A URL outside the scope in a set must be refused on its own, and the rest of
// the set must still be read: one bad entry does not throw away the step.
func TestSecParamsRefusesOneURLFromASetAndReadsTheRest(t *testing.T) {
	srv := setServer(t)
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store
	res, err := secParamsTool(hooks).Run(context.Background(), map[string]any{
		"urls": []any{srv.URL + "/form", "http://10.9.9.9/private"},
	}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("one refused URL in a set failed the whole step: %v", err)
	}
	out := res.Output
	if !strings.Contains(out, "REFUSED") || !strings.Contains(out, "10.9.9.9") {
		t.Fatalf("the refused URL is not named in the output:\n%s", out)
	}
	if !strings.Contains(out, "/form") {
		t.Fatalf("the in-scope page was dropped because another entry was refused:\n%s", out)
	}
}

func TestSecProofRunsASetAndStopsAtTheFirstConfirmation(t *testing.T) {
	srv := setServer(t)
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store

	res, err := secProofTool(hooks).Run(context.Background(), map[string]any{
		"class": "proof.echo",
		"param": "q",
		"urls":  []any{srv.URL + "/mute", srv.URL + "/echo", srv.URL + "/form"},
	}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("sec_proof over a set: %v", err)
	}
	out := res.Output
	if !strings.Contains(out, "confirmed") {
		t.Fatalf("the set did not confirm on the URL that reflects:\n%s", out)
	}
	if !strings.Contains(out, "stopped here") {
		t.Fatalf("the proof kept going after a confirmation:\n%s", out)
	}
	if !strings.Contains(out, "2 of 3 url(s) tried, 1 confirmed") {
		t.Fatalf("the set summary is wrong:\n%s", out)
	}
	found, err := eng.Store.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 {
		t.Fatalf("%d finding(s) stored for one confirmed URL: %+v", len(found), found)
	}
	recs, err := sec.ReadRecords(sec.AuditPathFor(eng.Dir))
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	for _, r := range recs {
		if r.Kind == sec.KindRun && r.Tool == "sec_proof" {
			runs++
		}
	}
	if runs != 2 {
		t.Fatalf("%d proof run record(s) for 2 URLs tried: the ledger counts runs, not steps", runs)
	}
}

// The ledger's request count has to be the number the tool really sent, not
// just some number. The server counts, and the ledger has to agree with it.
func TestSecParamsRequestCountMatchesWhatTheServerSaw(t *testing.T) {
	var hits int64
	mux := http.NewServeMux()
	mux.HandleFunc("/form", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><form action="/form"><input name="q"></form></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store
	if _, err := secParamsTool(hooks).Run(context.Background(), map[string]any{
		"urls": []any{srv.URL + "/form", srv.URL + "/form"},
	}, &Ctx{SecHooks: hooks}); err != nil {
		t.Fatalf("sec_params: %v", err)
	}
	recs, err := sec.ReadRecords(sec.AuditPathFor(eng.Dir))
	if err != nil {
		t.Fatal(err)
	}
	cov := sec.BuildCoverage(eng.Guard, recs, nil)
	if int64(cov.Requests) != atomic.LoadInt64(&hits) {
		t.Fatalf("the ledger counts %d request(s); the server saw %d", cov.Requests, hits)
	}
	for _, f := range cov.Flags {
		t.Fatalf("the ledger disagrees with its own log: %s", f)
	}
}
