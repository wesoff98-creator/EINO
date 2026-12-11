package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// crawlServer is a two-page site: the seed links to a page with a parameter and
// to a page without one.
func crawlServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/search?q=hello">search</a><a href="/about">about</a></body></html>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><form action="/search"><input name="q"></form></body></html>`)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>about</body></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// The crawl is a step like any other: it names the pages it read, the inputs it
// found, and it stores the ones that take input so the next step has a target.
func TestSecCrawlRecordsDiscoveriesAndStoresThePagesThatTakeInput(t *testing.T) {
	srv := crawlServer(t)
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store

	tool := secCrawlTool(hooks)
	res, err := tool.Run(context.Background(), map[string]any{
		"url": srv.URL + "/", "max_pages": float64(10), "max_depth": float64(1),
	}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("sec_crawl: %v", err)
	}
	out := res.Output
	if !strings.Contains(out, "/search") || !strings.Contains(out, "params: q") {
		t.Fatalf("the crawl did not report the page that takes input:\n%s", out)
	}
	if !strings.Contains(out, "/about") {
		t.Fatalf("the crawl did not report the second page:\n%s", out)
	}
	if !strings.Contains(out, "endpoint") {
		t.Fatalf("the crawl did not say what it stored:\n%s", out)
	}
	found, err := eng.Store.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("a page that takes input was read and nothing was stored")
	}
	sawSearch := false
	for _, f := range found {
		// A page that offers no input is not a finding. /about is the control:
		// it was read by the crawl and must not appear here.
		if strings.Contains(f.Title, "/about") {
			t.Fatalf("a page with no input was stored as a finding: %s", f.Title)
		}
		if strings.Contains(f.Title, "/search") {
			sawSearch = true
		}
		if f.Evidence.AuditSeq == 0 {
			t.Fatalf("the endpoint has no audit record behind it: %+v", f)
		}
	}
	if !sawSearch {
		t.Fatalf("the page that takes input was not stored: %+v", found)
	}
}

// The scope is checked per URL, not once at the start: a crawl that starts
// inside the scope and follows a link out of it would be the exact failure the
// guard exists to prevent.
func TestSecCrawlRefusesAURLOutOfScope(t *testing.T) {
	srv := crawlServer(t)
	eng, hooks := testEng(t, []string{"10.0.0.5"})
	hooks.Store = eng.Store
	_, err := secCrawlTool(hooks).Run(context.Background(), map[string]any{"url": srv.URL + "/"}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatal("a crawl on a host that is not in the scope was allowed to start")
	}
	if !strings.Contains(err.Error(), "scope") && !strings.Contains(err.Error(), "out of scope") &&
		!strings.Contains(strings.ToLower(err.Error()), "target") {
		t.Fatalf("the refusal does not say why: %v", err)
	}
}
