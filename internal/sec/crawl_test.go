package sec

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// crawlSite is a small site with a known shape: the seed links to two pages,
// one of them with a parameter, and carries one off-host link that must never
// be followed.
func crawlSite(t *testing.T) (*httptest.Server, *int64) {
	t.Helper()
	var hits int64
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body>
			<a href="/search?q=hello">search</a>
			<a href="/about">about</a>
			<a href="http://elsewhere.example/other">off host</a>
			<a href="/about#team">same page, different anchor</a>
		</body></html>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><form action="/search"><input name="q"></form><a href="/deep/one">deeper</a></body></html>`)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Write([]byte(`<html><body>about</body></html>`))
	})
	mux.HandleFunc("/deep/one", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Write([]byte(`<html><body>deep</body></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestCrawlFollowsInHostLinksAndCollectsTheirParameters(t *testing.T) {
	srv, _ := crawlSite(t)
	res, err := Crawl(context.Background(), HTTPGet{AllowPrivate: true}, srv.URL+"/", CrawlOpts{MaxPages: 10, MaxDepth: 1})
	if err != nil {
		t.Fatal(err)
	}
	var urls []string
	for _, p := range res.Pages {
		urls = append(urls, strings.TrimPrefix(p.URL, srv.URL))
	}
	joined := strings.Join(urls, " ")
	if !strings.Contains(joined, "/search?q=hello") {
		t.Fatalf("the crawl did not read the linked page with a parameter: %v", urls)
	}
	if !strings.Contains(joined, "/about") {
		t.Fatalf("the crawl did not read the second linked page: %v", urls)
	}
	// Depth 1 means the links found on /search are not followed.
	if strings.Contains(joined, "/deep/one") {
		t.Fatalf("the crawl went past its depth budget: %v", urls)
	}
	// The off-host link is never fetched, and the anchored duplicate is one page.
	if strings.Contains(joined, "elsewhere.example") {
		t.Fatalf("the crawl left the seed's host: %v", urls)
	}
	if strings.Count(joined, "/about") != 1 {
		t.Fatalf("the anchored duplicate was fetched twice: %v", urls)
	}
	var names []string
	for _, p := range res.Params {
		names = append(names, p.Name)
	}
	if !strings.Contains(strings.Join(names, ","), "q") {
		t.Fatalf("the crawl did not keep the parameter it found: %v", res.Params)
	}
}

// A refusal is a fact about the crawl, not a gap to hide: the page the guard
// refused is named in the result and was never fetched.
func TestCrawlRecordsWhatTheScopeRefusedAndDoesNotFetchIt(t *testing.T) {
	srv, hits := crawlSite(t)
	before := atomic.LoadInt64(hits)
	res, err := Crawl(context.Background(), HTTPGet{AllowPrivate: true}, srv.URL+"/", CrawlOpts{
		MaxPages: 10, MaxDepth: 1,
		Allow: func(raw string) error {
			if strings.Contains(raw, "/search") {
				return fmt.Errorf("not in scope: %s", raw)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Refused) != 1 || !strings.Contains(res.Refused[0].URL, "/search") {
		t.Fatalf("the refused link is not recorded: %+v", res.Refused)
	}
	for _, p := range res.Pages {
		if strings.Contains(p.URL, "/search") {
			t.Fatalf("a refused page was fetched anyway: %s", p.URL)
		}
	}
	// seed and /about were fetched, /search was not.
	if got := atomic.LoadInt64(hits) - before; got != 2 {
		t.Fatalf("the server saw %d request(s), want 2: a refused URL was fetched", got)
	}
}

// The page budget is a hard stop, and the crawl says how much it left behind
// instead of ending as if the site were that small.
func TestCrawlStopsAtItsPageBudgetAndSaysWhatItLeft(t *testing.T) {
	srv, _ := crawlSite(t)
	res, err := Crawl(context.Background(), HTTPGet{AllowPrivate: true}, srv.URL+"/", CrawlOpts{MaxPages: 1, MaxDepth: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Pages) != 1 {
		t.Fatalf("a budget of 1 page read %d pages", len(res.Pages))
	}
	if res.Skipped == 0 {
		t.Fatalf("the crawl left links unfetched but reported skipping none")
	}
}

// A page that does not answer is recorded with its reason, not dropped: a crawl
// that silently omits a dead link looks like a site that does not have it.
func TestCrawlRecordsAPageThatDidNotAnswer(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<a href="/gone">gone</a>`))
	})
	mux.HandleFunc("/gone", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res, err := Crawl(context.Background(), HTTPGet{AllowPrivate: true}, srv.URL+"/", CrawlOpts{MaxPages: 5, MaxDepth: 1})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range res.Pages {
		if strings.HasSuffix(p.URL, "/gone") {
			// A 500 is an answer: the page exists and refused to work.
			found = p.Status == 500
		}
	}
	if !found {
		t.Fatalf("the failing page was dropped instead of recorded: %+v", res.Pages)
	}
}

func TestExtractLinksIgnoresWhatIsNotAPage(t *testing.T) {
	body := `<a href="#top">top</a><a href="mailto:x@y.z">mail</a>
		<a href="javascript:void(0)">js</a><a href="/real">real</a>
		<form action="/post"></form><script>var a = '<a href="/in-script">'</script>`
	links := ExtractLinks("http://h.example/dir/page", body)
	got := strings.Join(links, " ")
	if !strings.Contains(got, "http://h.example/real") {
		t.Fatalf("the real link is missing: %v", links)
	}
	if !strings.Contains(got, "http://h.example/post") {
		t.Fatalf("the form action is missing: %v", links)
	}
	for _, bad := range []string{"#top", "mailto", "javascript", "in-script"} {
		if strings.Contains(got, bad) {
			t.Fatalf("%q was treated as a page: %v", bad, links)
		}
	}
}
