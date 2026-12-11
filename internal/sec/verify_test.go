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

// countingGetter wraps a real client and counts what was asked for, so a test
// can prove the verifier makes one request per finding and only ever a GET.
type countingGetter struct {
	inner HTTPGet
	calls int32
	meth  []string
	urls  []string
}

func (c *countingGetter) GetWith(ctx context.Context, url string, opts GetOptions) (HTTPResult, error) {
	atomic.AddInt32(&c.calls, 1)
	c.urls = append(c.urls, url)
	r, err := c.inner.GetWith(ctx, url, opts)
	c.meth = append(c.meth, r.Method)
	return r, err
}

func (c *countingGetter) Get(ctx context.Context, url string) (HTTPResult, error) {
	atomic.AddInt32(&c.calls, 1)
	c.urls = append(c.urls, url)
	r, err := c.inner.Get(ctx, url)
	c.meth = append(c.meth, r.Method)
	return r, err
}

func fixtureServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>Index of /admin EINO-MARKER</body></html>")
	})
	mux.HandleFunc("/gone/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{AllowPrivate: true}}
}

func allowed(string) error { return nil }

// A hit that answers again with the same marker, and a banner inside a range
// the operator's table calls vulnerable: two independent paths, so confirmed.
func TestVerifyConfirmedByReplayAndVersion(t *testing.T) {
	srv, g := fixtureServer(t)
	v := &Verifier{Get: g, InScope: allowed, CVEs: &CVETable{Entries: []CVERange{{
		Product: "nginx", Range: "<1.25.3", ID: "test-1", Source: "operator table", Severity: "medium",
	}}}}
	f := Finding{ID: "F-1", Title: "exposed admin listing", Target: srv.URL + "/admin/",
		Detail: "nginx 1.24.0 served an open directory index", Severity: "medium",
		Confidence: ConfidenceObserved, Tags: []string{"marker:EINO-MARKER", "status:200"}}

	got, err := v.Verify(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if got.Confidence != ConfidenceConfirmed {
		t.Fatalf("want confirmed, got %s (%v)", got.Confidence, got.Paths)
	}
	if n := atomic.LoadInt32(&g.calls); n != 1 {
		t.Fatalf("made %d requests for one finding; the rule is one", n)
	}
	for _, m := range g.meth {
		if m != "GET" {
			t.Fatalf("sent %s; verification is GET only", m)
		}
	}
}

// The page was there for the scanner and is not there now. One path disagrees,
// the other cannot speak for a URL, so the finding stays unverified.
func TestVerifyFalsePositiveStaysUnverified(t *testing.T) {
	srv, g := fixtureServer(t)
	v := &Verifier{Get: g, InScope: allowed}
	f := Finding{ID: "F-2", Title: "exposed admin listing", Target: srv.URL + "/gone/",
		Severity: "medium", Confidence: ConfidenceObserved, Tags: []string{"marker:EINO-MARKER", "status:200"}}

	got, err := v.Verify(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if got.Confidence != ConfidenceUnverified {
		t.Fatalf("a dead page was called %s (%v)", got.Confidence, got.Paths)
	}
	if !strings.Contains(got.Paths[0].Detail, "404") {
		t.Errorf("the verdict does not say the replay answered 404: %q", got.Paths[0].Detail)
	}
}

// The marker is gone from a page that still answers 200. That is the strongest
// signal there is that the finding was noise, so it must not count as a path.
func TestVerifyMarkerGoneIsNotAConfirmation(t *testing.T) {
	srv, g := fixtureServer(t)
	v := &Verifier{Get: g, InScope: allowed}
	f := Finding{ID: "F-3", Title: "index of admin", Target: srv.URL + "/admin/",
		Severity: "low", Confidence: ConfidenceObserved, Tags: []string{"marker:NOT-THERE"}}
	got, err := v.Verify(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if got.Confidence != ConfidenceUnverified {
		t.Fatalf("a page without the marker was called %s (%v)", got.Confidence, got.Paths)
	}
	if !strings.Contains(got.Paths[0].Detail, "marker") {
		t.Errorf("the verdict does not say the marker was gone: %q", got.Paths[0].Detail)
	}
}

// A version finding has no URL to replay, so the version table is the only path
// that can speak. One path is likely, never confirmed.
func TestVerifyVersionOnlyIsLikely(t *testing.T) {
	v := &Verifier{InScope: allowed, CVEs: &CVETable{Entries: []CVERange{{
		Product: "OpenSSH", Range: ">=7.0 <9.8", ID: "test-2", Source: "operator table",
	}}}}
	f := Finding{ID: "F-4", Title: "OpenSSH 9.6 on 22/tcp", Target: "10.0.0.5", Port: 22,
		Detail: "OpenSSH 9.6", Severity: "medium", Confidence: ConfidenceObserved}
	got, err := v.Verify(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if got.Confidence != ConfidenceLikely {
		t.Fatalf("want likely from one path, got %s (%v)", got.Confidence, got.Paths)
	}
	if !strings.Contains(got.Note, "version") {
		t.Errorf("the note does not say which path agreed: %q", got.Note)
	}
}

// An empty table is not evidence of safety: a version finding with no table
// stays unverified and says why.
func TestVerifyWithoutVersionTable(t *testing.T) {
	v := &Verifier{InScope: allowed}
	f := Finding{ID: "F-5", Title: "nginx 1.24.0", Target: "10.0.0.5", Detail: "nginx 1.24.0",
		Severity: "info", Confidence: ConfidenceObserved}
	got, _ := v.Verify(context.Background(), f)
	if got.Confidence != ConfidenceUnverified {
		t.Fatalf("want unverified with no table, got %s", got.Confidence)
	}
	if !strings.Contains(got.Paths[1].Detail, "table is empty") {
		t.Errorf("the verdict does not explain the missing table: %q", got.Paths[1].Detail)
	}
}

// Verification is not a back door around the scope guard.
func TestVerifyRefusesOutOfScopeTarget(t *testing.T) {
	srv, g := fixtureServer(t)
	v := &Verifier{Get: g, InScope: func(string) error { return fmt.Errorf("out_of_scope: not in this engagement") }}
	f := Finding{ID: "F-6", Title: "hit", Target: srv.URL + "/admin/", Severity: "low", Confidence: ConfidenceObserved}
	if _, err := v.Verify(context.Background(), f); err == nil {
		t.Fatal("an out-of-scope target was verified")
	}
	if n := atomic.LoadInt32(&g.calls); n != 0 {
		t.Fatalf("%d request(s) went out for an out-of-scope finding", n)
	}
}

// A verifier with no scope check is not a verifier.
func TestVerifyWithoutScopeCheckRefuses(t *testing.T) {
	v := &Verifier{}
	f := Finding{ID: "F-7", Title: "hit", Target: "http://10.0.0.5/", Severity: "low"}
	if _, err := v.Verify(context.Background(), f); err == nil {
		t.Fatal("a verifier with no scope check ran")
	}
}

// A stale confirmation is the worst thing to keep: the evidence went away, so
// the finding must stop claiming to be confirmed.
func TestVerifyDemotesAStaleConfirmation(t *testing.T) {
	srv, g := fixtureServer(t)
	v := &Verifier{Get: g, InScope: allowed}
	f := Finding{ID: "F-8", Title: "index", Target: srv.URL + "/gone/", Severity: "low",
		Confidence: ConfidenceConfirmed, Tags: []string{"marker:EINO-MARKER"}}
	got, _ := v.Verify(context.Background(), f)
	if got.Confidence != ConfidenceUnverified {
		t.Fatalf("a confirmation that no longer holds stayed %s", got.Confidence)
	}
	if !strings.Contains(got.Note, "no longer holds") {
		t.Errorf("the verdict does not say the old confirmation expired: %q", got.Note)
	}
}

func TestCVETableMatch(t *testing.T) {
	tbl := &CVETable{Entries: []CVERange{
		{Product: "nginx", Range: "<1.25.3", ID: "a", Source: "s"},
		{Product: "OpenSSH", Range: ">=7.0 <9.8", ID: "b", Source: "s"},
		{Product: "exact", Range: "1.2.3", ID: "c", Source: "s"},
	}}
	cases := []struct {
		product, version string
		want             bool
	}{
		{"nginx", "1.24.0", true},
		{"NGINX", "1.24.0", true},
		{"nginx", "1.25.3", false},
		{"nginx", "1.26.0", false},
		{"OpenSSH", "9.6", true},
		{"OpenSSH", "6.6", false},
		{"OpenSSH", "9.8", false},
		{"exact", "1.2.3", true},
		{"exact", "1.2.4", false},
		{"nginx", "not-a-version", false},
		{"unknown", "1.0.0", false},
	}
	for _, c := range cases {
		if _, got := tbl.Match(c.product, c.version); got != c.want {
			t.Errorf("Match(%q,%q) = %v, want %v", c.product, c.version, got, c.want)
		}
	}
}

func TestLoadCVETableMissingFileIsEmptyNotAnError(t *testing.T) {
	tbl, err := LoadCVETable(t.TempDir() + "/nope.json")
	if err != nil {
		t.Fatalf("a missing table is not an error: %v", err)
	}
	if len(tbl.Entries) != 0 {
		t.Fatalf("a missing table produced %d entries", len(tbl.Entries))
	}
}

// A finding whose evidence names a different host from the one it is about is
// not replayed, even when both hosts are in scope: the mismatch means the
// evidence does not belong to this finding.
func TestVerifyRefusesEvidenceOnAnotherHost(t *testing.T) {
	_, g := fixtureServer(t)
	v := &Verifier{Get: g, InScope: allowed}
	f := Finding{ID: "F-9", Title: "index of admin", Target: "10.0.0.5",
		Detail: "http://evil.example/admin/ EINO-MARKER", Severity: "low", Confidence: ConfidenceObserved,
		Tags: []string{"marker:EINO-MARKER"}}
	_, err := v.Verify(context.Background(), f)
	if err == nil {
		t.Fatal("evidence pointing at another host was replayed")
	}
	if !strings.Contains(err.Error(), "evil.example") {
		t.Errorf("the refusal does not name the host it refused: %v", err)
	}
	if n := atomic.LoadInt32(&g.calls); n != 0 {
		t.Fatalf("%d request(s) went out for a mismatched finding", n)
	}
}

func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"http://10.0.0.5:8080/admin/": "10.0.0.5",
		"https://Example.COM/x?y=1":   "Example.COM",
		"10.0.0.5:22":                 "10.0.0.5",
		"10.0.0.5":                    "10.0.0.5",
		"scanme.nmap.org":             "scanme.nmap.org",
	}
	for in, want := range cases {
		if got := hostOf(in); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

// A URL is not a product and a host:port is not a version. Before this rule the
// parser read "http" and "10.0.0.5:8080" out of a URL, and a table entry for
// "http" would have matched a finding that never mentioned a version.
func TestVersionPathIgnoresAddresses(t *testing.T) {
	v := &Verifier{InScope: allowed, CVEs: &CVETable{Entries: []CVERange{
		{Product: "http", Range: ">=1.0", ID: "x", Source: "s"},
	}}}
	f := Finding{ID: "F-10", Title: "hit", Target: "10.0.0.5",
		Detail: "http://10.0.0.5:8080/admin/ answered", Severity: "low", Confidence: ConfidenceObserved}
	got, err := v.Verify(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if got.Paths[1].Agrees {
		t.Fatalf("an address was read as a product and version: %q", got.Paths[1].Detail)
	}
	if !strings.Contains(got.Paths[1].Detail, "no product and version") {
		t.Errorf("the version path did not say it found nothing: %q", got.Paths[1].Detail)
	}
}

func TestLooksLikeVersionRejectsAddresses(t *testing.T) {
	no := []string{"10.0.0.5", "10.0.0.5:8080", "http", "a.b", "1.2.3.4"}
	// 999.1.1.1 is not a valid address, so it stays a candidate version: the
	// rule is "four numeric parts each 255 or less", not "four numbers".
	for _, s := range no {
		if looksLikeVersion(s) {
			t.Errorf("looksLikeVersion(%q) = true", s)
		}
	}
	yes := []string{"1.24.0", "9.6", "2.4.49", "1.25"}
	for _, s := range yes {
		if !looksLikeVersion(s) {
			t.Errorf("looksLikeVersion(%q) = false", s)
		}
	}
}
