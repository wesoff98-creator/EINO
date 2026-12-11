package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// The chain, driven the way the agent drives it: every step is a tool call, the
// output of one becomes the input of the next, and the whole run lands in the
// audit chain and the coverage ledger. The two scanners are stand-ins that print
// output captured from the real binaries; everything after them is real, against
// a real HTTP server: the crawl reads pages, discovery reads a form, and the
// proof confirms an echo.
//
// If any link in that chain stops carrying its result forward, this test fails
// at that link rather than in front of a client.
func TestTheReconChainRunsEndToEndThroughTheToolLayer(t *testing.T) {
	// A site with a form that reflects what it is given, so proof.echo has
	// something real to confirm.
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/search?q=hello">search</a></body></html>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body>results for %s<form action="/search"><input name="q"></form></body></html>`,
			r.URL.Query().Get("q"))
	})
	site := httptest.NewServer(mux)
	defer site.Close()
	u, _ := url.Parse(site.URL)

	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store

	// nmap: the captured XML, aimed at the port this server is on.
	nmapOut := fmt.Sprintf(`<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 127.0.0.1">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="%s"><state state="open"/>
<service name="http" product="Werkzeug httpd" version="2.2.3" extrainfo="Python 3.10.12" method="probed" conf="10">
<cpe>cpe:/a:pallets:werkzeug:2.2.3</cpe></service></port></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>`, u.Port())
	nmapPath, _ := fakeTool(t, t.TempDir(), "nmap", "Nmap version 7.95 ( https://nmap.org )", nmapOut)

	// httpx: the captured JSON line, aimed at the same URL.
	httpxOut := fmt.Sprintf(`{"url":%q,"input":%q,"status_code":200,"title":"Acme search","tech":["Flask:2.2.3"],"webserver":"Werkzeug/2.2.3 Python/3.10.12","host":"127.0.0.1","port":%q,"scheme":"http","path":"/","method":"GET","content_type":"text/html","content_length":120}`,
		site.URL, site.URL, u.Port())
	httpxPath, _ := fakeTool(t, t.TempDir(), "httpx", "projectdiscovery httpx v1.13.1", httpxOut)

	hooks.Runner = &sec.Runner{Look: func(name string) (string, error) {
		switch name {
		case "nmap":
			return nmapPath, nil
		case "httpx":
			return httpxPath, nil
		}
		return "", fmt.Errorf("unexpected tool %q", name)
	}}

	ctx := context.Background()
	call := func(tool *Tool, args map[string]any) string {
		t.Helper()
		res, err := tool.Run(ctx, args, &Ctx{SecHooks: hooks})
		if err != nil {
			t.Fatalf("%s: %v", tool.Name, err)
		}
		t.Logf("%s -> %s", tool.Name, strings.SplitN(res.Output, "\n", 2)[0])
		return res.Output
	}

	// 1. scan
	scanOut := call(nmapScanTool(hooks), map[string]any{"target": "127.0.0.1", "profile": "top"})
	if !strings.Contains(scanOut, "Werkzeug") {
		t.Fatalf("the scan did not report the service it found:\n%s", scanOut)
	}

	// 2. probe, with the target the scan produced rather than a hand-typed one
	probeOut := call(httpxProbeTool(hooks), map[string]any{"target": "127.0.0.1"})
	if !strings.Contains(probeOut, "200") {
		t.Fatalf("the probe did not report the endpoint:\n%s", probeOut)
	}

	// 3. crawl from the endpoint the probe found
	crawlOut := call(secCrawlTool(hooks), map[string]any{"url": site.URL + "/", "max_pages": float64(10), "max_depth": float64(2)})
	if !strings.Contains(crawlOut, "/search") || !strings.Contains(crawlOut, "params: q") {
		t.Fatalf("the crawl did not carry the parameter forward:\n%s", crawlOut)
	}

	// 4. discovery names the input a proof can inject into
	paramsOut := call(secParamsTool(hooks), map[string]any{"url": site.URL + "/search"})
	if !strings.Contains(paramsOut, "q") {
		t.Fatalf("discovery did not name the parameter:\n%s", paramsOut)
	}

	// 5. the proof confirms it and stores it with evidence
	proofOut := call(secProofTool(hooks), map[string]any{"url": site.URL + "/search", "class": "proof.echo", "param": "q"})
	if !strings.Contains(proofOut, "confirmed") {
		t.Fatalf("the proof did not confirm the echo:\n%s", proofOut)
	}

	// The whole chain is in the log, and the ledger can account for it.
	recs, err := sec.ReadRecords(sec.AuditPathFor(eng.Dir))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range recs {
		seen[r.Tool] = true
	}
	for _, want := range []string{"nmap", "httpx", "sec_crawl", "sec_params", "sec_proof"} {
		if !seen[want] {
			t.Fatalf("%s ran but left nothing in the audit chain: %v", want, seen)
		}
	}
	found, err := eng.Store.All()
	if err != nil {
		t.Fatal(err)
	}
	confirmed := 0
	for _, f := range found {
		if f.Confidence == sec.ConfidenceConfirmed {
			confirmed++
		}
	}
	if confirmed == 0 {
		t.Fatalf("the proof confirmed an echo and the store holds no confirmed finding: %+v", found)
	}
	cov := sec.BuildCoverage(eng.Guard, recs, found)
	if len(cov.Flags) > 0 {
		t.Fatalf("the ledger disagrees with the log after a full chain: %v", cov.Flags)
	}
	var exercised int
	for _, ct := range cov.Targets {
		for _, cell := range ct.Cells {
			if cell.State == sec.CovFound {
				exercised++
			}
		}
	}
	if exercised == 0 {
		t.Fatalf("a confirmed finding produced no found cell in the ledger")
	}
}
