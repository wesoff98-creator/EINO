package sec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests read output that the real tools actually produced, captured from
// one run against a local VAmPI instance (nmap 7.95, httpx 1.13.1, ffuf
// 2.1.0-dev, nuclei 3.1.10). A parser tested only against a hand-written string
// tests the string, not the tool: every field name here is the one the binary
// really printed.

func testdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return string(b)
}

// nmap says more about a service than its name. The version, the extra info and
// the CPE are what turn "port 5000 is open" into "Werkzeug 2.2.3 on Python
// 3.10.12 is open", and only the second sentence tells a tester what to do next.
func TestParseNmapFixtureKeepsTheServiceDetail(t *testing.T) {
	obs, err := ParseNmapXML(testdata(t, "nmap-vampi.xml"))
	if err != nil {
		t.Fatalf("parsing the captured nmap XML: %v", err)
	}
	if len(obs) != 1 {
		t.Fatalf("the fixture has one open port, the parser found %d", len(obs))
	}
	o := obs[0]
	if o.Port != 5000 || o.Proto != "tcp" || o.State != "open" {
		t.Fatalf("the port is wrong: %+v", o)
	}
	if o.Service != "http" {
		t.Fatalf("the service name was lost: %q", o.Service)
	}
	if !strings.Contains(o.Product, "Werkzeug") || !strings.Contains(o.Product, "2.2.3") {
		t.Fatalf("the product and version were lost: %q", o.Product)
	}
	if !strings.Contains(o.ExtraInfo, "Python 3.10.12") {
		t.Fatalf("the extra info was lost: %q", o.ExtraInfo)
	}
	if len(o.CPE) == 0 {
		t.Fatalf("the CPE list was lost; a retest cannot match the service without it")
	}
	title := o.Title_()
	for _, want := range []string{"5000/tcp open (http)", "Werkzeug", "Python 3.10.12"} {
		if !strings.Contains(title, want) {
			t.Fatalf("the title does not say %q: %q", want, title)
		}
	}
	// The raw line is the evidence a report quotes, so it must carry the same
	// detail the finding does.
	for _, want := range []string{"portid=\"5000\"", "extrainfo=\"Python 3.10.12\"", "cpe="} {
		if !strings.Contains(o.Raw, want) {
			t.Fatalf("the raw evidence line is missing %q: %s", want, o.Raw)
		}
	}
}

// httpx says where a URL sits and what it answered with. An endpoint with no
// content type is a different thing to test than one that answers JSON.
func TestParseHttpxFixtureKeepsTheEndpointDetail(t *testing.T) {
	obs, err := ParseHttpxJSONL(testdata(t, "httpx-vampi.jsonl"))
	if err != nil {
		t.Fatalf("parsing the captured httpx output: %v", err)
	}
	if len(obs) != 1 {
		t.Fatalf("the fixture has one URL, the parser found %d", len(obs))
	}
	o := obs[0]
	if o.URL != "http://127.0.0.1:5000" || o.Status != 200 {
		t.Fatalf("the endpoint is wrong: %+v", o)
	}
	if o.Scheme != "http" || o.Path != "/" {
		t.Fatalf("the scheme or path was lost: %q %q", o.Scheme, o.Path)
	}
	if o.ContentType != "application/json" || o.ContentLength != 271 {
		t.Fatalf("the content type or length was lost: %q %d", o.ContentType, o.ContentLength)
	}
	if o.Server == "" || !strings.Contains(o.Server, "Werkzeug") {
		t.Fatalf("the server header was lost: %q", o.Server)
	}
	if len(o.Tech) == 0 {
		t.Fatalf("the detected technologies were lost")
	}
	if !strings.Contains(o.Title_(), "application/json") {
		t.Fatalf("the title does not say what the endpoint answers with: %q", o.Title_())
	}
}

// ffuf base64-encodes the input value in its JSON output. A parser that keeps
// the raw value stores "Y29uc29sZQ==" instead of "console" and every path in the
// report is unreadable.
func TestParseFfufFixtureDecodesTheWordThatFoundThePath(t *testing.T) {
	hits, err := ParseFfufJSONL(testdata(t, "ffuf-vampi.jsonl"))
	if err != nil {
		t.Fatalf("parsing the captured ffuf output: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("the fixture has one hit, the parser found %d", len(hits))
	}
	h := hits[0]
	if h.word() != "console" {
		t.Fatalf("the word that found the path is %q, want console (it was left base64-encoded)", h.word())
	}
	if !strings.HasSuffix(h.URL, "/console") || h.Status != 200 {
		t.Fatalf("the hit is wrong: %+v", h)
	}
}

// nuclei reports the template, the matched URL and the request that matched.
// The last one is what makes the hit checkable by hand.
func TestParseNucleiFixtureKeepsTemplateAndMatch(t *testing.T) {
	hits, err := ParseNucleiJSONL(testdata(t, "nuclei-vampi.jsonl"))
	if err != nil {
		t.Fatalf("parsing the captured nuclei output: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("the fixture has two hits, the parser found %d", len(hits))
	}
	ids := map[string]bool{}
	for _, h := range hits {
		ids[h.TemplateID] = true
		if h.MatchedAt == "" {
			t.Fatalf("a hit does not say where it matched: %+v", h)
		}
		if h.SeverityWord() == "" {
			t.Fatalf("a hit has no severity: %+v", h)
		}
	}
	if !ids["tech-detect"] || !ids["werkzeug-debugger-detect"] {
		t.Fatalf("the template ids were lost: %v", ids)
	}
}
