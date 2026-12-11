package sec

import (
	"context"
	"strings"
	"testing"
)

// A chain is only a chain if each step's output is the next step's input. This
// test drives that handoff over the captured output of the four real tools, with
// no network: nmap says which port answers, that decides what httpx is pointed
// at, httpx's URL decides where the brute force starts, and the brute force's
// hit plus the crawl decide what discovery reads. A step that stops feeding the
// next one leaves a gap here rather than in front of a client.
func TestTheReconChainCarriesEachStepIntoTheNextOnTheCapturedOutput(t *testing.T) {
	// 1. nmap: an open port with a named service.
	ports, err := ParseNmapXML(testdata(t, "nmap-vampi.xml"))
	if err != nil {
		t.Fatalf("nmap: %v", err)
	}
	if len(ports) != 1 || ports[0].Port != 5000 {
		t.Fatalf("the port scan fixture should yield port 5000: %+v", ports)
	}

	// 2. the port decides what httpx is pointed at, with no hand-typed URL.
	known := []Finding{{Target: "127.0.0.1", Port: ports[0].Port, Service: ports[0].Service}}
	targets, err := HTTPProbeTargets("127.0.0.1", known)
	if err != nil {
		t.Fatalf("turning the scan into probe targets: %v", err)
	}
	if len(targets) != 1 || targets[0].URL != "http://127.0.0.1:5000" {
		t.Fatalf("the scan did not become a probe target: %+v", targets)
	}

	// 3. httpx: the endpoint that answered.
	endpoints, err := ParseHttpxJSONL(testdata(t, "httpx-vampi.jsonl"))
	if err != nil {
		t.Fatalf("httpx: %v", err)
	}
	if len(endpoints) != 1 || endpoints[0].Status != 200 {
		t.Fatalf("the probe fixture should yield one endpoint: %+v", endpoints)
	}
	if endpoints[0].URL != targets[0].URL {
		t.Fatalf("the probed URL (%s) is not the URL the scan produced (%s)", endpoints[0].URL, targets[0].URL)
	}

	// 4. the endpoint decides where the brute force starts.
	base, err := FfufBase(endpoints[0].URL + "/FUZZ")
	if err != nil {
		t.Fatalf("turning the endpoint into a brute force target: %v", err)
	}
	if base != endpoints[0].URL {
		t.Fatalf("the brute force base (%s) is not the endpoint (%s)", base, endpoints[0].URL)
	}

	// 5. the brute force names a path that the templates then confirm.
	hits, err := ParseFfufJSONL(testdata(t, "ffuf-vampi.jsonl"))
	if err != nil {
		t.Fatalf("ffuf: %v", err)
	}
	if len(hits) != 1 || hits[0].URL != base+"/console" {
		t.Fatalf("the brute force fixture should yield %s/console: %+v", base, hits)
	}
	templates, err := ParseNucleiJSONL(testdata(t, "nuclei-vampi.jsonl"))
	if err != nil {
		t.Fatalf("nuclei: %v", err)
	}
	confirmed := false
	for _, h := range templates {
		if strings.HasSuffix(h.MatchedAt, "/console") {
			confirmed = true
		}
	}
	if !confirmed {
		t.Fatalf("no template hit covers the path the brute force found: %+v", templates)
	}

	// 6. the crawled page decides what discovery reads, and discovery decides
	// what a proof can inject into. This part needs a page, so it uses a stub
	// getter rather than a network: the point is the handoff, not the socket.
	page := `<html><body><form action="/search"><input name="q"></form></body></html>`
	got := stubGetter{body: page, status: 200}
	disc, err := Discover(context.Background(), got, base+"/search")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	names := ParamNames(disc.Params)
	if len(names) != 1 || names[0] != "q" {
		t.Fatalf("discovery did not hand a parameter to the proof step: %v", disc.Params)
	}
}

type stubGetter struct {
	body   string
	status int
}

func (s stubGetter) Get(ctx context.Context, url string) (HTTPResult, error) {
	return HTTPResult{URL: url, Status: s.status, Length: len(s.body), Body: s.body}, nil
}

func (s stubGetter) GetWith(ctx context.Context, url string, opts GetOptions) (HTTPResult, error) {
	return s.Get(ctx, url)
}
