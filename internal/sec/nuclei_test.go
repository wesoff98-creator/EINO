package sec

import (
	"strings"
	"testing"
)

// The parser reads nuclei's JSONL and skips its diagnostics: a banner is not a
// hit, and a hit is not lost because a banner came first.
func TestParseNucleiJSONL(t *testing.T) {
	out := strings.Join([]string{
		"[INF] nuclei engine started",
		`{"template-id":"CVE-2021-44228","matcher-name":"log4j","type":"http","host":"http://127.0.0.1:8080","matched-at":"http://127.0.0.1:8080/","info":{"name":"Apache Log4j RCE","severity":"critical","description":"JNDI lookup in a header","tags":["cve","rce","log4j"],"classification":{"cve-id":["CVE-2021-44228"],"cwe-id":["CWE-502"],"cvss-score":10}}}`,
		`{"template-id":"tech-detect","type":"http","host":"http://127.0.0.1:8080","matched-at":"http://127.0.0.1:8080/","info":{"name":"Technology Detection","severity":"info","tags":["tech"]}}`,
	}, "\n")
	hits, err := ParseNucleiJSONL(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("got %d hits, want 2: %+v", len(hits), hits)
	}
	if hits[0].TemplateID != "CVE-2021-44228" || hits[0].SeverityWord() != "critical" || hits[0].CVE() != "CVE-2021-44228" {
		t.Fatalf("the first hit parsed wrong: %+v", hits[0])
	}
	if hits[1].SeverityWord() != "info" || hits[1].CVE() != "" {
		t.Fatalf("the second hit parsed wrong: %+v", hits[1])
	}
}

// A severity the template did not set is info, never critical: the store must
// not be able to invent a high finding out of a missing field.
func TestNucleiSeverityDefaultsToInfo(t *testing.T) {
	var h NucleiHit
	h.Info.Severity = ""
	if got := h.SeverityWord(); got != "info" {
		t.Fatalf("an empty severity became %q", got)
	}
	h.Info.Severity = "HIGH"
	if got := h.SeverityWord(); got != "high" {
		t.Fatalf("HIGH became %q", got)
	}
}

// Garbage is an error, not an empty result.
func TestParseNucleiJSONLGarbageIsAnError(t *testing.T) {
	if _, err := ParseNucleiJSONL("{\nnot json\n"); err == nil {
		t.Fatal("garbage parsed as an empty result")
	}
}

// The observation keeps the template id and the severity the template declared,
// and the URL the match happened on.
func TestNucleiObservation(t *testing.T) {
	h := NucleiHit{TemplateID: "CVE-2021-44228", MatchedAt: "http://127.0.0.1:8080/", Info: struct {
		Name           string   `json:"name"`
		Severity       string   `json:"severity"`
		Description    string   `json:"description"`
		Tags           []string `json:"tags"`
		Classification struct {
			CVEID     []string `json:"cve-id"`
			CWEID     []string `json:"cwe-id"`
			CVSSScore float64  `json:"cvss-score"`
		} `json:"classification"`
	}{Name: "Apache Log4j RCE", Severity: "critical", Description: "JNDI lookup"}}
	o := NucleiObservation(h, "127.0.0.1")
	if !strings.Contains(o.Title, "CVE-2021-44228") || !strings.Contains(o.Title, "Apache Log4j RCE") {
		t.Fatalf("the title does not name the template and the finding: %q", o.Title)
	}
	if o.Severity != "critical" {
		t.Fatalf("the severity was dropped: %q", o.Severity)
	}
	if o.URL != "http://127.0.0.1:8080/" {
		t.Fatalf("the url was dropped: %q", o.URL)
	}
}
