package sec

import (
	"encoding/json"
	"fmt"
	"strings"
)

// NucleiHit is one template match, as nuclei's -jsonl reports it. Only the
// fields the store and the report use are decoded; the record keeps the raw
// line as evidence.
type NucleiHit struct {
	TemplateID  string `json:"template-id"`
	MatcherName string `json:"matcher-name"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	MatchedAt   string `json:"matched-at"`
	IP          string `json:"ip"`
	Timestamp   string `json:"timestamp"`
	Info        struct {
		Name           string   `json:"name"`
		Severity       string   `json:"severity"`
		Description    string   `json:"description"`
		Tags           []string `json:"tags"`
		Classification struct {
			CVEID     []string `json:"cve-id"`
			CWEID     []string `json:"cwe-id"`
			CVSSScore float64  `json:"cvss-score"`
		} `json:"classification"`
	} `json:"info"`
}

// SeverityWord is the severity as a person reads it, falling back to info when
// the template says nothing: an unnamed severity is not a critical one.
func (h NucleiHit) SeverityWord() string {
	s := strings.ToLower(strings.TrimSpace(h.Info.Severity))
	switch s {
	case "critical", "high", "medium", "low", "info":
		return s
	}
	return "info"
}

// CVE is the first CVE the template names, when it names one.
func (h NucleiHit) CVE() string {
	if len(h.Info.Classification.CVEID) > 0 {
		return h.Info.Classification.CVEID[0]
	}
	return ""
}

// ParseNucleiJSONL reads nuclei's -jsonl stream. A line that does not parse is
// counted and skipped: nuclei mixes its own diagnostics into stdout on some
// builds, and a match is only ever the line that parses as one.
func ParseNucleiJSONL(out string) ([]NucleiHit, error) {
	var hits []NucleiHit
	bad := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var h NucleiHit
		if err := json.Unmarshal([]byte(line), &h); err != nil {
			bad++
			continue
		}
		if h.TemplateID == "" {
			continue
		}
		hits = append(hits, h)
	}
	if len(hits) == 0 && bad > 0 {
		return nil, fmt.Errorf("nuclei: %d line(s) looked like JSON and none parsed", bad)
	}
	return hits, nil
}

// NucleiObservation turns one hit into the observation the store keeps. The
// template id is the identity: two runs of the same template on the same URL
// are the same fact, and the severity comes from the template, never guessed.
func NucleiObservation(h NucleiHit, target string) Observation {
	url := h.MatchedAt
	if url == "" {
		url = h.Host
	}
	title := fmt.Sprintf("%s: %s", h.TemplateID, h.Info.Name)
	if h.MatcherName != "" {
		title += " (" + h.MatcherName + ")"
	}
	detail := h.Info.Description
	if cve := h.CVE(); cve != "" {
		detail = cve + " · " + detail
	}
	return Observation{
		Kind:     "http",
		Host:     target,
		URL:      url,
		Title:    title,
		Status:   0,
		Severity: h.SeverityWord(),
		Detail:   strings.TrimSpace(detail),
		Raw:      strings.Join(h.Info.Tags, " "),
	}
}

// NucleiLine is one hit as a person reads it: severity, template, url.
func NucleiLine(h NucleiHit) string {
	url := h.MatchedAt
	if url == "" {
		url = h.Host
	}
	return fmt.Sprintf("%-8s %-28s %s", strings.ToUpper(h.SeverityWord()), h.TemplateID, url)
}
