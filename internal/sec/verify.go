package sec

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// Phase 3: verification. A scanner reports candidates; this decides how much of
// one is actually true. It never exploits anything: the only request it makes is
// a GET, once per finding, and the only other evidence it weighs is what the
// scanners already recorded.

// Path is one independent way of confirming a finding. Two agreeing paths make
// it confirmed; one strong path makes it likely; nothing makes it unverified.
type Path struct {
	Name   string `json:"name"`
	Agrees bool   `json:"agrees"`
	Detail string `json:"detail"`
}

// Verdict is the result for one finding.
type Verdict struct {
	FindingID  string `json:"finding_id"`
	Confidence string `json:"confidence"`
	Paths      []Path `json:"paths"`
	// Note is one sentence a person can read without the paths.
	Note string `json:"note"`
}

// Verifier holds what verification needs: a way to make one request, and a way
// to decide a URL is in scope. Both are injected so the rules can be tested
// without a network and without a scope file.
type Verifier struct {
	Get Getter
	// InScope returns nil when the URL's host is inside the engagement. A
	// verifier with no scope check refuses everything: verification must not
	// become a way around the guard.
	InScope func(url string) error
	// CVEs is the vulnerable version table. A missing entry means no version
	// evidence, which is not the same as "not vulnerable".
	CVEs *CVETable
}

// Verify weighs the evidence for one finding and returns its verdict. It makes
// at most one request, and only when the finding names a URL to replay.
func (v *Verifier) Verify(ctx context.Context, f Finding) (Verdict, error) {
	out := Verdict{FindingID: f.ID}
	if v.InScope == nil {
		return out, fmt.Errorf("verify: no scope check; refusing to touch a host without one")
	}

	var paths []Path

	// Path 1: replay. The scanner said the thing was at this URL; ask once more
	// and see whether the same thing is still there.
	url := replayURL(f)
	if url != "" {
		// The evidence must point at the host the finding claims. A finding whose
		// evidence names somewhere else is either a mis-parse or an attempt to
		// make the verifier touch a host the finding never mentions.
		if err := sameHost(f, url); err != nil {
			return out, fmt.Errorf("verify %s: %w", f.ID, err)
		}
		if err := v.InScope(url); err != nil {
			return out, fmt.Errorf("verify %s: %w", f.ID, err)
		}
		p := v.replay(ctx, f, url)
		paths = append(paths, p)
	} else {
		paths = append(paths, Path{Name: "replay", Detail: "no url to replay; the finding came from a port or service line"})
	}

	// Path 2: version. A banner or a tech fingerprint is evidence only when it
	// falls inside a range the operator's table says is vulnerable.
	paths = append(paths, v.versionPath(f))

	out.Paths = paths
	out.Confidence, out.Note = confidence(paths, f)
	return out, nil
}

// sameHost refuses a finding whose evidence URL names a different host from the
// finding's own target. The scope guard would catch an out-of-scope host, but a
// finding that points somewhere else is wrong on its face and must not be
// replayed even when both hosts are in scope.
func sameHost(f Finding, url string) error {
	want := hostOf(f.Target)
	got := hostOf(url)
	if want == "" || got == "" {
		return fmt.Errorf("cannot compare the evidence host with the finding target (%q vs %q)", f.Target, url)
	}
	if !strings.EqualFold(want, got) {
		return fmt.Errorf("the evidence names %s but the finding is about %s; not replaying it", got, want)
	}
	return nil
}

// hostOf pulls the host out of a bare host, host:port or URL, without its port.
func hostOf(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

// replayURL is the handle for a second look. It comes from the finding's own
// evidence, never from anything the model typed.
func replayURL(f Finding) string {
	for _, s := range []string{f.Target, f.Detail, f.Title} {
		if i := strings.Index(s, "http://"); i >= 0 {
			return firstField(s[i:])
		}
		if i := strings.Index(s, "https://"); i >= 0 {
			return firstField(s[i:])
		}
	}
	return ""
}

func firstField(s string) string {
	if i := strings.IndexAny(s, " \t\n\"')"); i >= 0 {
		return s[:i]
	}
	return s
}

// replay asks the URL once and compares the answer with what the scanner saw.
func (v *Verifier) replay(ctx context.Context, f Finding, url string) Path {
	p := Path{Name: "replay"}
	if v.Get == nil {
		p.Detail = "no client, so nothing was replayed"
		return p
	}
	res, err := v.Get.Get(ctx, url)
	if err != nil {
		p.Detail = "the replay failed: " + err.Error()
		return p
	}
	if res.Method != "GET" {
		p.Detail = "refused: the client sent " + res.Method + " instead of GET"
		return p
	}
	// A 404 or a 5xx where the scanner reported a hit means the thing was not
	// there when it was asked again: the finding is not stable.
	if res.Status >= 400 {
		p.Detail = fmt.Sprintf("the replay answered %d; the scanner reported %s", res.Status, scannerStatus(f))
		return p
	}
	marker := markerOf(f)
	if marker != "" && !strings.Contains(res.Body, marker) {
		p.Detail = "the marker the scanner matched is gone from the page"
		return p
	}
	p.Agrees = true
	if marker != "" {
		p.Detail = fmt.Sprintf("answered %d with the same marker, %d bytes", res.Status, res.Length)
	} else {
		p.Detail = fmt.Sprintf("answered %d, %d bytes", res.Status, res.Length)
	}
	return p
}

// scannerStatus is the status the scanner recorded, for the comparison line.
func scannerStatus(f Finding) string {
	for _, t := range f.Tags {
		if strings.HasPrefix(t, "status:") {
			return strings.TrimPrefix(t, "status:")
		}
	}
	return "a hit"
}

// markerOf is the string the scanner matched, recorded on the finding as
// "marker:<text>". Without one there is nothing to look for.
func markerOf(f Finding) string {
	for _, t := range f.Tags {
		if strings.HasPrefix(t, "marker:") {
			return strings.TrimPrefix(t, "marker:")
		}
	}
	return ""
}

// versionPath matches a product and version the scanners saw against the
// operator's vulnerable range table.
func (v *Verifier) versionPath(f Finding) Path {
	p := Path{Name: "version"}
	product, version := productVersion(f)
	if product == "" || version == "" {
		p.Detail = "no product and version in the evidence"
		return p
	}
	if v.CVEs == nil || len(v.CVEs.Entries) == 0 {
		p.Detail = fmt.Sprintf("%s %s, but the version table is empty", product, version)
		return p
	}
	hit, ok := v.CVEs.Match(product, version)
	if !ok {
		p.Detail = fmt.Sprintf("%s %s is not inside a range in the table", product, version)
		return p
	}
	p.Agrees = true
	p.Detail = fmt.Sprintf("%s %s is inside %s", product, version, hit.Range)
	return p
}

// productVersion reads "product/version" or "product version" out of the
// evidence the scanners recorded.
func productVersion(f Finding) (string, string) {
	for _, s := range []string{f.Detail, f.Title, f.Evidence.Raw} {
		fields := strings.FieldsFunc(s, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\n' || r == '/' || r == '(' || r == ')' || r == '"' || r == ','
		})
		for i := 0; i < len(fields)-1; i++ {
			if schemeWords[strings.ToLower(fields[i])] {
				continue
			}
			if looksLikeVersion(fields[i+1]) {
				return fields[i], fields[i+1]
			}
		}
	}
	return "", ""
}

func looksLikeVersion(s string) bool {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return false
	}
	// An address is not a version. Without this, "http://10.0.0.5:8080/" parsed
	// as the product "http" with the version "10.0.0.5:8080", and a table entry
	// for "http" would have matched a URL.
	if strings.Contains(s, ":") || isIPv4(s) {
		return false
	}
	dots := strings.Count(s, ".")
	return dots >= 1 && dots <= 3
}

// isIPv4 reports whether every dot-separated part is a number in 0..255 and
// there are exactly four of them.
func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		n := 0
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
			n = n*10 + int(p[i]-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

// schemeWords are tokens that look like a product to the parser when they are
// really the start of a URL.
var schemeWords = map[string]bool{"http": true, "https": true, "ftp": true, "ws": true, "wss": true}

// confidence is the rule the plan fixes: two agreeing independent paths make a
// finding confirmed, one makes it likely, none leaves it unverified.
func confidence(paths []Path, f Finding) (string, string) {
	var agree []string
	for _, p := range paths {
		if p.Agrees {
			agree = append(agree, p.Name)
		}
	}
	switch {
	case len(agree) >= 2:
		return ConfidenceConfirmed, fmt.Sprintf("confirmed by two independent paths (%s)", strings.Join(agree, " + "))
	case len(agree) == 1:
		return ConfidenceLikely, fmt.Sprintf("one path agrees (%s); a second would confirm it", agree[0])
	}
	if f.Confidence == ConfidenceConfirmed {
		// It was confirmed before and the evidence no longer holds. Saying so is
		// the point: a stale confirmation is the worst thing to keep.
		return ConfidenceUnverified, "was confirmed earlier and the evidence no longer holds"
	}
	return ConfidenceUnverified, "the scanner's own output is all there is; nothing confirmed it"
}
