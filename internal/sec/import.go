package sec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ImportedRule is one line of a program's rules, kept with where it came from
// and when. A scope built from a bounty program has to carry the terms it was
// built from, or nobody can check it later.
type ImportedRule struct {
	Text       string `json:"text"`
	Source     string `json:"source"`
	ImportedAt string `json:"imported_at"`
	Field      string `json:"field,omitempty"`
	Value      string `json:"value,omitempty"`
	// Blocking means the program's own terms rule out what EINO does. A draft
	// with a blocking rule cannot be confirmed without a person editing it.
	Blocking bool `json:"blocking,omitempty"`
}

// Draft is an imported, unconfirmed scope. It is a proposal: the guard will not
// load it, because Confirmed is false.
type Draft struct {
	Scope         Scope          `json:"scope"`
	Source        string         `json:"source"`
	SourceKind    string         `json:"source_kind"`
	ImportedAt    string         `json:"imported_at"`
	Rules         []ImportedRule `json:"rules,omitempty"`
	Uninterpreted []string       `json:"uninterpreted,omitempty"`
	Excluded      []string       `json:"excluded,omitempty"`
}

var (
	reScript   = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	reStyle    = regexp.MustCompile(`(?is)<style[^>]*>.*?</style>`)
	reBr       = regexp.MustCompile(`(?i)<\s*(br|/p|/div|/li|/tr|/h[1-6]|/td|/th)\s*/?\s*>`)
	reAnyTag   = regexp.MustCompile(`(?s)<[^>]*>`)
	reSpaces   = regexp.MustCompile(`[ \t\x{00a0}]+`)
	reAsset    = regexp.MustCompile(`(?i)(\*\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+|[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+|\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b)`)
	reOutScope = regexp.MustCompile(`(?i)(out[\s\-]*of[\s\-]*scope|not[\s\-]+in[\s\-]*scope|excluded|do not test|no testing)`)
	reInScope  = regexp.MustCompile(`(?i)(in[\s\-]*scope|scope of work|targets?|assets?|domains?|applications?)`)
	reRateS    = regexp.MustCompile(`(?i)(\d{1,4})\s*(?:requests?|reqs?|http requests?)\s*(?:per|/|a)\s*(second|sec|s)\b`)
	reRateM    = regexp.MustCompile(`(?i)(\d{1,5})\s*(?:requests?|reqs?|http requests?)\s*(?:per|/|a)\s*(minute|min|m)\b`)
	reAutoBan  = regexp.MustCompile(`(?i)(no|not|prohibit\w*|forbid\w*|disallow\w*|without)\b[^.\n]{0,80}\b(automated|automatic|scanner|scanning|scripted|brute[\s\-]*forc\w*)\b`)
	reAutoBan2 = regexp.MustCompile(`(?i)(automated|automatic)\s+(scanning|scanners?|tools?|testing)\b[^.\n]{0,60}\b(not\s+(permitted|allowed|welcome)|prohibit\w*|forbid\w*|disallow\w*|banned|forbidden|unwelcome)`)
	reDoS      = regexp.MustCompile(`(?i)(denial[\s\-]*of[\s\-]*service|\bdos\b|stress test|load test)`)
	reSocEng   = regexp.MustCompile(`(?i)(social engineering|phishing|pretexting)`)
	reRealData = regexp.MustCompile(`(?i)(real user data|personal data|\bpii\b|customer data|production data)`)
)

var nonDomainSuffix = map[string]bool{
	"js": true, "css": true, "png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true,
	"ico": true, "woff": true, "woff2": true, "ttf": true, "html": true, "htm": true, "json": true,
	"xml": true, "txt": true, "pdf": true, "zip": true, "gz": true, "tar": true, "mp4": true,
	"mp3": true, "webp": true, "map": true, "md": true, "yaml": true, "yml": true, "go": true,
	"py": true, "rb": true, "java": true, "cs": true, "sh": true, "exe": true, "dll": true,
	"so": true, "dylib": true, "min": true, "bak": true, "log": true, "conf": true, "ini": true,
	"toml": true, "lock": true, "sum": true, "mod": true, "ts": true, "tsx": true, "jsx": true,
	"vue": true, "scss": true, "less": true, "sass": true, "csv": true, "xlsx": true, "docx": true,
	"pptx": true, "doc": true, "xls": true, "ppt": true, "eml": true, "msg": true, "sql": true,
	"php": true, "asp": true, "aspx": true, "jsp": true, "cgi": true, "pl": true, "wasm": true,
	"apk": true, "dmg": true, "deb": true, "rpm": true, "iso": true, "img": true, "bin": true,
}

var platformDomains = []string{
	"hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "synack.com",
	"openbugbounty.org", "huntr.dev", "bugbounty.jp", "cobalt.io", "zerocopter.com",
	"hackenproof.com", "immunefi.com", "federacy.com", "topcoder.com",
}

// ImportFromText reads a program page that has already been fetched. It never
// guesses: anything it cannot read cleanly goes to Uninterpreted or Excluded
// instead of into the target list.
func ImportFromText(raw, source, sourceKind string, now time.Time) *Draft {
	text := htmlToText(raw)
	d := &Draft{
		Source:     source,
		SourceKind: sourceKind,
		ImportedAt: now.UTC().Format(time.RFC3339),
	}
	seen := map[string]bool{}
	excludedSeen := map[string]bool{}
	state := "unknown"
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if reOutScope.MatchString(line) {
			state = "excluded"
		} else if reInScope.MatchString(line) && !reOutScope.MatchString(line) {
			state = "included"
		}
		for _, tok := range reAsset.FindAllString(line, 40) {
			a := normalizeAsset(tok)
			if a == "" || platformDomain(a) {
				continue
			}
			if state == "excluded" {
				if !excludedSeen[a] {
					excludedSeen[a] = true
					d.Excluded = append(d.Excluded, a)
				}
				continue
			}
			if strings.Contains(strings.ToLower(line), "subdomain") && !strings.HasPrefix(a, "*.") && !strings.Contains(a, "/") {
				if !seen["amb:"+a] {
					seen["amb:"+a] = true
					d.Scope.Ambiguous = append(d.Scope.Ambiguous, a+" (the page mentions subdomains; write *. "+a+" if that is what it means)")
				}
				continue
			}
			if !seen[a] {
				seen[a] = true
				d.Scope.Targets = append(d.Scope.Targets, a)
			}
		}
	}
	sort.Strings(d.Scope.Targets)
	sort.Strings(d.Excluded)
	// Excluded assets that also appear as targets win the exclusion.
	if len(d.Excluded) > 0 {
		var keep []string
		for _, t := range d.Scope.Targets {
			if excludedSeen[t] {
				continue
			}
			keep = append(keep, t)
		}
		d.Scope.Targets = keep
	}
	d.Rules = extractRules(text, source, d.ImportedAt)
	for _, r := range d.Rules {
		switch r.Field {
		case "max_rate":
			if d.Scope.MaxRate == 0 {
				fmt.Sscanf(r.Value, "%d", &d.Scope.MaxRate)
			}
		case "blocking":
			// Left for the human: the scope cannot be confirmed as imported.
		}
	}
	if len(d.Scope.Targets) == 0 {
		d.Uninterpreted = append(d.Uninterpreted, "no in-scope assets could be read; the page may be rendered by script or use a table format this importer does not read")
	}
	d.Scope.Engagement = engagementFromSource(source)
	d.Scope.Techniques = append([]string{}, Techniques...)
	d.Scope.StartsAt = now.Format("2006-01-02")
	d.Scope.EndsAt = now.AddDate(0, 1, 0).Format("2006-01-02")
	d.Scope.AuthorizedBy = ""
	d.Scope.Confirmed = false
	d.Scope.Notes = "imported from " + source + "; window and techniques are a starting point and must be reviewed"
	return d
}

func engagementFromSource(source string) string {
	s := source
	if i := strings.LastIndex(s, "/"); i >= 0 && i+1 < len(s) {
		s = s[i+1:]
	}
	s = strings.TrimSuffix(s, ".html")
	s = strings.TrimSuffix(s, ".htm")
	if s == "" {
		s = "imported"
	}
	return "import: " + s
}

// normalizeAsset rejects file names, version strings and anything that is not
// plausibly a host or network.
func normalizeAsset(tok string) string {
	a := strings.ToLower(strings.TrimSpace(tok))
	a = strings.Trim(a, ".,;:()[]<>\"'`_ ")
	a = strings.TrimSuffix(a, "*")
	a = strings.TrimSuffix(a, ".")
	if a == "" || len(a) > 253 {
		return ""
	}
	if strings.Contains(a, "/") && !strings.Contains(a, ".") {
		return ""
	}
	host := a
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	labels := strings.Split(strings.TrimPrefix(host, "*."), ".")
	if len(labels) < 2 {
		return ""
	}
	tld := labels[len(labels)-1]
	if nonDomainSuffix[tld] {
		return ""
	}
	if len(tld) < 2 || len(tld) > 24 {
		return ""
	}
	allDigits := true
	for _, l := range labels {
		if l == "" {
			return ""
		}
		for _, r := range l {
			if r < '0' || r > '9' {
				allDigits = false
			}
		}
	}
	if allDigits && !strings.Contains(a, "/") {
		return "" // a version number like 1.2.3
	}
	return a
}

func platformDomain(a string) bool {
	h := strings.TrimPrefix(a, "*.")
	for _, p := range platformDomains {
		if h == p || strings.HasSuffix(h, "."+p) {
			return true
		}
	}
	return false
}

// extractRules finds the parts of the terms that change what the tool may do.
// Each rule keeps the sentence it came from so a person can check it.
func extractRules(text, source, at string) []ImportedRule {
	var out []ImportedRule
	add := func(r ImportedRule) {
		r.Source = source
		r.ImportedAt = at
		if len(r.Text) > 240 {
			r.Text = r.Text[:240] + "…"
		}
		out = append(out, r)
	}
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || len(l) > 600 {
			continue
		}
		if m := reRateS.FindStringSubmatch(l); m != nil {
			add(ImportedRule{Text: l, Field: "max_rate", Value: m[1]})
			continue
		}
		if m := reRateM.FindStringSubmatch(l); m != nil {
			n := 0
			fmt.Sscanf(m[1], "%d", &n)
			if n > 0 {
				if n/60 < 1 {
					n = 60
				}
				add(ImportedRule{Text: l, Field: "max_rate", Value: fmt.Sprint(n / 60)})
			}
			continue
		}
		if reAutoBan.MatchString(l) || reAutoBan2.MatchString(l) {
			add(ImportedRule{Text: l, Field: "blocking", Value: "automated scanning is prohibited by the program terms", Blocking: true})
			continue
		}
		if reDoS.MatchString(l) {
			add(ImportedRule{Text: l, Field: "note", Value: "denial of service is out of bounds; EINO has no DoS tool"})
			continue
		}
		if reSocEng.MatchString(l) {
			add(ImportedRule{Text: l, Field: "note", Value: "social engineering is out of bounds; EINO has no such tool"})
			continue
		}
		if reRealData.MatchString(l) {
			add(ImportedRule{Text: l, Field: "note", Value: "real user data must not be accessed or stored; evidence capture is redacted"})
		}
	}
	return out
}

// htmlToText turns a fetched page into lines. Tables and lists become one line
// per cell or item, which is what the asset and rule readers expect.
func htmlToText(raw string) string {
	s := reScript.ReplaceAllString(raw, " ")
	s = reStyle.ReplaceAllString(s, " ")
	s = reBr.ReplaceAllString(s, "\n")
	s = reAnyTag.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\r", "")
	s = reSpaces.ReplaceAllString(s, " ")
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// ImportFromURL fetches a program page. It reads at most 4 MB and never follows
// a redirect off the page's own host chain more than five times.
func ImportFromURL(rawURL string, now time.Time) (*Draft, error) {
	u, err := ParseTarget(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("import needs an http(s) URL")
	}
	cl := &http.Client{
		Timeout: 25 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("stopped after 5 redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "eino-sec-import/1 (+authorized scope import)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("import: %s returned %s", rawURL, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return ImportFromText(string(b), rawURL, "url", now), nil
}

// SaveDraft writes the draft next to the scope file it will become.
func SaveDraft(dir string, d *Draft) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "scope.draft.json")
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// LoadDraft reads a saved draft.
func LoadDraft(path string) (*Draft, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var d Draft
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("draft %s: %v", path, err)
	}
	return &d, nil
}

// LoadScopeFile reads a plain scope.json (as opposed to an import draft).
func LoadScopeFile(path string) (*Scope, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sc Scope
	if err := json.Unmarshal(b, &sc); err != nil {
		return nil, fmt.Errorf("scope file %s: %v", path, err)
	}
	return &sc, nil
}

// ConfirmOpts is what a person supplies when they turn a draft into an
// engagement.
type ConfirmOpts struct {
	By       string
	Org      string
	Method   string
	SignedAt string
	DocPath  string
	Now      time.Time
	// HumanConfirmed must be set by the caller only after the person typed an
	// explicit yes to this exact scope.
	HumanConfirmed bool
}

// ConfirmDraft is the review gate. It refuses a draft with a blocking rule, it
// refuses without an authorizing person, and it will not act on an implicit
// yes.
func ConfirmDraft(dir string, d *Draft, o ConfirmOpts) (*Scope, error) {
	if !o.HumanConfirmed {
		return nil, fmt.Errorf("the scope was not confirmed by a person; nothing was written")
	}
	for _, r := range d.Rules {
		if r.Blocking {
			return nil, fmt.Errorf("the program terms rule out automated scanning: %q\nEINO's tools are automated, so this scope cannot be confirmed as imported. If the terms allow it, edit the scope file by hand and record why.", r.Text)
		}
	}
	if strings.TrimSpace(o.By) == "" {
		return nil, fmt.Errorf("say who authorized the test with --by")
	}
	sc := d.Scope
	// A confirmed engagement with no target is a scope nothing can run against:
	// every later command fails one at a time instead of the confirm saying so
	// once, so refuse it here.
	if len(sc.Targets) == 0 {
		return nil, fmt.Errorf("the draft has no targets, so there would be nothing to test; add one with --targets when the engagement is created, or edit the draft and confirm again")
	}
	// Grants are decided once, here. A confirmed engagement gets every class
	// that is not permanently refused, so no step has to ask again; a person can
	// narrow the list in the scope file afterwards.
	if len(sc.PayloadClasses) == 0 && allowsProofTechnique(sc.Techniques) {
		sc.PayloadClasses = DefaultProofClasses()
	}
	sc.Confirmed = true
	sc.ConfirmedBy = strings.TrimSpace(o.By)
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	sc.ConfirmedAt = o.Now.UTC().Format(time.RFC3339)
	if sc.AuthorizedBy == "" {
		sc.AuthorizedBy = strings.TrimSpace(o.By)
	}
	method := o.Method
	if method == "" {
		method = "typed"
	}
	signedAt := o.SignedAt
	if signedAt == "" {
		signedAt = o.Now.Format(time.RFC3339)
	}
	auth := &Authorization{
		AuthorizedBy: sc.AuthorizedBy,
		Organization: o.Org,
		Method:       method,
		SignedAt:     signedAt,
		// Stated in the record, not defaulted at read time.
		MaxAgeDays: 90,
	}
	if o.DocPath != "" {
		sum, err := fileSHA256(o.DocPath)
		if err != nil {
			return nil, fmt.Errorf("signed document: %v", err)
		}
		auth.DocumentSHA256 = sum
		if method == "typed" {
			auth.Method = "signed-document"
		}
	}
	auth.ScopeSHA256 = ScopeHash(&sc)
	sc.Authorization = auth
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	// The record is written into the chain first, signed with the engagement
	// key and linked to the record before it, and only then does the scope file
	// name it. If the scope write fails, the chain holds a record for a scope
	// that was never written, which refuses to load and is one confirm away from
	// fixed; the other order would leave a scope pointing at a record that does
	// not exist, which is the same thing but harder to explain.
	// The note carries the history a reader needs: whether this confirmation
	// widened the scope, and from which record. A chain that only says "someone
	// confirmed this" is a chain nobody can read a timeline out of.
	note := "confirmed from " + d.Source
	if prev, perr := VerifyAuthzChain(dir); perr == nil && len(prev) > 0 {
		last := prev[len(prev)-1]
		if last.ScopeSHA256 != auth.ScopeSHA256 {
			note = fmt.Sprintf("scope changed since record %d (%s → %s); confirmed from %s",
				last.Seq, shortHash(last.ScopeSHA256), shortHash(auth.ScopeSHA256), d.Source)
		}
	}
	rec, err := AppendAuthz(dir, *auth, note, o.Now)
	if err != nil {
		return nil, err
	}
	sc.Record = &ScopeBinding{RecordSeq: rec.Seq, RecordHMAC: rec.HMAC}
	if err := writeScope(ScopePathFor(dir), &sc); err != nil {
		return nil, fmt.Errorf("%v\nthe authorization record %d was written but the scope file was not; run eino sec confirm again", err, rec.Seq)
	}
	return &sc, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func marshalScope(sc *Scope) ([]byte, error) {
	b, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
