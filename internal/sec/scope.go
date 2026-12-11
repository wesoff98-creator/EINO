// Package sec is EINO's security profile: a scope file that says what may be
// tested, a guard that refuses anything outside it, an audit log that cannot be
// edited quietly, and the refusals that teach a model where it may go.
//
// The guard is the whole point. A model-driven scanner without one is a weapon
// with no safety; with one, the engagement file is the authority and a target
// that is not in it is a refusal, not a warning.
package sec

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Techniques are the kinds of work a scope can allow. They map onto the tools:
// recon is host discovery, enum is port and service scanning, vuln is template
// checking, web is HTTP probing.
const (
	TechRecon = "recon"
	TechEnum  = "enum"
	TechVuln  = "vuln"
	TechWeb   = "web"
)

// Techniques is every allowed value, in the order help should show them.
var Techniques = []string{TechRecon, TechEnum, TechVuln, TechWeb}

// Scope is the engagement file. It is the only thing that decides what EINO may
// touch: no flag, no prompt and no model output can widen it.
type Scope struct {
	Engagement   string   `json:"engagement"`
	AuthorizedBy string   `json:"authorized_by"`
	StartsAt     string   `json:"starts_at"`
	EndsAt       string   `json:"ends_at"`
	Targets      []string `json:"targets"`
	// Ports, when set, restricts every scan to this port list and disables the
	// wide profiles.
	Ports string `json:"ports,omitempty"`
	// Techniques are the allowed work types: recon, enum, vuln, web.
	Techniques []string `json:"techniques"`
	// PayloadClasses are the proof classes a person granted for this
	// engagement. The open classes are allowed once the scope is confirmed; a
	// granted class (read, write, oob) has to be named here by hand.
	PayloadClasses []string `json:"payload_classes,omitempty"`
	// Deny is refused even when it falls inside a target: metadata addresses,
	// the gateway, a colleague's box that happens to share the subnet.
	Deny []string `json:"deny,omitempty"`
	// MaxRate caps request rate for template tools. Zero means no cap, which is
	// the default: a rate limit that stretched every scan for no reason was a
	// comfort rule. Set it when a target needs one.
	MaxRate int `json:"max_rate,omitempty"`
	// MaxRequestsPerDay caps how many requests the engagement may send in one
	// local day. It is counted from the log, so a second process on the same day
	// sees what the first one already spent. Zero means no daily cap.
	MaxRequestsPerDay int `json:"max_requests_per_day,omitempty"`
	// CanaryWrite grants the one write this tool can make on a target: a small
	// file with a fixed name pattern and a random token, planted so a traversal
	// read can be proved. Off unless the signed scope names it.
	CanaryWrite bool `json:"canary_write,omitempty"`
	// Ambiguous holds entries the importer refused to interpret. They are never
	// targets and the guard refuses them until a person writes them out.
	Ambiguous []string `json:"ambiguous,omitempty"`
	Notes     string   `json:"notes,omitempty"`
	// Confirmed is the human review gate. A draft from the importer carries
	// false, and the guard refuses to load an unconfirmed scope at all.
	Confirmed   bool   `json:"confirmed"`
	ConfirmedBy string `json:"confirmed_by,omitempty"`
	ConfirmedAt string `json:"confirmed_at,omitempty"`
	// Authorization is the record in force, read from the chain at load time and
	// never written into this file. Two copies of an authorization is two
	// answers to one question, and only one of them can be verified; the file
	// keeps a pointer to the record instead.
	Authorization *Authorization `json:"-"`
	// Record names the link of authorization.jsonl this scope was written
	// against. The chain is the authorization; this is where the scope says
	// which link is the one in force for it.
	Record *ScopeBinding `json:"authorization_record,omitempty"`
}

// Validate rejects a scope that could not be enforced: unconfirmed, no
// authorization, no targets, no window, an unknown technique or a bad entry.
func (s *Scope) Validate() error {
	if s == nil {
		return fmt.Errorf("scope: empty")
	}
	if strings.TrimSpace(s.Engagement) == "" {
		return fmt.Errorf("scope: engagement is empty")
	}
	if strings.TrimSpace(s.AuthorizedBy) == "" {
		return fmt.Errorf("scope: authorized_by is empty; say who authorized the test")
	}
	if !s.Confirmed {
		return fmt.Errorf("scope: not confirmed; a draft is not usable until a person reviews it (eino sec confirm)")
	}
	if strings.TrimSpace(s.ConfirmedBy) == "" {
		return fmt.Errorf("scope: confirmed is true but confirmed_by is empty")
	}
	if len(s.Targets) == 0 {
		return fmt.Errorf("scope: targets is empty; add the hosts, IPs or CIDRs you are allowed to test")
	}
	st, err := parseWhen(s.StartsAt)
	if err != nil {
		return fmt.Errorf("scope: starts_at: %v", err)
	}
	en, err := parseWhen(s.EndsAt)
	if err != nil {
		return fmt.Errorf("scope: ends_at: %v", err)
	}
	if !en.After(st) {
		return fmt.Errorf("scope: ends_at (%s) is not after starts_at (%s)", s.EndsAt, s.StartsAt)
	}
	if len(s.Techniques) == 0 {
		return fmt.Errorf("scope: techniques is empty; allowed values: %s", strings.Join(Techniques, ", "))
	}
	for _, t := range s.Techniques {
		if !knownTechnique(t) {
			return fmt.Errorf("scope: unknown technique %q; allowed values: %s", t, strings.Join(Techniques, ", "))
		}
	}
	for _, t := range s.Targets {
		if _, err := parsePattern(t); err != nil {
			return err
		}
	}
	for _, t := range s.Deny {
		if _, err := parsePattern(t); err != nil {
			return err
		}
	}
	for _, t := range s.Ambiguous {
		if strings.TrimSpace(t) == "" {
			return fmt.Errorf("scope: an ambiguous entry is empty")
		}
	}
	if s.Ports != "" && !ValidPorts(s.Ports) {
		return fmt.Errorf("scope: ports %q is not a port list like 22,80,443 or 1-1000", s.Ports)
	}
	if s.MaxRequestsPerDay < 0 || s.MaxRequestsPerDay > 1000000 {
		return fmt.Errorf("scope: max_requests_per_day must be between 0 and 1000000")
	}
	if s.MaxRate < 0 || s.MaxRate > 500 {
		return fmt.Errorf("scope: max_rate must be between 1 and 500")
	}
	if s.Authorization == nil {
		return fmt.Errorf("scope: no authorization record; nothing runs without one (see eino sec confirm --by)")
	}
	return s.Authorization.Check(s, time.Now())
}

func knownTechnique(t string) bool {
	for _, k := range Techniques {
		if strings.EqualFold(strings.TrimSpace(t), k) {
			return true
		}
	}
	return false
}

// parseWhen accepts a full RFC3339 timestamp or a plain date, which means
// midnight local time.
func parseWhen(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("is empty")
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("%q is neither RFC3339 (2026-12-11T09:00:00+02:00) nor a date (2026-12-11)", s)
}

// pattern is one parsed scope entry.
type pattern struct {
	kind string // ip | cidr | host | wild
	ip   netip.Addr
	pfx  netip.Prefix
	host string
}

func parsePattern(raw string) (pattern, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return pattern{}, fmt.Errorf("scope: empty target entry")
	}
	// The same character set ParseTarget refuses: a scope entry reaches a
	// command template, so shell syntax in one is refused at the door.
	if strings.ContainsAny(s, " \t\r\n") {
		return pattern{}, fmt.Errorf("scope: target %q contains whitespace", raw)
	}
	if i := strings.IndexAny(s, ";|&`$<>\\'\"(){}[]!"); i >= 0 {
		return pattern{}, fmt.Errorf("scope: target %q contains %q, which is not allowed in a host or URL", raw, s[i])
	}
	if strings.HasPrefix(s, "*.") {
		rest := strings.TrimPrefix(s, "*.")
		if !validHost(rest) {
			return pattern{}, fmt.Errorf("scope: bad wildcard target %q", raw)
		}
		return pattern{kind: "wild", host: rest}, nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return pattern{}, fmt.Errorf("scope: bad CIDR %q", raw)
		}
		return pattern{kind: "cidr", pfx: p.Masked()}, nil
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return pattern{kind: "ip", ip: ip}, nil
	}
	if !validHost(s) {
		return pattern{}, fmt.Errorf("scope: bad target %q; give an IP, a CIDR, a host name or *.domain", raw)
	}
	return pattern{kind: "host", host: s}, nil
}

// Target is a parsed thing to test. The host is what the guard matches on; the
// URL is what the web tools get.
type Target struct {
	Raw    string
	Host   string
	Scheme string
	Port   string
	URL    string
	IP     netip.Addr
	IsIP   bool
	// Addrs are the addresses the host resolved to during this check.
	Addrs []netip.Addr
	// Local marks a target that ran without a confirmed engagement because it
	// is local, and LocalWhy says which kind of local it is. A report has to be
	// able to separate these runs from authorised ones.
	Local    bool
	LocalWhy string
}

func (t Target) String() string {
	if t.Port != "" {
		return t.Host + ":" + t.Port
	}
	return t.Host
}

// ParseTarget reads a host, host:port, IP or URL. It refuses anything that is
// not plainly one of those, so a target can never carry shell syntax into a
// tool's argument list.
func ParseTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, fmt.Errorf("target is empty")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return Target{}, fmt.Errorf("target %q contains whitespace", raw)
	}
	// A query string legitimately carries "&" and "=", so for a URL the ban
	// list drops "&": refusing it made a two-parameter URL look like shell
	// syntax, and a crawler that cannot fetch ?a=1&b=2 cannot see half a site.
	ban := ";|&`$<>\\'\"(){}[]!"
	if strings.Contains(s, "://") {
		ban = ";|`$<>\\'\"(){}[]!"
	}
	if i := strings.IndexAny(s, ban); i >= 0 {
		return Target{}, fmt.Errorf("target %q contains %q, which is not allowed in a host or URL", raw, s[i])
	}
	t := Target{Raw: s}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return Target{}, fmt.Errorf("target %q is not a valid URL: %v", raw, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return Target{}, fmt.Errorf("target %q uses scheme %q; only http and https are allowed", raw, u.Scheme)
		}
		if u.User != nil {
			return Target{}, fmt.Errorf("target %q carries credentials; give a plain host or URL", raw)
		}
		t.Scheme = u.Scheme
		t.Host = strings.ToLower(u.Hostname())
		t.Port = u.Port()
		t.URL = s
	} else {
		host := s
		if strings.Count(host, ":") == 1 {
			if h, p, err := net.SplitHostPort(host); err == nil {
				host, t.Port = h, p
			}
		}
		t.Host = strings.ToLower(host)
	}
	if t.Host == "" {
		return Target{}, fmt.Errorf("target %q has no host", raw)
	}
	if ip, err := netip.ParseAddr(t.Host); err == nil {
		t.IP = ip
		t.IsIP = true
	} else if !validHost(t.Host) {
		return Target{}, fmt.Errorf("target %q is not a host name or IP", raw)
	}
	if t.Port != "" && !ValidPorts(t.Port) {
		return Target{}, fmt.Errorf("target %q has a bad port %q", raw, t.Port)
	}
	if t.URL == "" {
		h := t.Host
		if t.Port != "" {
			h = net.JoinHostPort(t.Host, t.Port)
		}
		t.URL = "http://" + h
	}
	return t, nil
}

// validHost accepts one or more DNS labels: letters, digits, hyphens, no
// leading or trailing hyphen, at most 253 bytes.
func validHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	s = strings.TrimSuffix(s, ".")
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			ok := r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

// Guard holds a scope and answers yes or no about one target at a time.
type Guard struct {
	Scope *Scope
	Path  string
	// LocalOnly is a guard built for a run with no confirmed engagement. It
	// allows a clearly local target and refuses everything else, which is the
	// difference between "test your own machine with no ceremony" and "no
	// authorisation at all".
	LocalOnly bool
	// Now is injectable so a test can stand inside the window.
	Now func() time.Time
	// Lookup resolves a host name. Injected in tests; net.DefaultResolver in
	// production. Re-resolution happens per check, not once per engagement,
	// because a name can be repointed after approval.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	start, end time.Time
	allow      []pattern
	deny       []pattern
	tech       map[string]bool
	// public is true when no allow entry is a private or loopback address,
	// which is what makes a private resolution a rebinding signal.
	public bool
	// AuthzCount and AuthzFirstAt are the length of the chain this guard was
	// built from and when its first record was signed. The report prints them
	// next to the digest: a client holding last week's report can then see that
	// the history is shorter than it was.
	AuthzCount   int
	AuthzFirstAt string
}

// NewGuard validates a scope and prepares it for matching.
func NewGuard(sc *Scope, path string) (*Guard, error) {
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	g := &Guard{Scope: sc, Path: path, Now: time.Now, tech: map[string]bool{}, public: true}
	g.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		return addrs, nil
	}
	g.start, _ = parseWhen(sc.StartsAt)
	g.end, _ = parseWhen(sc.EndsAt)
	for _, t := range sc.Targets {
		p, err := parsePattern(t)
		if err != nil {
			return nil, err
		}
		g.allow = append(g.allow, p)
		if p.kind == "ip" && isPrivateAddr(p.ip) {
			g.public = false
		}
		if p.kind == "cidr" && prefixHasPrivate(p.pfx) {
			g.public = false
		}
	}
	for _, t := range sc.Deny {
		p, err := parsePattern(t)
		if err != nil {
			return nil, err
		}
		g.deny = append(g.deny, p)
	}
	for _, t := range sc.Techniques {
		g.tech[strings.ToLower(strings.TrimSpace(t))] = true
	}
	return g, nil
}

// Load reads a scope file and builds its guard. A file that parses but is not
// confirmed comes back as an unconfirmed_scope refusal carrying the allowed
// set, because "this is a draft" is a policy answer, not a parse error.
func Load(path string) (*Guard, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scope file %s: %w", path, err)
	}
	var sc Scope
	if err := json.Unmarshal(b, &sc); err != nil {
		return nil, fmt.Errorf("scope file %s: %v", path, err)
	}
	if !sc.Confirmed {
		return nil, draftRefusal(&sc, path)
	}
	// The whole chain is verified before the guard is built, and then the
	// record the scope names has to be the end of it: an edited record, a
	// removed one, a reordered pair, or a record appended after this scope was
	// written all mean the file on disk is not the file that was authorized.
	dir := filepath.Dir(path)
	recs, cerr := VerifyAuthzChain(dir)
	if cerr != nil {
		return nil, fmt.Errorf("scope file %s: %v", path, cerr)
	}
	last := recs[len(recs)-1]
	if sc.Record == nil {
		return nil, fmt.Errorf("scope file %s: it does not name the authorization record it was written against; confirm the scope again", path)
	}
	if sc.Record.RecordSeq != last.Seq || sc.Record.RecordHMAC != last.HMAC {
		return nil, fmt.Errorf("scope file %s: it names record %d of %s, but the chain ends at record %d (%s); the scope and the chain disagree",
			path, sc.Record.RecordSeq, AuthzPathFor(dir), last.Seq, shortHash(last.HMAC))
	}
	sc.Authorization = &last.Authorization
	g, err := NewGuard(&sc, path)
	if err != nil {
		return nil, err
	}
	g.AuthzCount, g.AuthzFirstAt = len(recs), recs[0].SignedAt
	return g, nil
}

// shellGuard is a guard-shaped view of a scope that has not been validated. It
// exists so a refusal about a draft can still say what the draft proposes.
func shellGuard(sc *Scope) *Guard {
	g := &Guard{Scope: sc, Path: "", Now: time.Now, tech: map[string]bool{}}
	if sc != nil {
		g.start, _ = parseWhen(sc.StartsAt)
		g.end, _ = parseWhen(sc.EndsAt)
		for _, t := range sc.Techniques {
			g.tech[strings.ToLower(strings.TrimSpace(t))] = true
		}
	}
	return g
}

func draftRefusal(sc *Scope, path string) *Refusal {
	r := &Refusal{
		Code:    CodeUnconfirmed,
		Reason:  fmt.Sprintf("the scope file %s is a draft; a draft allows nothing until a person reviews it", path),
		Allowed: AllowedFrom(shellGuard(sc)),
	}
	r.Hint, r.Next = hintFor(CodeUnconfirmed, shellGuard(sc), "")
	return r
}

// DraftAt reports the unconfirmed draft sitting in an engagement directory, so
// a command that finds no scope.json can say why instead of "no such file".
func DraftAt(dir string) *Refusal {
	p := filepath.Join(dir, "scope.draft.json")
	if d, err := LoadDraft(p); err == nil {
		r := draftRefusal(&d.Scope, p)
		r.Reason = fmt.Sprintf("only a draft exists at %s (imported from %s); it allows nothing until a person confirms it", p, d.Source)
		return r
	}
	p = ScopePathFor(dir)
	if sc, err := LoadScopeFile(p); err == nil && !sc.Confirmed {
		return draftRefusal(sc, p)
	}
	return nil
}

// neverTarget names the addresses that are refused in every engagement, and
// says which class the address is in. An empty string means the address is not
// one of them.
func neverTarget(a netip.Addr) string {
	if !a.IsValid() {
		return "is not a valid address"
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	switch {
	case a.IsUnspecified():
		return "is the unspecified address, not a host"
	case a.IsMulticast():
		return "is a multicast address, not a host"
	}
	return ""
}

func isPrivateAddr(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified()
}

func prefixHasPrivate(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	base := p.Masked().Addr()
	if isPrivateAddr(base) {
		return true
	}
	// A wide prefix can contain private space even when its base is public.
	bits := p.Bits()
	return bits <= 8 && (base.Is4() || base.Is4In6())
}

func match(p pattern, t Target) bool {
	switch p.kind {
	case "ip":
		return t.IsIP && p.ip == t.IP
	case "cidr":
		return t.IsIP && p.pfx.Contains(t.IP)
	case "host":
		return !t.IsIP && t.Host == p.host
	case "wild":
		return !t.IsIP && strings.HasSuffix(t.Host, "."+p.host)
	}
	return false
}

func (g *Guard) matchAny(list []pattern, t Target) bool {
	for _, p := range list {
		if match(p, t) {
			return true
		}
	}
	return false
}

// Check answers whether this technique may be used on this target right now.
// The returned error is always a *Refusal, so callers can tell a policy stop
// from a crash. It resolves names on every call (rule 1: a domain that starts
// pointing elsewhere is caught here, not at plan approval).
func (g *Guard) Check(technique, rawTarget string) (Target, error) {
	t, err := ParseTarget(rawTarget)
	if err != nil {
		return Target{}, g.refuse(CodeBadTarget, err.Error(), rawTarget)
	}
	return g.checkParsed(technique, t)
}

func (g *Guard) checkParsed(technique string, t Target) (Target, error) {
	// Only addresses that are not hosts at all are refused on sight. Everything
	// else, including loopback, link-local and the cloud metadata endpoints, is
	// decided by the scope file: reading instance credentials is a capability
	// the engagement opens, not something the guard guesses about.
	if t.IsIP {
		if why := neverTarget(t.IP); why != "" {
			return Target{}, g.refuse(CodeDenied, fmt.Sprintf("%s %s", t.IP, why), t.Raw)
		}
	}
	// A guard with no confirmed engagement: local targets run, everything else
	// is refused with the same words a missing scope always used. The deny list
	// is checked first, so an explicit refusal still wins over the convenience.
	if g.LocalOnly {
		if g.matchAny(g.deny, t) {
			return Target{}, g.refuse(CodeDenied, fmt.Sprintf("target %s is on the deny list in %s", t.Host, g.Path), t.Raw)
		}
		if !t.IsIP && !localHostName(t.Host) {
			// Resolve it: a name that is local only passes, one that has any
			// public address does not.
			if g.Lookup != nil {
				if addrs, err := g.Lookup(context.Background(), t.Host); err == nil {
					t.Addrs = addrs
				}
			}
		}
		if ok, why := IsLocalTarget(t); ok {
			t.Local = true
			t.LocalWhy = why
			return t, nil
		}
		return Target{}, g.refuse(CodeNoScope, "there is no confirmed engagement here, and this target is not local: a public target needs eino sec init and a confirmed scope", t.Raw)
	}

	// Rule 3: deny first, before anything can be allowed.
	if g.matchAny(g.deny, t) {
		return Target{}, g.refuse(CodeDenied, fmt.Sprintf("target %s is on the deny list in %s", t.Host, g.Path), t.Raw)
	}
	// Rule 4: the window.
	now := g.Now()
	if now.Before(g.start) {
		return Target{}, g.refuse(CodeWindowNotOpen, fmt.Sprintf("the engagement window has not opened: it starts %s", g.start.Format(time.RFC3339)), t.Raw)
	}
	if now.After(g.end) {
		return Target{}, g.refuse(CodeWindowClosed, fmt.Sprintf("the engagement window closed at %s", g.end.Format(time.RFC3339)), t.Raw)
	}
	// Rule 5: the technique.
	if technique != "" && !g.tech[strings.ToLower(technique)] {
		return Target{}, g.refuse(CodeTechnique, fmt.Sprintf("technique %q is not allowed in %s; allowed: %s", technique, g.Path, strings.Join(g.Scope.Techniques, ", ")), t.Raw)
	}
	// Rule 12: an ambiguous entry is denied until a person writes it out.
	for _, a := range g.Scope.Ambiguous {
		if strings.Contains(strings.ToLower(a), strings.ToLower(t.Host)) {
			return Target{}, g.refuse(CodeAmbiguous, fmt.Sprintf("%s matches an entry the importer marked ambiguous: %q", t.Host, a), t.Raw)
		}
	}
	// Rule 1: resolve, and treat the answer as part of the target.
	if !t.IsIP {
		if err := g.resolveAndCheck(&t); err != nil {
			return Target{}, err
		}
	}
	if !g.matchAny(g.allow, t) {
		return Target{}, g.refuse(CodeOutOfScope, fmt.Sprintf("target %s is not in scope; %s allows: %s", t.Host, g.Path, strings.Join(g.Scope.Targets, ", ")), t.Raw)
	}
	return t, nil
}

// resolveAndCheck enforces the DNS rules: a name that does not resolve is not
// scannable, a name that resolves into loopback, link-local or (in a public
// engagement) private space is a rebinding signal, and every address it
// resolves to has to be allowed by an IP or CIDR entry unless the name itself
// is what the scope lists.
func (g *Guard) resolveAndCheck(t *Target) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lookup := g.Lookup
	if lookup == nil {
		return g.refuse(CodeUnresolved, "no resolver is configured, so a host name cannot be checked", t.Raw)
	}
	addrs, err := lookup(ctx, t.Host)
	if err != nil || len(addrs) == 0 {
		why := "it did not resolve"
		if err != nil {
			why = err.Error()
		}
		return g.refuse(CodeUnresolved, fmt.Sprintf("cannot resolve %s (%s); an unresolved name is not a target", t.Host, why), t.Raw)
	}
	t.Addrs = addrs
	for _, a := range addrs {
		if why := neverTarget(a); why != "" {
			return g.refuse(CodeRebinding, fmt.Sprintf("%s resolves to %s, which %s; a name that points there is a rebinding signal", t.Host, a, why), t.Raw)
		}
		if g.public && a.IsPrivate() {
			return g.refuse(CodeRebinding, fmt.Sprintf("%s resolves to the private address %s while this engagement is public; that is a rebinding signal", t.Host, a), t.Raw)
		}
	}
	// The name itself may be the allow entry.
	nameAllowed := false
	for _, p := range g.allow {
		if (p.kind == "host" || p.kind == "wild") && match(p, *t) {
			nameAllowed = true
			break
		}
	}
	if nameAllowed {
		return nil
	}
	for _, a := range addrs {
		probe := Target{Host: a.String(), IP: a, IsIP: true}
		if !g.matchAny(g.allow, probe) {
			return g.refuse(CodeOutOfScope, fmt.Sprintf("%s resolves to %s, which no scope entry allows", t.Host, a), t.Raw)
		}
	}
	return nil
}

// CheckURL is the redirect and link check: it applies the same rules to a URL
// without asking for a technique.
func (g *Guard) CheckURL(raw string) (Target, error) {
	t, err := ParseTarget(raw)
	if err != nil {
		return Target{}, g.refuse(CodeBadTarget, err.Error(), raw)
	}
	return g.checkParsed("", t)
}

// Client returns an HTTP client that refuses to follow a redirect off scope and
// stops after five hops. Verification uses it so a redirect cannot carry a
// request out of the engagement.
func (g *Guard) Client() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("stopped after 5 redirects")
			}
			if _, err := g.CheckURL(req.URL.String()); err != nil {
				return fmt.Errorf("redirect to %s refused: %v", req.URL.Host, err)
			}
			return nil
		},
	}
}

// CheckPorts enforces the scope's port restriction. An empty ports argument is
// fine when the scope has none.
func (g *Guard) CheckPorts(ports string) error {
	if ports == "" {
		if g.Scope.Ports != "" {
			return &Refusal{Code: CodePorts, Reason: fmt.Sprintf("this scope restricts scanning to ports %s; pass those ports", g.Scope.Ports)}
		}
		return nil
	}
	if !ValidPorts(ports) {
		return &Refusal{Code: CodePorts, Reason: fmt.Sprintf("ports %q is not a port list like 22,80,443 or 1-1000", ports)}
	}
	if g.Scope.Ports == "" {
		return nil
	}
	allowed, ok := expandPorts(g.Scope.Ports)
	if !ok {
		return &Refusal{Code: CodePorts, Reason: fmt.Sprintf("the scope's own port list %q is malformed", g.Scope.Ports)}
	}
	want, ok := expandPorts(ports)
	if !ok {
		return &Refusal{Code: CodePorts, Reason: fmt.Sprintf("ports %q is malformed", ports)}
	}
	for p := range want {
		if !allowed[p] {
			return &Refusal{Code: CodePorts, Reason: fmt.Sprintf("port %d is outside the scope's allowed ports %s", p, g.Scope.Ports)}
		}
	}
	return nil
}

// ValidPorts reports whether s is a port list: comma separated single ports or
// ranges, all between 1 and 65535.
func ValidPorts(s string) bool {
	_, ok := expandPorts(s)
	return ok
}

func expandPorts(s string) (map[int]bool, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 512 {
		return nil, false
	}
	out := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, false
		}
		lo, hi := part, part
		if i := strings.IndexByte(part, '-'); i >= 0 {
			lo, hi = part[:i], part[i+1:]
		}
		a, ok1 := atoiPort(lo)
		b, ok2 := atoiPort(hi)
		if !ok1 || !ok2 || b < a {
			return nil, false
		}
		if b-a > 65535 {
			return nil, false
		}
		for p := a; p <= b; p++ {
			out[p] = true
		}
	}
	return out, len(out) > 0
}

func atoiPort(s string) (int, bool) {
	if s == "" || len(s) > 5 {
		return 0, false
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
	}
	if n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// State says whether the window is open, in one word, for a header line.
func (g *Guard) State() string {
	now := g.Now()
	switch {
	case now.Before(g.start):
		return "not open"
	case now.After(g.end):
		return "closed"
	default:
		return "open"
	}
}

// Summary is the block the model and the interface see.
func (g *Guard) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "engagement: %s\n", g.Scope.Engagement)
	fmt.Fprintf(&b, "authorized by: %s\n", g.Scope.AuthorizedBy)
	fmt.Fprintf(&b, "window: %s → %s (%s)\n", g.start.Format("2006-01-02 15:04"), g.end.Format("2006-01-02 15:04"), g.State())
	fmt.Fprintf(&b, "targets: %s\n", strings.Join(g.Scope.Targets, ", "))
	fmt.Fprintf(&b, "techniques: %s\n", strings.Join(g.Scope.Techniques, ", "))
	if g.Scope.Ports != "" {
		fmt.Fprintf(&b, "ports: %s only\n", g.Scope.Ports)
	}
	if len(g.Scope.Deny) > 0 {
		fmt.Fprintf(&b, "deny: %s\n", strings.Join(g.Scope.Deny, ", "))
	}
	if len(g.Scope.Ambiguous) > 0 {
		fmt.Fprintf(&b, "ambiguous (refused until a person writes them out): %s\n", strings.Join(g.Scope.Ambiguous, ", "))
	}
	if g.Scope.Authorization != nil {
		seq := 0
		if g.Scope.Record != nil {
			seq = g.Scope.Record.RecordSeq
		}
		fmt.Fprintf(&b, "authorization: %s, signed %s, scope hash %s, record %d of authorization.jsonl\n",
			g.Scope.Authorization.Method, g.Scope.Authorization.SignedAt, shortHash(g.Scope.Authorization.ScopeSHA256), seq)
	}
	fmt.Fprintf(&b, "scope file: %s\n", g.Path)
	return b.String()
}
