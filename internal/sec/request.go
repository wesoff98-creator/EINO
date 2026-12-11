package sec

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Change is a request to widen an engagement. It is add-only: it can add
// targets, add techniques and push the end of the window later. It cannot
// remove a deny entry, shorten the window, change the owner or drop a target,
// because those are not "more permission", they are a different engagement and
// need a fresh scope file.
type Change struct {
	AddTargets    []string `json:"targets,omitempty"`
	AddTechniques []string `json:"techniques,omitempty"`
	ExtendTo      string   `json:"extend_to,omitempty"`
	Reason        string   `json:"reason"`
	ApprovedBy    string   `json:"approved_by"`
}

// Validate checks the request before a human is asked to approve it: there is
// no point asking about a target that is malformed or a technique that does not
// exist.
func (c *Change) Validate(g *Guard) error {
	if g == nil || g.Scope == nil {
		return fmt.Errorf("no engagement loaded")
	}
	if strings.TrimSpace(c.Reason) == "" {
		return fmt.Errorf("a scope change needs a reason")
	}
	if strings.TrimSpace(c.ApprovedBy) == "" {
		return fmt.Errorf("a scope change needs the name of the person approving it")
	}
	if len(c.AddTargets) == 0 && len(c.AddTechniques) == 0 && strings.TrimSpace(c.ExtendTo) == "" {
		return fmt.Errorf("the request adds nothing")
	}
	for _, t := range c.AddTargets {
		p, err := parsePattern(t)
		if err != nil {
			return err
		}
		probe := Target{Raw: t}
		switch p.kind {
		case "ip":
			probe.IP, probe.IsIP, probe.Host = p.ip, true, p.ip.String()
		case "cidr":
			probe.Host = p.pfx.String()
			probe.IP, probe.IsIP = p.pfx.Masked().Addr(), true
		case "host":
			probe.Host = p.host
		case "wild":
			probe.Host = p.host
		}
		if g.matchAny(g.deny, probe) {
			return fmt.Errorf("target %s is on the deny list; a deny entry cannot be widened away", t)
		}
	}
	for _, t := range c.AddTechniques {
		if !knownTechnique(t) {
			return fmt.Errorf("unknown technique %q; allowed: %s", t, strings.Join(Techniques, ", "))
		}
	}
	if strings.TrimSpace(c.ExtendTo) != "" {
		newEnd, err := parseWhen(c.ExtendTo)
		if err != nil {
			return fmt.Errorf("extend_to: %v", err)
		}
		cur, _ := parseWhen(g.Scope.EndsAt)
		if !newEnd.After(cur) {
			return fmt.Errorf("extend_to %s does not extend the window, which already ends %s", c.ExtendTo, g.Scope.EndsAt)
		}
	}
	return nil
}

// ApplyChange writes the widened scope: backup first, then the new file, then
// the new authorization record and the audit entry. It returns the backup path
// and a fresh guard built from the new file, so the running session picks the
// change up without a restart.
func ApplyChange(dir string, g *Guard, c Change, now time.Time) (string, *Guard, error) {
	if err := c.Validate(g); err != nil {
		return "", nil, err
	}
	old := g.Scope
	next := *old
	next.Targets = append([]string{}, old.Targets...)
	next.Techniques = append([]string{}, old.Techniques...)
	next.Deny = append([]string{}, old.Deny...)
	next.Ambiguous = append([]string{}, old.Ambiguous...)

	for _, t := range c.AddTargets {
		t = strings.ToLower(strings.TrimSpace(t))
		if !containsFold(next.Targets, t) {
			next.Targets = append(next.Targets, t)
		}
	}
	for _, t := range c.AddTechniques {
		t = strings.ToLower(strings.TrimSpace(t))
		if !containsFold(next.Techniques, t) {
			next.Techniques = append(next.Techniques, t)
		}
	}
	if strings.TrimSpace(c.ExtendTo) != "" {
		next.EndsAt = strings.TrimSpace(c.ExtendTo)
	}
	// The change is an authorization event by the person who approved it.
	auth := &Authorization{
		AuthorizedBy: old.AuthorizedBy,
		Organization: "",
		Method:       "typed",
		SignedAt:     now.UTC().Format(time.RFC3339),
		ScopeSHA256:  ScopeHash(&next),
		MaxAgeDays:   90,
	}
	if old.Authorization != nil {
		auth.Organization = old.Authorization.Organization
		if old.Authorization.MaxAgeDays > 0 {
			auth.MaxAgeDays = old.Authorization.MaxAgeDays
		}
	}
	next.Authorization = auth
	next.Confirmed = true
	next.ConfirmedBy = old.ConfirmedBy
	next.ConfirmedAt = now.UTC().Format(time.RFC3339)

	// Invariants that make this add-only, checked on the finished object rather
	// than trusted from the input.
	if next.AuthorizedBy != old.AuthorizedBy || next.Engagement != old.Engagement {
		return "", nil, fmt.Errorf("a scope change cannot change the engagement or the authorizing person")
	}
	if len(next.Deny) < len(old.Deny) || len(next.Targets) < len(old.Targets) || len(next.Techniques) < len(old.Techniques) {
		return "", nil, fmt.Errorf("a scope change cannot remove anything")
	}
	for _, d := range old.Deny {
		if !containsFold(next.Deny, d) {
			return "", nil, fmt.Errorf("a scope change cannot remove deny entry %s", d)
		}
	}
	oldEnd, _ := parseWhen(old.EndsAt)
	newEnd, _ := parseWhen(next.EndsAt)
	if newEnd.Before(oldEnd) {
		return "", nil, fmt.Errorf("a scope change cannot shorten the window")
	}

	scopePath := ScopePathFor(dir)
	backup := fmt.Sprintf("%s.bak-%s", scopePath, now.UTC().Format("20060102T150405Z"))
	if err := copyFile(scopePath, backup); err != nil {
		return "", nil, fmt.Errorf("backup: %v", err)
	}
	// A widened scope is a new authorization event: it goes into the chain as
	// the next record, and the scope file then names that record.
	rec, err := AppendAuthz(dir, *auth, "scope change: "+c.Reason+" (approved by "+c.ApprovedBy+")", now)
	if err != nil {
		return "", nil, err
	}
	next.Record = &ScopeBinding{RecordSeq: rec.Seq, RecordHMAC: rec.HMAC}
	if err := writeScope(scopePath, &next); err != nil {
		return "", nil, err
	}
	ng, err := NewGuard(&next, scopePath)
	if err != nil {
		// Put the old file back rather than leave a scope that cannot load. The
		// record stays in the chain: it is a record of an attempt, and the old
		// scope names an earlier one, so the engagement still loads.
		_ = copyFile(backup, scopePath)
		return "", nil, fmt.Errorf("the widened scope does not validate (%v); the previous file was restored", err)
	}
	return backup, ng, nil
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v), strings.TrimSpace(s)) {
			return true
		}
	}
	return false
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o600)
}

// writeScope writes the file atomically at 0600: a scope file is a legal
// document, not something to leave half-written.
func writeScope(path string, sc *Scope) error {
	b, err := marshalScope(sc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
