package sec

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Local testing should not need a signed engagement. Somebody pointing the tool
// at their own laptop, a container, or their own network is not testing anybody
// else, and making them run init and confirm first is the friction that sends
// people back to a raw nmap command.
//
// So a target that is clearly local passes without a scope. Two rules keep that
// from becoming a hole:
//
//  1. It applies only when there is no confirmed engagement. Inside a confirmed
//     engagement the scope still decides: a scope that names one host in a /16
//     must not silently authorise the other 65,533.
//  2. A target that is not clearly local takes the safe path and is treated as
//     public. A name that resolves to both a private and a public address is
//     public, and an unresolved name is public, because guessing in the
//     permissive direction is how a local convenience becomes a scan of somebody
//     else's server.
//
// Every local pass is a record in the log: the target, the time, the technique
// and the fact that it passed as local rather than as authorised. A report that
// later includes a public target has to be able to say which runs were which.

// IsLocalAddr reports whether an address is one a person can reach on their own
// machine or their own network.
func IsLocalAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	switch {
	case a.IsLoopback():
		return true
	case a.IsPrivate(): // RFC1918 for IPv4, fc00::/7 for IPv6
		return true
	case a.IsLinkLocalUnicast():
		return true
	case a.IsInterfaceLocalMulticast():
		return false
	}
	return false
}

// localHostNames are the names that are local by definition, without a lookup.
func localHostName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	switch {
	case h == "localhost", strings.HasSuffix(h, ".localhost"):
		return true
	case h == "localhost.localdomain":
		return true
	case strings.HasSuffix(h, ".local"), strings.HasSuffix(h, ".internal"):
		return true
	case strings.HasSuffix(h, ".home.arpa"):
		return true
	}
	return false
}

// IsLocalTarget decides whether a target may run without a confirmed engagement,
// and says why in one line. The reason is what the log records, so a reader can
// tell a loopback run from a private-range run.
func IsLocalTarget(t Target) (bool, string) {
	if t.IsIP {
		if IsLocalAddr(t.IP) {
			return true, "loopback or private address"
		}
		return false, ""
	}
	if localHostName(t.Host) {
		return true, "a name that is local by definition"
	}
	// A name with resolved addresses is local only when every address it
	// resolves to is local. One public address makes it public: the safe path.
	if len(t.Addrs) > 0 {
		for _, a := range t.Addrs {
			if !IsLocalAddr(a) {
				return false, ""
			}
		}
		return true, "a name that resolves only to local addresses"
	}
	// Unresolved: not clearly local, so it is treated as public.
	return false, ""
}

// LocalPassReason is the one line written to the log when a target runs without
// a confirmed engagement.
func LocalPassReason(t Target, technique string) string {
	_, why := IsLocalTarget(t)
	if why == "" {
		why = "loopback or private address"
	}
	if technique == "" {
		return fmt.Sprintf("%s is local (%s): it ran without a confirmed scope, as a local pass and not as an authorised target", t.Host, why)
	}
	return fmt.Sprintf("%s is local (%s): %s ran without a confirmed scope, as a local pass and not as an authorised target", t.Host, why, technique)
}

// OpenLocal opens the engagement used when the security profile is started
// without a scope. There is no confirmed engagement here and nothing is signed:
// local targets run and are logged as local passes, and a public target is
// refused with the same words a missing scope always used.
//
// It keeps its own directory so those runs are not mixed into a real
// engagement's chain, and so the report of a real engagement never inherits
// them.
func OpenLocal(dir string) (*Eng, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("local mode needs a directory for its log")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	au, err := OpenAudit(AuditPathFor(dir))
	if err != nil {
		return nil, err
	}
	store, err := OpenStore(FindingsPathFor(dir))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	g := &Guard{
		Scope: &Scope{
			Engagement: "local (no confirmed engagement)",
			Techniques: []string{TechRecon, TechEnum, TechVuln, TechWeb},
		},
		Path:      filepath.Join(dir, "scope.json"),
		Now:       time.Now,
		Lookup:    defaultLookup,
		LocalOnly: true,
		start:     now.Add(-100 * 365 * 24 * time.Hour),
		end:       now.Add(100 * 365 * 24 * time.Hour),
	}
	g.tech = map[string]bool{}
	for _, t := range g.Scope.Techniques {
		g.tech[strings.ToLower(t)] = true
	}
	return &Eng{Dir: dir, Guard: g, Audit: au, Store: store, Now: time.Now, Tracker: NewTracker(), Runner: &Runner{}}, nil
}

// defaultLookup is the production resolver, wrapped so the guard's Lookup
// signature does not leak net into every caller.
func defaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.Unmap())
	}
	return out, nil
}
