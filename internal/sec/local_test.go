package sec

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func localGuard(t *testing.T) (*Guard, string) {
	t.Helper()
	dir := t.TempDir()
	eng, err := OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	return eng.Guard, dir
}

// The friction the user hit: pointing the tool at his own machine needed init
// and confirm first. It does not any more.
func TestLocalTargetRunsWithoutAConfirmedEngagement(t *testing.T) {
	g, _ := localGuard(t)
	for _, target := range []string{"127.0.0.1", "127.0.0.1:8098", "http://127.0.0.1:8098/search?q=1", "10.1.2.3", "192.168.1.10", "172.16.0.5", "::1"} {
		tgt, err := g.Check(TechWeb, target)
		if err != nil {
			t.Fatalf("%s is local and was refused: %v", target, err)
		}
		if !tgt.Local {
			t.Fatalf("%s passed but is not marked local, so the log cannot tell it from an authorised run", target)
		}
	}
}

// A public target is not local, and with no confirmed engagement it is refused.
func TestPublicTargetIsRefusedWithoutAConfirmedEngagement(t *testing.T) {
	g, _ := localGuard(t)
	for _, target := range []string{"93.184.216.34", "8.8.8.8", "example.com", "http://example.com/"} {
		_, err := g.Check(TechWeb, target)
		if err == nil {
			t.Fatalf("%s is public and ran with no confirmed engagement", target)
		}
		if codeOf(err) != CodeNoScope {
			t.Fatalf("%s: want no_scope, got %s (%v)", target, codeOf(err), err)
		}
	}
}

// A name that resolves to both a private and a public address takes the safe
// path: it is public, so it needs the scope. Guessing permissively is how a
// convenience becomes a scan of somebody else's server.
func TestAMixedResolutionIsTreatedAsPublic(t *testing.T) {
	g, _ := localGuard(t)
	g.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("93.184.216.34")}, nil
	}
	if _, err := g.Check(TechWeb, "mixed.example"); err == nil {
		t.Fatal("a name that resolves to a public address ran without a confirmed engagement")
	}
	// And a name that resolves only to local addresses does pass.
	g.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.7")}, nil
	}
	tgt, err := g.Check(TechWeb, "only-local.example")
	if err != nil {
		t.Fatalf("a name that resolves only to local addresses was refused: %v", err)
	}
	if !tgt.Local {
		t.Fatal("the local name passed without being marked local")
	}
}

// The pass is a record: the target, the time, the technique, and that it ran as
// local rather than authorised.
func TestALocalPassIsWrittenToTheLog(t *testing.T) {
	dir := t.TempDir()
	eng, err := OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	if _, err := eng.Check(TechWeb, "127.0.0.1:8098"); err != nil {
		t.Fatal(err)
	}
	recs, err := ReadRecords(AuditPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	var found *Record
	for i := range recs {
		if recs[i].Kind == KindLocalPass {
			found = &recs[i]
		}
	}
	if found == nil {
		t.Fatal("a local target ran and left no local_pass record")
	}
	if found.Target == "" || found.Technique != TechWeb || found.At == "" {
		t.Fatalf("the record does not say what ran where and when: %+v", found)
	}
	if !strings.Contains(found.Detail, "not as an authorised target") {
		t.Fatalf("the record does not separate a local pass from an authorised run: %q", found.Detail)
	}
	if _, err := os.Stat(AuditPathFor(dir)); err != nil {
		t.Fatalf("the local log was not written: %v", err)
	}
}

// A confirmed engagement is unchanged: the scope still decides, including for
// private addresses. A scope that names one host must not authorise its /16.
func TestAConfirmedEngagementStillDecidesForPrivateAddresses(t *testing.T) {
	f := newFixture(t, nil) // scope allows 10.0.0.5, not 10.0.0.6
	if _, err := f.guard.Check(TechEnum, "10.0.0.5"); err != nil {
		t.Fatalf("the in-scope private host was refused: %v", err)
	}
	if _, err := f.guard.Check(TechEnum, "10.0.0.6"); err == nil {
		t.Fatal("a confirmed engagement allowed a private address outside its scope")
	}
}

// The report and the ledger have to count a local pass separately from a run a
// signed scope covered. Once any binary can run, the local count grows, and a
// report that merged them would overstate what was signed.
func TestLocalPassesAreCountedSeparatelyFromAuthorisedRuns(t *testing.T) {
	dir := t.TempDir()
	eng, err := OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	tgt, err := eng.Check(TechWeb, "127.0.0.1:8098")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.RecordRun("sec_crawl", []string{"sec_crawl", "http://127.0.0.1:8098/"}, tgt, TechWeb); err != nil {
		t.Fatal(err)
	}
	recs, err := ReadRecords(AuditPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	cov := BuildCoverage(eng.Guard, recs, nil)
	if cov.LocalRuns != 1 || cov.AuthorisedRuns != 0 {
		t.Fatalf("the ledger counts %d local and %d authorised runs, want 1 and 0", cov.LocalRuns, cov.AuthorisedRuns)
	}
	rendered := strings.Join(RenderCoverage(cov), "\n")
	if !strings.Contains(rendered, "local pass") {
		t.Fatalf("the coverage output does not name the local pass:\n%s", rendered)
	}
	report := BuildReport(eng.Guard, nil, recs, ReportOptions{Now: time.Now()})
	if report.Coverage.LocalRuns != 1 {
		t.Fatalf("the report counts %d local run(s)", report.Coverage.LocalRuns)
	}
	md := RenderReport(report)
	if !strings.Contains(md, "تشغيل محلي") {
		t.Fatal("the report does not separate local passes from authorised runs")
	}
}

// And a confirmed engagement's runs are not counted as local.
func TestAuthorisedRunsAreNotCountedAsLocal(t *testing.T) {
	f := newFixture(t, nil)
	tgt, err := f.guard.Check(TechEnum, "10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if tgt.Local {
		t.Fatal("a run under a confirmed scope was marked local")
	}
	recs := []Record{{Seq: 1, Kind: KindRun, Tool: "nmap", Target: tgt.String(), Technique: TechEnum}}
	cov := BuildCoverage(f.guard, recs, nil)
	if cov.LocalRuns != 0 || cov.AuthorisedRuns != 1 {
		t.Fatalf("counts are %d local / %d authorised, want 0 / 1", cov.LocalRuns, cov.AuthorisedRuns)
	}
}
