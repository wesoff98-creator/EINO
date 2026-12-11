package tools

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

func testEng(t *testing.T, targets []string) (*sec.Eng, *SecHooks) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &sec.Scope{
		Engagement:   "test",
		AuthorizedBy: "Ahmed",
		StartsAt:     now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:       now.Add(time.Hour).Format(time.RFC3339),
		Targets:      targets,
		Techniques:   []string{sec.TechRecon, sec.TechEnum, sec.TechWeb},
		Confirmed:    true,
		ConfirmedBy:  "Ahmed",
	}
	sc.Authorization = &sec.Authorization{AuthorizedBy: "Ahmed", Method: "typed", SignedAt: now.Format(time.RFC3339), MaxAgeDays: 90}
	sc.Authorization.ScopeSHA256 = sec.ScopeHash(sc)
	if err := sec.SignScope(dir, sc); err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(sc, "", "  ")
	if err := os.WriteFile(sec.ScopePathFor(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := sec.OpenEng(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { eng.Close() })
	return eng, &SecHooks{Eng: eng}
}

func TestSecurityProfileRemovesDangerousTools(t *testing.T) {
	_, hooks := testEng(t, []string{"10.0.0.5"})
	r := WithSecurity(New(), hooks)
	for _, bad := range DangerousTools {
		if _, ok := r.Get(bad); ok {
			t.Fatalf("%s is still registered in the security profile", bad)
		}
	}
	for _, want := range []string{"sec_scope", "sec_plan", "sec_scope_request"} {
		if _, ok := r.Get(want); !ok {
			t.Fatalf("%s is missing from the security profile", want)
		}
	}
	// The recon tools the agent can choose between. Each one is a plan step, so
	// none of them runs without an approved plan and a passing scope check.
	for _, want := range []string{"nmap_scan", "httpx_probe", "ffuf_fuzz", "nuclei_scan",
		"sec_crawl", "sec_params", "sec_proof", "sec_findings", "sec_report"} {
		if _, ok := r.Get(want); !ok {
			t.Fatalf("%s is missing from the security profile", want)
		}
	}
	// The profile must still be able to read.
	if _, ok := r.Get("read_file"); !ok {
		t.Fatal("read_file should survive")
	}
	defs := r.Defs()
	for _, d := range defs {
		if d.Function.Name == "run_shell" {
			t.Fatal("run_shell is advertised to the model in the security profile")
		}
	}
}

func TestSecPlanPreviewRefusesOutOfScope(t *testing.T) {
	_, hooks := testEng(t, []string{"10.0.0.5"})
	plan := secPlanTool(hooks)
	args := map[string]any{"steps": []any{
		map[string]any{"tool": "nmap", "target": "10.0.0.7", "technique": "enum"},
	}}
	if _, err := plan.PreviewSec(args, "", hooks); err == nil {
		t.Fatal("a plan with an out-of-scope step must not reach approval")
	}
	ok := map[string]any{"steps": []any{
		map[string]any{"tool": "nmap", "target": "10.0.0.5", "technique": "enum", "ports": "80,443"},
	}}
	appr, err := plan.PreviewSec(ok, "", hooks)
	if err != nil {
		t.Fatalf("an in-scope plan should preview: %v", err)
	}
	if appr.Kind != KindApprovalPlan {
		t.Fatalf("want kind plan, got %q", appr.Kind)
	}
	if !strings.Contains(appr.Body, "10.0.0.5") {
		t.Fatalf("the preview does not show the step: %q", appr.Body)
	}
}

func TestSecScopeRequestIsNeverAuto(t *testing.T) {
	_, hooks := testEng(t, []string{"10.0.0.5"})
	req := secScopeRequestTool(hooks)
	if !req.NeverAuto {
		t.Fatal("a scope request must never be answered by a flag")
	}
	if !req.NeedsApproval {
		t.Fatal("a scope request must ask a person")
	}
	// A malformed target cannot be requested: the request is validated before
	// a human is asked about it.
	args := map[string]any{"targets": []any{"10.0.0.9; rm -rf /"}, "reason": "more"}
	if _, err := req.PreviewSec(args, "", hooks); err == nil {
		t.Fatal("a malformed target must not preview")
	}
	// A valid addition previews as a question.
	good := map[string]any{"targets": []any{"10.0.0.6"}, "reason": "the client added a staging host"}
	appr, err := req.PreviewSec(good, "", hooks)
	if err != nil {
		t.Fatalf("a valid request should preview: %v", err)
	}
	if appr.Kind != KindApprovalPlan || !strings.Contains(appr.Body, "10.0.0.6") {
		t.Fatalf("preview does not show the change: %+v", appr)
	}
}

func TestSecScopeToolShowsTheAllowedSet(t *testing.T) {
	_, hooks := testEng(t, []string{"10.0.0.5"})
	scope := secScopeTool(hooks)
	res, err := scope.Run(context.Background(), map[string]any{}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("sec_scope: %v", err)
	}
	for _, want := range []string{"10.0.0.5", "techniques", "allowed set", "audit"} {
		if !strings.Contains(res.Output, want) {
			t.Fatalf("sec_scope output is missing %q:\n%s", want, res.Output)
		}
	}
}

func TestParseSteps(t *testing.T) {
	p, err := ParseSteps("e", map[string]any{"steps": []any{
		map[string]any{"tool": "nmap", "target": "10.0.0.5", "technique": "enum"},
		map[string]any{"tool": "httpx", "target": "https://example.com", "technique": "web"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Steps) != 2 || p.Steps[0].ID != 1 || p.Steps[1].ID != 2 {
		t.Fatalf("steps parsed wrong: %+v", p.Steps)
	}
	if _, err := ParseSteps("e", map[string]any{}); err == nil {
		t.Fatal("missing steps must be an error")
	}
}
