package agent

import (
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// The signature is the approval. A session with a signed scope builds the plan
// from that scope and runs it without a second question, without a flag and
// without a person at the keyboard.
func TestSignedScopeApprovesThePlanWithNoFlag(t *testing.T) {
	dir := t.TempDir()
	eng := writeSecScope(t, dir, []string{"127.0.0.1"})
	s := New(&config.Config{}, nil, tools.New(), dir)
	s.Policy = &tools.Policy{Mode: tools.ModeAsk, Interactive: true}
	s.AttachSecurity(eng)

	if !s.ensurePlan() {
		t.Fatal("a signed scope did not produce a runnable plan")
	}
	if s.Plan == nil || !s.Plan.Approved {
		t.Fatalf("the plan was not approved: %+v", s.Plan)
	}
	if len(s.Plan.Steps) == 0 {
		t.Fatal("the approved plan has no steps")
	}
	for _, st := range s.Plan.Steps {
		if st.Target != "127.0.0.1" {
			t.Fatalf("the plan left the signed target: %q", st.Target)
		}
		if st.ProofClass == "dos" || st.ProofClass == "destroy" {
			t.Fatalf("the plan approved a refused class: %q", st.ProofClass)
		}
	}
}

// The plan is built from the scope, so it can never be wider than the signature.
func TestPlanFromScopeCarriesOnlySignedTargets(t *testing.T) {
	dir := t.TempDir()
	eng := writeSecScope(t, dir, []string{"127.0.0.1"})
	s := New(&config.Config{}, nil, tools.New(), dir)
	s.AttachSecurity(eng)
	if !s.ensurePlan() {
		t.Fatal("no plan")
	}
	for _, st := range s.Plan.Steps {
		if strings.Contains(st.Target, "example.com") {
			t.Fatalf("the plan invented a target: %q", st.Target)
		}
	}
}
