package sec

import (
	"strings"
	"testing"
)

func TestAfterADiscoveryOnlyAProofOnAFoundParameterRuns(t *testing.T) {
	p := NewPlaybook()
	p.ObserveDiscovery("http://h/a?x=1", []string{"year", "verbose"})

	// Anything that is not a proof is refused, and the refusal names what the
	// page actually offered.
	if ok, why := p.Check("sec_crawl", map[string]any{"url": "http://h/"}); ok {
		t.Fatal("a crawl after a discovery must not run")
	} else if !strings.Contains(why, "year") || !strings.Contains(why, "verbose") {
		t.Fatalf("the refusal must name the parameters found, got %q", why)
	}
	// A parameter the page never offered is refused: that is the invented
	// finding in tool-call form.
	if ok, why := p.Check("sec_proof", map[string]any{"param": "q", "why": "proving q"}); ok {
		t.Fatal("a parameter that was not on the page must not be proved")
	} else if !strings.Contains(why, "year") {
		t.Fatalf("refusal must list the real parameters, got %q", why)
	}
	// A proof with no reason is refused, and the refusal asks for the reason.
	if ok, why := p.Check("sec_proof", map[string]any{"param": "year", "why": ""}); ok {
		t.Fatal("a proof that does not say why must not run")
	} else if !strings.Contains(why, "why") {
		t.Fatalf("refusal must ask for the reason, got %q", why)
	}
	// Naming the parameter in the reason is the whole requirement.
	if ok, _ := p.Check("sec_proof", map[string]any{"param": "year", "why": "proving year because the filter posts it"}); !ok {
		t.Fatal("a proof that names the parameter and the reason must run")
	}
}

func TestAConfirmationEndsTheTurn(t *testing.T) {
	p := NewPlaybook()
	p.ObserveDiscovery("http://h/a", []string{"year", "verbose", "path"})
	p.ObserveProof("year", ProofDifferential, OutcomeConfirmed)

	if !p.Done() {
		t.Fatal("a confirmation must end the turn: the answer is in")
	}
	sum := p.Summary()
	for _, want := range []string{"http://h/a", "year", "verbose", "path", "1 proof attempted", "1 confirmed", "confirmed year"} {
		if !strings.Contains(sum, want) {
			t.Fatalf("summary %q is missing %q", sum, want)
		}
	}
}

func TestTheTurnBudgetIsTheParametersFoundAndItEndsTheTurnByItself(t *testing.T) {
	p := NewPlaybook()
	p.ObserveDiscovery("http://h/a", []string{"year", "verbose"})
	if p.TurnBudget() != 2+PlaybookSlack {
		t.Fatalf("budget = %d, want %d", p.TurnBudget(), 2+PlaybookSlack)
	}
	for i := 0; i <= p.TurnBudget(); i++ {
		p.ObserveTurn()
	}
	if !p.Done() {
		t.Fatal("the turn must end when the budget is spent, without asking the model")
	}
	if !strings.Contains(p.Summary(), "turn budget") {
		t.Fatalf("summary must say why it ended: %q", p.Summary())
	}
}

func TestAPageWithNoInputsIsAnEndStateNotADeadEnd(t *testing.T) {
	p := NewPlaybook()
	p.ObserveDiscovery("http://h/clean", nil)
	if !p.Done() {
		t.Fatal("a page with nothing to inject into ends the turn")
	}
	if !strings.Contains(p.Summary(), "nothing to prove") {
		t.Fatalf("summary: %q", p.Summary())
	}
}

func TestProvingEveryParameterWithoutAConfirmationEndsTheTurn(t *testing.T) {
	p := NewPlaybook()
	p.ObserveDiscovery("http://h/a", []string{"year"})
	p.ObserveProof("year", ProofDifferential, OutcomeNoEffect)
	if !p.Done() {
		t.Fatal("after the last parameter there is nothing left to try")
	}
	if !strings.Contains(p.Summary(), "none of them confirmed") {
		t.Fatalf("summary: %q", p.Summary())
	}
}

func TestADisabledPlaybookAllowsEverything(t *testing.T) {
	p := NewPlaybook()
	p.Disable()
	p.ObserveDiscovery("http://h/a", []string{"year"})
	if ok, _ := p.Check("sec_crawl", map[string]any{}); !ok {
		t.Fatal("a disabled playbook must not refuse anything")
	}
	if p.Done() || p.Summary() != "" {
		t.Fatal("a disabled playbook has no end state and no summary")
	}
}

func TestTheSameParameterIsNotProvedTwice(t *testing.T) {
	p := NewPlaybook()
	p.ObserveDiscovery("http://h/a", []string{"year", "verbose"})
	p.ObserveProof("year", ProofDifferential, OutcomeNoEffect)
	if ok, why := p.Check("sec_proof", map[string]any{"param": "year", "why": "proving year again"}); ok {
		t.Fatal("the same parameter must not be proved twice while another is left")
	} else if !strings.Contains(why, "verbose") {
		t.Fatalf("the refusal must name what is left, got %q", why)
	}
}

func TestTheLayerOnlyTakesTheCallAfterTwoDeclines(t *testing.T) {
	p := NewPlaybook()
	p.ObserveDiscovery("http://h/a", []string{"year"})
	if p.FallbackDue() {
		t.Fatal("the layer must not act before the model has been asked")
	}
	p.ObserveDecline()
	if p.FallbackDue() {
		t.Fatal("one decline is not enough: the model gets a second ask")
	}
	p.ObserveDecline()
	if !p.FallbackDue() {
		t.Fatal("after two declines the layer takes the call")
	}
}

func TestTheFallbackOrderIsDeclaredAndAlphabetical(t *testing.T) {
	want := []string{ProofCMDI, ProofCORS, ProofDifferential, ProofEcho, ProofRedirect, ProofSSTI, ProofTraversal}
	if len(FallbackClassOrder) != len(want) {
		t.Fatalf("order has %d classes, want %d", len(FallbackClassOrder), len(want))
	}
	for i := range want {
		if FallbackClassOrder[i] != want[i] {
			t.Fatalf("position %d is %s, want %s: the order is declared, not tuned", i, FallbackClassOrder[i], want[i])
		}
	}
}

func TestAClassAlreadyTriedOnThatParameterIsNotRetried(t *testing.T) {
	p := NewPlaybook()
	p.ObserveDiscovery("http://h/a", []string{"year"})
	p.ObserveProof("year", ProofDifferential, OutcomeNoEffect)
	if !p.TriedClass("year", ProofDifferential) {
		t.Fatal("a class that ran on that parameter must be known as tried")
	}
	if p.TriedClass("year", ProofEcho) {
		t.Fatal("a class that never ran must not be marked tried")
	}
}

// Coverage completion asks the playbook which declared classes the log holds no
// answer for. A class the model already answered is never in the list, and a
// parameter that already confirmed is left alone entirely.
func TestUntriedClassesAndConfirmedOn(t *testing.T) {
	p := NewPlaybook()
	p.ObserveDiscovery("http://h/a", []string{"q", "r"})
	order := []string{"proof.echo", "proof.differential", "proof.ssti"}

	p.ObserveProof("q", "proof.echo", OutcomeNoEffect)
	if got := p.UntriedClasses("q", order); len(got) != 2 || got[0] != "proof.differential" {
		t.Fatalf("untried on q = %v, want the two classes the log has no answer for", got)
	}
	if p.ConfirmedOn("q") {
		t.Fatal("q must not read as confirmed")
	}

	p.ObserveProof("r", "proof.ssti", OutcomeConfirmed)
	if p.ConfirmedOn("r") != true {
		t.Fatal("r confirmed, so coverage completion must leave it alone")
	}
	if got := p.UntriedClasses("q", order); len(got) != 2 {
		t.Fatalf("a confirmation on r changed the untried list on q: %v", got)
	}
	for _, class := range p.UntriedClasses("q", order) {
		if class == "proof.echo" {
			t.Fatal("the class the model already answered came back in the untried list")
		}
	}
}
