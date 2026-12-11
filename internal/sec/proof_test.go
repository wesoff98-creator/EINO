package sec

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A page that reflects the parameter unescaped, and one that escapes it. The
// first is a real reflected XSS, the second is the hard false positive.
func echoServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/raw", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, "<html><body>you searched for %s</body></html>", q)
	})
	mux.HandleFunc("/escaped", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		esc := strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(q)
		fmt.Fprintf(w, "<html><body>you searched for %s</body></html>", esc)
	})
	mux.HandleFunc("/static", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>nothing here</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

// A page whose answer depends on the condition: the real boolean injection.
// A page that answers the same to everything is the false positive.
func diffServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case strings.HasSuffix(id, "'1'='2"):
			fmt.Fprint(w, "<html>no such item</html>")
		default:
			fmt.Fprint(w, "<html>item one, price 20, description a long and stable page</html>")
		}
	})
	mux.HandleFunc("/same", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>one page for every input</html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveEchoConfirmsRealReflection(t *testing.T) {
	srv, g := echoServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofEcho, ProofTarget{URL: srv.URL + "/raw", Param: "q"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("want confirmed, got %s: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed > ProofBudget {
		t.Fatalf("spent %d requests, budget is %d", rec.BudgetUsed, ProofBudget)
	}
	if rec.Replay == "" || !strings.Contains(rec.Replay, "curl") {
		t.Errorf("no replay command: %q", rec.Replay)
	}
	if !rec.Reversible || rec.ReversibleWhy == "" {
		t.Errorf("the record does not declare itself non-destructive")
	}
}

// Escaped output is the classic false positive: the parameter comes back, but
// as text, and nothing executes.
func TestProveEchoRefusesEscapedOutput(t *testing.T) {
	srv, g := echoServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofEcho, ProofTarget{URL: srv.URL + "/escaped", Param: "q"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("escaped output was called %s: %s", rec.Outcome, rec.Observed)
	}
}

func TestProveEchoRefusesPageThatIgnoresTheParameter(t *testing.T) {
	srv, g := echoServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofEcho, ProofTarget{URL: srv.URL + "/static", Param: "q"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("a page that ignores the parameter was called %s: %s", rec.Outcome, rec.Observed)
	}
}

func TestProveDifferentialConfirmsRealInjection(t *testing.T) {
	srv, g := diffServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/item", Param: "id", Value: "1"})
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("want confirmed, got %s: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed > BudgetFor(ProofDifferential) {
		t.Fatalf("spent %d requests, the class allows %d", rec.BudgetUsed, BudgetFor(ProofDifferential))
	}
}

// A page that answers the same to every input must never confirm, however the
// payload is shaped.
func TestProveDifferentialRefusesStaticPage(t *testing.T) {
	srv, g := diffServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/same", Param: "id", Value: "1"})
	if rec.Outcome == OutcomeConfirmed || rec.Outcome == OutcomeLikely {
		t.Fatalf("a static page was called %s: %s", rec.Outcome, rec.Observed)
	}
}

func TestProveBudgetIsHard(t *testing.T) {
	srv, g := echoServer(t)
	p := &Prover{Get: g}
	p.Prove(context.Background(), ProofEcho, ProofTarget{URL: srv.URL + "/raw", Param: "q"})
	if n := atomic.LoadInt32(&g.calls); n > ProofBudget {
		t.Fatalf("%d requests went out; the budget is %d", n, ProofBudget)
	}
}

func TestProveRefusesUnbuiltAndRefusedClasses(t *testing.T) {
	srv, g := echoServer(t)
	p := &Prover{Get: g}
	// Only DoS and destruction are refused in code now. Everything else is a
	// capability the scope file opens; the ones not built yet report that they
	// are not built instead of refusing on the sound of their name.
	for _, class := range []string{ProofDoS, ProofDestroy, ProofDump} {
		rec, err := p.Prove(context.Background(), class, ProofTarget{URL: srv.URL + "/raw", Param: "q"})
		if err == nil && rec.Outcome != OutcomeRefused {
			t.Errorf("%s ran instead of being refused", class)
		}
	}
	if n := atomic.LoadInt32(&g.calls); n != 0 {
		t.Fatalf("%d request(s) went out for refused classes", n)
	}
}

// The scope decides. An open class needs a confirmed scope; a granted class has
// to be named; a refused class is refused even when the file names it.
func TestAllowsProof(t *testing.T) {
	draft := &Guard{Scope: &Scope{}}
	if err := draft.AllowsProof(ProofEcho); err == nil {
		t.Error("an open class ran on a draft scope")
	}
	confirmed := &Guard{Scope: &Scope{Confirmed: true}}
	if err := confirmed.AllowsProof(ProofEcho); err != nil {
		t.Errorf("an open class was refused on a confirmed scope: %v", err)
	}
	if err := confirmed.AllowsProof(ProofTraversal); err == nil {
		t.Error("a read class ran without a grant")
	}
	granted := &Guard{Scope: &Scope{Confirmed: true, PayloadClasses: []string{ProofTraversal}}}
	if err := granted.AllowsProof(ProofTraversal); err != nil {
		t.Errorf("a granted read class was refused: %v", err)
	}
	// A capability the file names is open, and nothing asks a second time.
	opened := &Guard{Scope: &Scope{Confirmed: true, PayloadClasses: []string{ProofShell}}}
	if err := opened.AllowsProof(ProofShell); err != nil {
		t.Errorf("a shell class the scope names was refused: %v", err)
	}
	// DoS and destruction are the only two a scope cannot open.
	for _, class := range []string{ProofDoS, ProofDestroy} {
		bad := &Guard{Scope: &Scope{Confirmed: true, PayloadClasses: []string{class}}}
		if err := bad.AllowsProof(class); err == nil {
			t.Errorf("a scope that names %s opened it", class)
		}
	}
	if err := confirmed.AllowsProof("proof.made-up"); err == nil {
		t.Error("an unknown class was accepted")
	}
}

// The baseline has to be the same page as the failing case. A bare URL on a
// target where id=1 returns a record makes the baseline and the false condition
// identical, which reported a real injection as "no effect".
func TestProveDifferentialUsesTheValueForTheBaseline(t *testing.T) {
	srv, g := diffServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/item", Param: "id", Value: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("want confirmed with a value-built baseline, got %s: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Control.URL, "id=1") {
		t.Fatalf("the baseline did not carry the value: %s", rec.Control.URL)
	}
}

// With no value and no parameter in the URL there is no baseline at all, and
// that must be a refusal, never a quiet "no effect".
func TestProveDifferentialRefusesWithoutABaseline(t *testing.T) {
	srv, g := diffServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/item", Param: "id"})
	if err == nil {
		t.Fatalf("a proof with no baseline ran and reported %s", rec.Outcome)
	}
	if !strings.Contains(err.Error(), "baseline") {
		t.Errorf("the refusal does not explain the missing baseline: %v", err)
	}
	if n := atomic.LoadInt32(&g.calls); n != 0 {
		t.Fatalf("%d request(s) went out before the refusal", n)
	}
}

// Every request gets its own audit line, not one line for the whole proof.
func TestProofLogsOneRecordPerRequest(t *testing.T) {
	srv, g := echoServer(t)
	var seqs []int64
	p := &Prover{Get: g, OnRequest: func(method, url string, status, bytes int, millis int64, err error) int64 {
		seqs = append(seqs, int64(len(seqs)+1))
		return int64(len(seqs))
	}}
	rec, _ := p.Prove(context.Background(), ProofEcho, ProofTarget{URL: srv.URL + "/raw", Param: "q"})
	if len(seqs) != rec.BudgetUsed {
		t.Fatalf("%d requests went out and %d were logged", rec.BudgetUsed, len(seqs))
	}
	if len(rec.AuditSeqs) != len(seqs) {
		t.Fatalf("the record carries %d sequence numbers for %d requests", len(rec.AuditSeqs), len(seqs))
	}
	if rec.BudgetUsed < 2 {
		t.Fatalf("expected at least two requests, got %d", rec.BudgetUsed)
	}
}

// SSTI vectors. The real one evaluates {{7*7}}; the false positives are the
// three ways a page can look like it evaluated when it did not.
func sstiServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	// A Jinja-shaped engine: the expression is replaced by its answer.
	mux.HandleFunc("/engine", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("name")
		rendered := strings.ReplaceAll(q, "{{7*7}}", "49")
		fmt.Fprintf(w, "<html><body>hello %s</body></html>", rendered)
	})
	// Reflection: the expression comes back exactly as it was sent.
	mux.HandleFunc("/reflect", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>hello %s</body></html>", r.URL.Query().Get("name"))
	})
	// A page that already shows 49 for every input, without evaluating anything.
	mux.HandleFunc("/forty-nine", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>hello 49 guests, room 49</body></html>")
	})
	// The hard one: the page shows 49 for every visitor and reflects the input
	// too. A bare "49" in the response proves nothing here; only the number
	// sitting next to our token does.
	mux.HandleFunc("/forty-nine-reflect", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>hello 49 guests, room 49 <input value=\"%s\"></body></html>", r.URL.Query().Get("name"))
	})
	// An engine that evaluates a different syntax and echoes ours untouched.
	mux.HandleFunc("/other-engine", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("name")
		fmt.Fprintf(w, "<html><body>hello %s</body></html>", strings.ReplaceAll(q, "${7*7}", "49"))
	})
	// Renders our expression only on the second request for the same value.
	var late int32
	mux.HandleFunc("/late", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("name")
		if strings.Contains(q, "{{7*7}}") && atomic.AddInt32(&late, 1) > 1 {
			fmt.Fprintf(w, "<html><body>hello %s</body></html>", strings.ReplaceAll(q, "{{7*7}}", "49"))
			return
		}
		fmt.Fprintf(w, "<html><body>hello %s</body></html>", q)
	})
	// Evaluated once and not again: not a stable effect.
	var hits int32
	mux.HandleFunc("/once", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("name")
		if strings.Contains(q, "{{7*7}}") && atomic.AddInt32(&hits, 1) == 1 {
			fmt.Fprintf(w, "<html><body>hello %s</body></html>", strings.ReplaceAll(q, "{{7*7}}", "49"))
			return
		}
		fmt.Fprintf(w, "<html><body>hello %s</body></html>", q)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveSSTIConfirmsARealTemplateEngine(t *testing.T) {
	srv, g := sstiServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofSSTI, ProofTarget{URL: srv.URL + "/engine?name=world", Param: "name", Value: "world"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed != 3 {
		t.Fatalf("used %d request(s), want 3", rec.BudgetUsed)
	}
	if !strings.Contains(rec.Replay, "curl") {
		t.Fatal("the record carries no replay command")
	}
}

func TestProveSSTIDoesNotConfirmAReflectedExpression(t *testing.T) {
	srv, g := sstiServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofSSTI, ProofTarget{URL: srv.URL + "/reflect?name=world", Param: "name", Value: "world"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a reflected expression was confirmed: %s", rec.Observed)
	}
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
}

// The hard false positive: the page shows 49 for every input. The token is what
// separates a real evaluation from a page that happens to contain the number.
func TestProveSSTIDoesNotConfirmAPageThatAlreadyShowsTheNumber(t *testing.T) {
	srv, g := sstiServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofSSTI, ProofTarget{URL: srv.URL + "/forty-nine?name=world", Param: "name", Value: "world"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a page that always shows 49 was confirmed: %s", rec.Observed)
	}
}

func TestProveSSTIDoesNotConfirmAPageThatShowsTheNumberAndReflects(t *testing.T) {
	srv, g := sstiServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofSSTI, ProofTarget{URL: srv.URL + "/forty-nine-reflect?name=world", Param: "name", Value: "world"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a page that shows 49 anyway and reflects the input was confirmed: %s", rec.Observed)
	}
}

func TestProveSSTIDoesNotConfirmAnEngineThatEvaluatesSomethingElse(t *testing.T) {
	srv, g := sstiServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofSSTI, ProofTarget{URL: srv.URL + "/other-engine?name=world", Param: "name", Value: "world"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("an engine that evaluates a different syntax was confirmed: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, "reflected and not evaluated") {
		t.Fatalf("the record does not say the expression came back as sent: %s", rec.Observed)
	}
}

// Renders only on the second request: the answer is not there when the payload
// is sent, so within the three-request budget it is not proof. The record says
// what was seen instead of guessing.
func TestProveSSTIDoesNotConfirmAnEngineThatRendersLate(t *testing.T) {
	srv, g := sstiServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofSSTI, ProofTarget{URL: srv.URL + "/late?name=world", Param: "name", Value: "world"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a late render was confirmed: %s", rec.Observed)
	}
}

func TestProveSSTIDoesNotConfirmAnAnswerThatDoesNotRepeat(t *testing.T) {
	srv, g := sstiServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofSSTI, ProofTarget{URL: srv.URL + "/once?name=world", Param: "name", Value: "world"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("an answer that did not repeat was confirmed: %s", rec.Observed)
	}
}

// Redirect vectors: one parameter that decides the destination, and the four
// ways a redirect looks open when it is not.
func redirectServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/r/open", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	// A login redirect: absolute, on the target's own host, the commonest way a
	// parameter that looks like it controls the destination does not.
	mux.HandleFunc("/r/login", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/login?from=account", http.StatusFound)
	})
	mux.HandleFunc("/r/rel", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/home/dashboard", http.StatusFound)
	})
	mux.HandleFunc("/r/lookalike", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://eino-canary.example.evil.test/x", http.StatusFound)
	})
	mux.HandleFunc("/r/userinfo", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://eino-canary.example@evil.test/x", http.StatusFound)
	})
	// The parameter is validated against an allowlist the way a real app does it.
	mux.HandleFunc("/r/validated", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if u, err := url.Parse(next); err == nil && u.Host == "app.example.com" {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	// Points at our canary once and then stops: not a stable destination.
	var flaky int32
	mux.HandleFunc("/r/flaky", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if strings.Contains(next, canaryHost) && atomic.AddInt32(&flaky, 1) == 1 {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	mux.HandleFunc("/r/none", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>no redirect here</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveRedirectConfirmsAParameterThatDecidesTheLocation(t *testing.T) {
	srv, g := redirectServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofRedirect, ProofTarget{URL: srv.URL + "/r/open?next=%2Fhome", Param: "next", Value: "/home"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed != 3 {
		t.Fatalf("used %d request(s), want 3", rec.BudgetUsed)
	}
	if !strings.Contains(rec.Replay, "curl -sSi") {
		t.Fatalf("the replay does not show the Location: %s", rec.Replay)
	}
}

func TestProveRedirectRefusesALoginRedirect(t *testing.T) {
	srv, g := redirectServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofRedirect, ProofTarget{URL: srv.URL + "/r/login?next=%2Fhome", Param: "next", Value: "/home"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "not to our canary") {
		t.Fatalf("the record does not say where it went: %s", rec.Observed)
	}
}

func TestProveRedirectRefusesARelativeLocation(t *testing.T) {
	srv, g := redirectServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofRedirect, ProofTarget{URL: srv.URL + "/r/rel?next=%2Fhome", Param: "next", Value: "/home"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "relative path") {
		t.Fatalf("the record does not say the Location was relative: %s", rec.Observed)
	}
}

// A host that only looks like ours: a suffix, and a userinfo trick that puts
// our name before an @ so the real host is somewhere else.
func TestProveRedirectRefusesALookalikeHost(t *testing.T) {
	srv, g := redirectServer(t)
	for path, want := range map[string]string{
		"/r/lookalike": "only looks like our canary",
		"/r/userinfo":  "evil.test",
	} {
		p := &Prover{Get: g}
		rec, _ := p.Prove(context.Background(), ProofRedirect, ProofTarget{URL: srv.URL + path + "?next=%2Fhome", Param: "next", Value: "/home"})
		if rec.Outcome == OutcomeConfirmed {
			t.Fatalf("%s: a lookalike host was confirmed: %s", path, rec.Observed)
		}
		if !strings.Contains(rec.Observed, want) {
			t.Fatalf("%s: the record does not say %q: %s", path, want, rec.Observed)
		}
	}
}

func TestProveRedirectRefusesAValidatedParameter(t *testing.T) {
	srv, g := redirectServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofRedirect, ProofTarget{URL: srv.URL + "/r/validated?next=%2Fhome", Param: "next", Value: "/home"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a validated parameter was confirmed: %s", rec.Observed)
	}
}

func TestProveRedirectDoesNotConfirmADestinationThatDoesNotRepeat(t *testing.T) {
	srv, g := redirectServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofRedirect, ProofTarget{URL: srv.URL + "/r/flaky?next=%2Fhome", Param: "next", Value: "/home"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a redirect that happened once was confirmed: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, "not on the repeat") {
		t.Fatalf("the record does not say the repeat disagreed: %s", rec.Observed)
	}
}

func TestProveRedirectRefusesAPageThatDoesNotRedirect(t *testing.T) {
	srv, g := redirectServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofRedirect, ProofTarget{URL: srv.URL + "/r/none?next=%2Fhome", Param: "next", Value: "/home"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "no Location") {
		t.Fatalf("the record does not say there was no Location: %s", rec.Observed)
	}
}

// CORS vectors: the real one, and the three shapes that are not a finding.
func corsServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/c/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		fmt.Fprint(w, `{"account":"ours"}`)
	})
	mux.HandleFunc("/c/nocred", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		fmt.Fprint(w, `{"account":"ours"}`)
	})
	mux.HandleFunc("/c/wildcard", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		fmt.Fprint(w, `{"public":true}`)
	})
	mux.HandleFunc("/c/preflight", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// The real request is refused the header, so a browser drops it.
		fmt.Fprint(w, `{"account":"ours"}`)
	})
	mux.HandleFunc("/c/fixed", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		fmt.Fprint(w, `{"account":"ours"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveCORSConfirmsEchoedOriginWithCredentials(t *testing.T) {
	srv, g := corsServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofCORS, ProofTarget{URL: srv.URL + "/c/ok", Param: "q"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed != 3 {
		t.Fatalf("used %d request(s), want 3", rec.BudgetUsed)
	}
	if got := rec.Response.Headers["Access-Control-Allow-Credentials"]; got != "true" {
		t.Fatalf("the record does not carry the header it read: %q", got)
	}
}

func TestProveCORSRefusesAnEchoWithoutCredentials(t *testing.T) {
	srv, g := corsServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofCORS, ProofTarget{URL: srv.URL + "/c/nocred", Param: "q"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "Allow-Credentials is not true") {
		t.Fatalf("the record does not say why: %s", rec.Observed)
	}
}

func TestProveCORSRefusesAWildcard(t *testing.T) {
	srv, g := corsServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofCORS, ProofTarget{URL: srv.URL + "/c/wildcard", Param: "q"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "wildcard") {
		t.Fatalf("the record does not name the wildcard: %s", rec.Observed)
	}
}

// The preflight passes and the real request does not: a browser drops it, so it
// is not a finding. The proof asks with the real request, which is why.
func TestProveCORSRefusesAPreflightThatPassesWhileTheRequestIsBlocked(t *testing.T) {
	srv, g := corsServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofCORS, ProofTarget{URL: srv.URL + "/c/preflight", Param: "q"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a preflight-only allowance was confirmed: %s", rec.Observed)
	}
}

func TestProveCORSRefusesAFixedOrigin(t *testing.T) {
	srv, g := corsServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofCORS, ProofTarget{URL: srv.URL + "/c/fixed", Param: "q"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "not our origin") {
		t.Fatalf("the record does not say the origin was someone else's: %s", rec.Observed)
	}
}

// juiceShaped answers like a search page: the baseline finds nothing, an
// injected-true condition finds everything, an injected-false one finds
// nothing. The bare-quote context does not differentiate there; the two-paren
// one does. The class has to reach it and stop.
func TestProveDifferentialFindsTheContextThatDifferentiates(t *testing.T) {
	var n int32
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		q := r.URL.Query().Get("q")
		switch {
		case strings.Contains(q, "')) OR 1=1--"):
			fmt.Fprint(w, "<html>"+strings.Repeat("<li>product</li>", 56)+"</html>")
		case strings.Contains(q, "' AND '1'='1"):
			fmt.Fprint(w, "<html></html>")
		default:
			fmt.Fprint(w, "<html></html>")
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, err := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/search", Param: "q", Value: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("want confirmed, got %s: %s", rec.Outcome, rec.Observed)
	}
	if rec.Context != "paren2" {
		t.Fatalf("want the paren2 context, got %q (tried %v)", rec.Context, rec.Contexts)
	}
	if len(rec.Contexts) != 2 || rec.Contexts[0] != "quote" || rec.Contexts[1] != "paren2" {
		t.Fatalf("contexts tried = %v, want quote then paren2", rec.Contexts)
	}
	// baseline + two for the first context + two for the second, then the two
	// stability repeats, and nothing after the hit.
	if got := atomic.LoadInt32(&n); got != 7 {
		t.Fatalf("%d requests went out; the run should stop at the hit after 7", got)
	}
}

// A page that never differentiates must say which contexts it tried, not just
// "no effect".
func TestProveDifferentialNamesTheContextsItTried(t *testing.T) {
	srv, g := diffServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/same", Param: "id", Value: "1"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("want no_effect, got %s", rec.Outcome)
	}
	if len(rec.Contexts) != len(injectionContexts) {
		t.Fatalf("tried %d contexts, the set has %d: %v", len(rec.Contexts), len(injectionContexts), rec.Contexts)
	}
	if rec.Context != "" {
		t.Fatalf("a context was named as the hit on a page that never differentiates: %q", rec.Context)
	}
	for _, name := range rec.Contexts {
		if !strings.Contains(rec.Observed, name) {
			t.Errorf("the record does not name %q: %s", name, rec.Observed)
		}
	}
	if !strings.Contains(rec.Observed, "no context differentiated") {
		t.Errorf("the record does not say none differentiated: %s", rec.Observed)
	}
	if want := 1 + 2*len(injectionContexts); rec.BudgetUsed != want {
		t.Errorf("spent %d requests walking %d contexts, want %d", rec.BudgetUsed, len(injectionContexts), want)
	}
}

// A page that echoes the value back answers differently for every payload and
// matches the baseline for neither. That is a reflection, not an injection, and
// the relaxed "one side matches the baseline" rule must not confirm it.
func TestProveDifferentialDoesNotMistakeReflectionForInjection(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html>results for %s</html>", r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/echo", Param: "q", Value: "x"})
	if rec.Outcome == OutcomeConfirmed || rec.Outcome == OutcomeLikely {
		t.Fatalf("a reflected value was called %s: %s", rec.Outcome, rec.Observed)
	}
}

// The real search page: the value itself matches one row, the injected-true
// condition matches all of them, the injected-false one matches none. Neither
// side equals the baseline, and that is still an injection: flipping the
// condition is what changed the answer.
func TestProveDifferentialConfirmsWhenNeitherSideMatchesTheBaseline(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch {
		case strings.Contains(q, "')) OR 1=1--"):
			fmt.Fprint(w, `{"data":[`+strings.Repeat(`{"id":1},`, 56)+`]}`)
		case strings.Contains(q, "')) OR 1=2--"):
			fmt.Fprint(w, `{"data":[]}`)
		default:
			fmt.Fprint(w, `{"data":[{"id":1,"name":"Apple Juice"}]}`)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/search", Param: "q", Value: "1"})
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("want confirmed, got %s: %s", rec.Outcome, rec.Observed)
	}
	if rec.Context != "paren2" {
		t.Fatalf("want paren2, got %q", rec.Context)
	}
}

// The other half of the same rule: a page that echoes the value twice and
// changes nothing else must not confirm, even though the two answers differ.
func TestProveDifferentialStripsTheEchoBeforeCallingItADifference(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><input value="%s"><p>no results for %s</p></html>`, q, q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/echo", Param: "q", Value: "1"})
	if rec.Outcome == OutcomeConfirmed || rec.Outcome == OutcomeLikely {
		t.Fatalf("an echoed value was called %s: %s", rec.Outcome, rec.Observed)
	}
}

// fpCorpusServer is Main's false-positive corpus, in Go: four endpoints, none of
// them injectable, each differing between the two payloads for a reason that is
// not the condition.
func fpCorpusServer(t *testing.T) *httptest.Server {
	t.Helper()
	nonce := func() string {
		b := make([]byte, 6)
		for i := range b {
			b[i] = byte('a' + (i*7+int(time.Now().UnixNano()%97))%26)
		}
		return string(b) + fmt.Sprint(time.Now().UnixNano())
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/stable", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body><h1>shop</h1><p>42 products</p></body></html>")
	})
	mux.HandleFunc("/stableecho", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body><h1>shop</h1><p>results for %s</p></body></html>", html.EscapeString(r.URL.Query().Get("q")))
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body><h1>shop</h1><p>session %s</p></body></html>", nonce())
	})
	mux.HandleFunc("/nonceecho", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body><h1>shop</h1><p>session %s</p><p>results for %s</p></body></html>", nonce(), html.EscapeString(r.URL.Query().Get("q")))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// None of these four may produce a finding. /nonce is the one that matters most:
// it never reads the parameter at all, and it differs between two identical
// requests, so only a stability check can keep it out.
func TestProveDifferentialDoesNotFireOnTheFalsePositiveCorpus(t *testing.T) {
	srv := fpCorpusServer(t)
	cases := []struct{ path, want string }{
		{"/stable", OutcomeNoEffect},
		{"/stableecho", OutcomeNoEffect},
		{"/nonce", OutcomeInconclusive},
		{"/nonceecho", OutcomeInconclusive},
	}
	for _, c := range cases {
		p := &Prover{Get: HTTPGet{}}
		rec, _ := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + c.path, Param: "q", Value: "1"})
		if rec.Outcome == OutcomeConfirmed || rec.Outcome == OutcomeLikely {
			t.Errorf("%s was called %s: %s", c.path, rec.Outcome, rec.Observed)
		}
		if rec.Outcome != c.want {
			t.Errorf("%s: outcome %s, want %s: %s", c.path, rec.Outcome, c.want, rec.Observed)
		}
	}
}

// The unstable page has to say why it is not a clean result, and it must not be
// reported as no_effect either: the class could not tell, and that is different
// from "nothing there".
func TestProveDifferentialSaysThePageIsNotStable(t *testing.T) {
	srv := fpCorpusServer(t)
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/nonce", Param: "q", Value: "1"})
	if rec.Outcome != OutcomeInconclusive {
		t.Fatalf("want inconclusive, got %s: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "changes between two identical requests") {
		t.Fatalf("the record does not say the page is unstable: %s", rec.Observed)
	}
	if rec.Context != "quote" {
		t.Fatalf("the record does not name the context it stopped at: %q", rec.Context)
	}
}

// Main's corpus escapes the reflected value the Python way: &#x27; for a quote,
// not Go's &#39;. A strip that only knows one escaping leaves the two bodies
// different and calls a reflected page injectable, which is exactly what the
// shipped binary did while printing "91 bytes and 91 bytes ... still differ".
func TestProveDifferentialStripsThePythonEscapedEcho(t *testing.T) {
	esc := func(s string) string {
		r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "'", "&#x27;", "\"", "&quot;")
		return r.Replace(s)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/stableecho", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body><p>results for %s</p></body></html>", esc(r.URL.Query().Get("q")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofDifferential, ProofTarget{URL: srv.URL + "/stableecho", Param: "q", Value: "1"})
	if rec.Outcome == OutcomeConfirmed || rec.Outcome == OutcomeLikely {
		t.Fatalf("a python-escaped echo was called %s: %s", rec.Outcome, rec.Observed)
	}
}

// An import that finds nothing must not be confirmable: an engagement with no
// targets fails every later command one at a time instead of saying so once.
func TestConfirmRefusesADraftWithNoTargets(t *testing.T) {
	dir := t.TempDir()
	d := &Draft{Scope: Scope{Engagement: "empty"}}
	if _, err := ConfirmDraft(dir, d, ConfirmOpts{HumanConfirmed: true, By: "test", Now: time.Now()}); err == nil {
		t.Fatal("a draft with no targets was confirmed")
	} else if !strings.Contains(err.Error(), "no targets") {
		t.Fatalf("the refusal does not say why: %v", err)
	}
}

// The list a signature carries is the whole permission. This is the defect that
// let a class the scope never named run and store a finding: the open-by-default
// set decided what went into the list, and then bypassed it.
func TestConfirmedScopeListIsTheWholePermission(t *testing.T) {
	now := time.Now()
	sc := &Scope{
		Engagement: "narrow", AuthorizedBy: "Ahmed", Targets: []string{"127.0.0.1"},
		Techniques: []string{TechWeb}, PayloadClasses: []string{ProofBOLA}, Confirmed: true, ConfirmedBy: "Ahmed",
		StartsAt: now.Add(-time.Hour).Format(time.RFC3339), EndsAt: now.Add(time.Hour).Format(time.RFC3339),
	}
	g := &Guard{Scope: sc}
	if err := g.AllowsProof(ProofBOLA); err != nil {
		t.Fatalf("the class the signature names was refused: %v", err)
	}
	for _, class := range []string{ProofAuthz, ProofEcho, ProofDifferential} {
		err := g.AllowsProof(class)
		if err == nil {
			t.Fatalf("%s ran under a scope that names only proof.bola", class)
		}
		if !strings.Contains(err.Error(), class) || !strings.Contains(err.Error(), ProofBOLA) {
			t.Fatalf("the refusal does not name the class and the list: %v", err)
		}
	}
}

// A confirmed scope that names nothing still allows an open class, because that
// is what a bare confirm wrote into the file.
func TestConfirmedScopeWithNoListStillAllowsOpenClasses(t *testing.T) {
	now := time.Now()
	sc := &Scope{
		Engagement: "wide", AuthorizedBy: "Ahmed", Targets: []string{"127.0.0.1"},
		Techniques: []string{TechWeb}, Confirmed: true, ConfirmedBy: "Ahmed",
		StartsAt: now.Add(-time.Hour).Format(time.RFC3339), EndsAt: now.Add(time.Hour).Format(time.RFC3339),
	}
	g := &Guard{Scope: sc}
	if err := g.AllowsProof(ProofEcho); err != nil {
		t.Fatalf("an open class was refused by a confirmed scope with no list: %v", err)
	}
	// A granted class still has to be named.
	if err := g.AllowsProof(ProofTraversal); err == nil {
		t.Fatal("a granted class ran without being named")
	}
}

// Naming one granted class opens that class and not its neighbour.
func TestNamingOneGrantedClassRefusesTheOther(t *testing.T) {
	now := time.Now()
	sc := &Scope{
		Engagement: "grant", AuthorizedBy: "Ahmed", Targets: []string{"127.0.0.1"},
		Techniques: []string{TechWeb}, PayloadClasses: []string{ProofTraversal}, Confirmed: true, ConfirmedBy: "Ahmed",
		StartsAt: now.Add(-time.Hour).Format(time.RFC3339), EndsAt: now.Add(time.Hour).Format(time.RFC3339),
	}
	g := &Guard{Scope: sc}
	if err := g.AllowsProof(ProofTraversal); err != nil {
		t.Fatalf("the named granted class was refused: %v", err)
	}
	if err := g.AllowsProof(ProofSSRF); err == nil {
		t.Fatal("an unnamed granted class ran")
	}
	// And an open class is refused too: the list is the permission.
	if err := g.AllowsProof(ProofEcho); err == nil {
		t.Fatal("an open class ran under a scope that names only a granted class")
	}
}

// Techniques that cannot run a proof leave the class list empty rather than
// naming fifteen classes the engagement can never use.
func TestScopeNamingOnlyReconGetsNoProofClasses(t *testing.T) {
	now := time.Now()
	d := &Draft{Scope: Scope{Engagement: "recon only", Targets: []string{"127.0.0.1"}, Techniques: []string{TechRecon},
		StartsAt: now.Add(-time.Hour).Format(time.RFC3339), EndsAt: now.Add(time.Hour).Format(time.RFC3339)}}
	dir := t.TempDir()
	sc, err := ConfirmDraft(dir, d, ConfirmOpts{By: "Ahmed", HumanConfirmed: true, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if len(sc.PayloadClasses) != 0 {
		t.Fatalf("a recon-only scope named %d proof classes: %v", len(sc.PayloadClasses), sc.PayloadClasses)
	}
}

// A server error on the other account's request is not a refusal. Scoring it as
// "no effect" would call a vulnerable endpoint safe whenever the target breaks
// on our request shape, which is the false negative this tool exists to avoid.
type brokenServerGet struct{}

func (b *brokenServerGet) Get(ctx context.Context, url string) (HTTPResult, error) {
	// The anonymous control is a plain refusal.
	return HTTPResult{URL: url, Status: 403, Body: "denied"}, nil
}

func (b *brokenServerGet) GetWith(ctx context.Context, url string, opts GetOptions) (HTTPResult, error) {
	// The request carrying the asking account's session breaks the server.
	return HTTPResult{URL: url, Status: 500, Body: "<html>Internal Server Error</html>"}, nil
}

func TestBolaTreatsAServerErrorAsInconclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mallory.session")
	body := "Cookie: JSESSIONID=abc\nX-Eino-Self: mallory\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err := (&Prover{Get: &brokenServerGet{}}).Prove(context.Background(), ProofBOLA, ProofTarget{
		URL: "http://shop.example/orders/42", Value: "42", SessionA: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeInconclusive {
		t.Fatalf("a 500 on the asking session scored %q, want %q: %s", rec.Outcome, OutcomeInconclusive, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "cannot tell") {
		t.Fatalf("the record does not say why the run cannot decide: %q", rec.Observed)
	}
}

// A page that answers a real account differently from a made-up one, and a page
// that answers everything the same. The first is user enumeration; the second is
// the false positive.
func enumServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/forgot", func(w http.ResponseWriter, r *http.Request) {
		email := r.URL.Query().Get("email")
		if email == "admin@example.test" {
			fmt.Fprint(w, `<html><body><form><input name="answer"><p>security question: your first pet</p></form></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>{} </body></html>`)
	})
	mux.HandleFunc("/same", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>one answer for every identity</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveEnumerationConfirmsARealAccountAgainstAMadeUpOne(t *testing.T) {
	srv, g := enumServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofEnum, ProofTarget{URL: srv.URL + "/forgot", Param: "email",
		Value: "admin@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("want confirmed, got %s: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed > BudgetFor(ProofEnum) {
		t.Fatalf("spent %d requests, budget is %d", rec.BudgetUsed, BudgetFor(ProofEnum))
	}
	if !rec.Reversible || rec.ReversibleWhy == "" {
		t.Error("the record does not declare itself non-destructive")
	}
}

func TestProveEnumerationRefusesWhenEveryIdentityIsAnsweredAlike(t *testing.T) {
	srv, g := enumServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofEnum, ProofTarget{URL: srv.URL + "/same", Param: "email",
		Value: "admin@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("want no_effect, got %s: %s", rec.Outcome, rec.Observed)
	}
}

func TestProveEnumerationRefusesASearchBox(t *testing.T) {
	// A search box answers a real term and a made-up one differently because it
	// is a search box. Calling that enumeration would make every content-bearing
	// parameter a finding, so the class refuses a parameter that is not an
	// identity by name.
	srv, g := enumServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofEnum, ProofTarget{URL: srv.URL + "/forgot", Param: "q",
		Value: "apple"})
	if err == nil {
		t.Fatal("a search parameter must be refused, not tested")
	}
	if rec.Outcome != OutcomeRefused {
		t.Fatalf("want refused, got %s", rec.Outcome)
	}
	if !strings.Contains(rec.Observed, "names an identity") {
		t.Fatalf("the refusal must say why: %s", rec.Observed)
	}
}

func TestProveEnumerationRefusesWithoutAKnownIdentity(t *testing.T) {
	srv, g := enumServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofEnum, ProofTarget{URL: srv.URL + "/forgot", Param: "email"})
	if err == nil || rec.Outcome != OutcomeRefused {
		t.Fatalf("without a known identity the class must refuse: outcome %s err %v", rec.Outcome, err)
	}
}
