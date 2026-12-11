package sec

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---- command injection by delay ----

// cmdServer sleeps only when the payload is in the value, which is the real
// case: the delay is caused by the shell running our sleep.
func cmdServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/cmd", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("host"), "sleep 1") {
			time.Sleep(1000 * time.Millisecond)
		}
		fmt.Fprint(w, "<html><body>ping ok</body></html>")
	})
	// A page that takes a fixed second for everyone: the hard false positive.
	mux.HandleFunc("/always-slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1000 * time.Millisecond)
		fmt.Fprint(w, "<html><body>slow but honest</body></html>")
	})
	// A page whose control answers are far apart: the network explains it.
	var n int32
	mux.HandleFunc("/jittery", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("host"), "sleep 1") {
			time.Sleep(1000 * time.Millisecond)
			fmt.Fprint(w, "<html><body>ping ok</body></html>")
			return
		}
		if atomic.AddInt32(&n, 1)%2 == 0 {
			time.Sleep(150 * time.Millisecond)
		}
		fmt.Fprint(w, "<html><body>ping ok</body></html>")
	})
	// Controls 60ms apart and a payload 140ms above the slower control: a
	// difference that only clears the bar when the spread is ignored.
	var j2 int32
	mux.HandleFunc("/jittery2", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("host"), "sleep") {
			time.Sleep(200 * time.Millisecond)
			fmt.Fprint(w, "<html><body>ping ok</body></html>")
			return
		}
		if atomic.AddInt32(&j2, 1)%2 == 0 {
			time.Sleep(60 * time.Millisecond)
		}
		fmt.Fprint(w, "<html><body>ping ok</body></html>")
	})
	// Sleeps on the first payload request only.
	var once int32
	mux.HandleFunc("/once", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("host"), "sleep 1") && atomic.AddInt32(&once, 1) == 1 {
			time.Sleep(1000 * time.Millisecond)
		}
		fmt.Fprint(w, "<html><body>ping ok</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveCMDISeesAOneSecondDelay(t *testing.T) {
	srv, g := cmdServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofCMDI, ProofTarget{URL: srv.URL + "/cmd?host=127.0.0.1", Param: "host", Value: "127.0.0.1"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if len(rec.Samples) != 4 {
		t.Fatalf("%d samples recorded, want 4 (two control, two payload)", len(rec.Samples))
	}
	if rec.BudgetUsed != 4 {
		t.Fatalf("used %d requests, the delay class is allowed 4", rec.BudgetUsed)
	}
}

func TestProveCMDIDoesNotConfirmAPageThatIsSlowForEveryone(t *testing.T) {
	srv, g := cmdServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofCMDI, ProofTarget{URL: srv.URL + "/always-slow?host=127.0.0.1", Param: "host", Value: "127.0.0.1"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a page that is slow for every request was confirmed: %s", rec.Observed)
	}
}

func TestProveCMDIDoesNotConfirmASlowServer(t *testing.T) {
	srv, g := cmdServer(t)
	p := &Prover{Get: g, slowControl: 200}
	rec, _ := p.Prove(context.Background(), ProofCMDI, ProofTarget{URL: srv.URL + "/always-slow?host=127.0.0.1", Param: "host", Value: "127.0.0.1"})
	if rec.Outcome != OutcomeInconclusive {
		t.Fatalf("outcome %q, want inconclusive for a server that is already slow: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "cannot be told apart") {
		t.Fatalf("the record does not say why: %s", rec.Observed)
	}
}

// The control answers are 150ms apart, so the bar rises above the 1s delay:
// jitter has to be paid for, not ignored.
func TestProveCMDIDoesNotConfirmWhenJitterExplainsTheDifference(t *testing.T) {
	srv, g := cmdServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofCMDI, ProofTarget{URL: srv.URL + "/jittery?host=127.0.0.1", Param: "host", Value: "127.0.0.1"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a difference inside the control's spread was confirmed: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, "needs") {
		t.Fatalf("the record does not show the threshold it applied: %s", rec.Observed)
	}
}

// The payload clears the floor but not the bar the control's own spread sets.
func TestProveCMDITheSpreadRaisesTheBar(t *testing.T) {
	srv, g := cmdServer(t)
	p := &Prover{Get: g, floorMillis: 100}
	rec, _ := p.Prove(context.Background(), ProofCMDI, ProofTarget{URL: srv.URL + "/jittery2?host=127.0.0.1", Param: "host", Value: "127.0.0.1"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a difference smaller than the spread's bar was confirmed: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, "needs") || !strings.Contains(rec.Observed, "spread") {
		t.Fatalf("the record does not show the bar it applied: %s", rec.Observed)
	}
}

func TestProveCMDIDoesNotConfirmADelayThatDoesNotRepeat(t *testing.T) {
	srv, g := cmdServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofCMDI, ProofTarget{URL: srv.URL + "/once?host=127.0.0.1", Param: "host", Value: "127.0.0.1"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a delay that happened once was confirmed: %s", rec.Observed)
	}
}

// ---- authorization ----

func authzServer(t *testing.T) *httptest.Server {
	t.Helper()
	const loginPage = "<html><body><form action=/login><input name=password></form></body></html>"
	const object = "<html><body>invoice 8891 for account B, total 400</body></html>"
	mux := http.NewServeMux()
	serve := func(w http.ResponseWriter, r *http.Request, body string) { fmt.Fprint(w, body) }
	// The vulnerable shape: any valid session reads B's object.
	mux.HandleFunc("/id/8891", func(w http.ResponseWriter, r *http.Request) {
		c := r.Header.Get("Cookie")
		switch {
		case strings.Contains(c, "sess=a"):
			serve(w, r, object)
		case strings.Contains(c, "sess=b"):
			serve(w, r, object)
		default:
			serve(w, r, loginPage)
		}
	})
	// A correct check: each session sees its own object.
	mux.HandleFunc("/own/8891", func(w http.ResponseWriter, r *http.Request) {
		c := r.Header.Get("Cookie")
		switch {
		case strings.Contains(c, "sess=a"):
			serve(w, r, "<html><body>your own dashboard</body></html>")
		case strings.Contains(c, "sess=b"):
			serve(w, r, object)
		default:
			serve(w, r, loginPage)
		}
	})
	// A public page: the same bytes to everyone.
	mux.HandleFunc("/public", func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, "<html><body>pricing</body></html>")
	})
	// A session that was never accepted: A gets the login page with 200.
	mux.HandleFunc("/expired", func(w http.ResponseWriter, r *http.Request) {
		c := r.Header.Get("Cookie")
		if strings.Contains(c, "sess=b") {
			serve(w, r, object)
			return
		}
		serve(w, r, loginPage)
	})
	// A friendly 403.
	mux.HandleFunc("/forbidden", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "sess=a") {
			w.WriteHeader(http.StatusForbidden)
			serve(w, r, "<html><body>you do not have access, contact support</body></html>")
			return
		}
		serve(w, r, object)
	})
	// A redirect to login.
	mux.HandleFunc("/login-redirect", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "sess=a") {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		serve(w, r, object)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func sessionFiles(t *testing.T, a, b string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	pa := filepath.Join(dir, "a.txt")
	pb := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(pa, []byte("Cookie: "+a+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pb, []byte("Cookie: "+b+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return pa, pb
}

func TestProveAuthzConfirmsOneSessionReadingAnothersObject(t *testing.T) {
	srv := authzServer(t)
	pa, pb := sessionFiles(t, "sess=a", "sess=b")
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, err := p.Prove(context.Background(), ProofAuthz, ProofTarget{URL: srv.URL + "/id/8891", SessionA: pa, SessionB: pb})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed != 3 {
		t.Fatalf("used %d requests, want 3", rec.BudgetUsed)
	}
	if strings.Contains(rec.Request.Note, "sess=") {
		t.Fatalf("the record carries the cookie itself: %s", rec.Request.Note)
	}
}

func TestProveAuthzRefusesTheSameSessionTwice(t *testing.T) {
	srv := authzServer(t)
	pa, pb := sessionFiles(t, "sess=a", "sess=a")
	g := &countingGetter{inner: HTTPGet{}}
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofAuthz, ProofTarget{URL: srv.URL + "/id/8891", SessionA: pa, SessionB: pb})
	if err == nil {
		t.Fatal("comparing an account with itself was allowed")
	}
	if rec.Outcome != OutcomeRefused {
		t.Fatalf("outcome %q, want refused", rec.Outcome)
	}
	if n := atomic.LoadInt32(&g.calls); n != 0 {
		t.Fatalf("%d request(s) went out for a proof that could not mean anything", n)
	}
	if !strings.Contains(err.Error(), "proves nothing") {
		t.Fatalf("the refusal does not say why: %v", err)
	}
}

func TestProveAuthzRefusesA200ThatIsTheLoginPage(t *testing.T) {
	srv := authzServer(t)
	pa, pb := sessionFiles(t, "sess=expired", "sess=b")
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, _ := p.Prove(context.Background(), ProofAuthz, ProofTarget{URL: srv.URL + "/expired", SessionA: pa, SessionB: pb})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "what an anonymous visitor saw") {
		t.Fatalf("the record does not name the login page case: %s", rec.Observed)
	}
}

func TestProveAuthzRefusesAFriendly403(t *testing.T) {
	srv := authzServer(t)
	pa, pb := sessionFiles(t, "sess=a", "sess=b")
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, _ := p.Prove(context.Background(), ProofAuthz, ProofTarget{URL: srv.URL + "/forbidden", SessionA: pa, SessionB: pb})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "403") {
		t.Fatalf("the record does not carry the status: %s", rec.Observed)
	}
}

func TestProveAuthzRefusesAPublicPage(t *testing.T) {
	srv := authzServer(t)
	pa, pb := sessionFiles(t, "sess=a", "sess=b")
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, _ := p.Prove(context.Background(), ProofAuthz, ProofTarget{URL: srv.URL + "/public", SessionA: pa, SessionB: pb})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a public page was confirmed as a bypass: %s", rec.Observed)
	}
}

func TestProveAuthzRefusesARedirectToLogin(t *testing.T) {
	srv := authzServer(t)
	pa, pb := sessionFiles(t, "sess=a", "sess=b")
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, _ := p.Prove(context.Background(), ProofAuthz, ProofTarget{URL: srv.URL + "/login-redirect", SessionA: pa, SessionB: pb})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "302") {
		t.Fatalf("the record does not carry the status: %s", rec.Observed)
	}
}

func TestProveAuthzRefusesTwoDifferentObjects(t *testing.T) {
	srv := authzServer(t)
	pa, pb := sessionFiles(t, "sess=a", "sess=b")
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, _ := p.Prove(context.Background(), ProofAuthz, ProofTarget{URL: srv.URL + "/own/8891", SessionA: pa, SessionB: pb})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "different pages") {
		t.Fatalf("the record does not say the check behaved: %s", rec.Observed)
	}
}

// ---- headers and TLS ----

func TestProveHeadersMeasuresAndNeverConfirms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer srv.Close()
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, err := p.Prove(context.Background(), ProofHeaders, ProofTarget{URL: srv.URL + "/app"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeObserved {
		t.Fatalf("outcome %q, want observed: a header measurement is not a finding", rec.Outcome)
	}
	joined := strings.Join(rec.Measured, "\n")
	for _, want := range []string{
		"measured on /app only",
		"X-Frame-Options: DENY",
		"Strict-Transport-Security: not set on this answer",
		"no certificate to read",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("the measurement does not contain %q:\n%s", want, joined)
		}
	}
}

func TestProveHeadersReadsACertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer srv.Close()
	facts, err := tlsFacts(srv.URL)
	if err != nil {
		t.Fatalf("reading the certificate failed: %v", err)
	}
	joined := strings.Join(facts, "\n")
	if !strings.Contains(joined, "certificate:") || !strings.Contains(joined, "expires") {
		t.Fatalf("the certificate facts are incomplete:\n%s", joined)
	}
	if !strings.Contains(joined, "the chain was not validated") && !strings.Contains(joined, "does not match") {
		t.Fatalf("the record does not say what was and was not checked:\n%s", joined)
	}
}

// ---- file read through a parameter (grant class) ----

// readServer serves a file only for the traversal path. The false positives are
// a page that echoes the path, a 403, a server that normalises the dots away and
// an error page with a 200.
func readServer(t *testing.T, canary string) (*httptest.Server, *countingGetter) {
	t.Helper()
	var onceRead int32
	mux := http.NewServeMux()
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("path")
		switch {
		case strings.Contains(p, "echo"):
			fmt.Fprintf(w, "<html><body>you asked for %s</body></html>", p)
		case strings.Contains(p, "denied"):
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<html><body>blocked by the web application firewall</body></html>")
		case strings.Contains(p, "normalised"):
			fmt.Fprint(w, "<html><body>welcome to the home page</body></html>")
		case strings.Contains(p, "once"):
			if atomic.AddInt32(&onceRead, 1) == 1 {
				fmt.Fprint(w, "<html><body>report for the quarter: "+canary+"</body></html>")
				return
			}
			fmt.Fprint(w, "<html><body>file not found, try another path</body></html>")
		case strings.Contains(p, "generic"):
			fmt.Fprint(w, "<html><body>something went wrong, please try again</body></html>")
		case strings.Contains(p, "public"):
			fmt.Fprint(w, "<html><body>public readme: everyone can read this page</body></html>")
		case strings.Contains(p, "eino-canary"):
			fmt.Fprint(w, "<html><body>report for the quarter: "+canary+"</body></html>")
		default:
			fmt.Fprint(w, "<html><body>file not found, try another path</body></html>")
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveTraversalFindsTheCanary(t *testing.T) {
	const canary = "eino-canary-7f3a91"
	srv, g := readServer(t, canary)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofTraversal, ProofTarget{
		URL: srv.URL + "/file?path=index.html", Param: "path", Value: "index.html",
		Payload: "../../../../tmp/eino-canary.txt", Canary: canary})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed != 3 {
		t.Fatalf("used %d requests, want 3", rec.BudgetUsed)
	}
}

func TestProveTraversalRefusesAReflectedPath(t *testing.T) {
	const canary = "eino-canary-7f3a91"
	srv, g := readServer(t, canary)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofTraversal, ProofTarget{
		URL: srv.URL + "/file?path=index.html", Param: "path", Value: "index.html",
		Payload: "../../echo/index.html", Canary: canary})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "reflected and nothing was read") {
		t.Fatalf("the record does not say the path was only reflected: %s", rec.Observed)
	}
}

func TestProveTraversalRefusesAWAF(t *testing.T) {
	const canary = "eino-canary-7f3a91"
	srv, g := readServer(t, canary)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofTraversal, ProofTarget{
		URL: srv.URL + "/file?path=index.html", Param: "path", Value: "index.html",
		Payload: "../../denied/../../etc/passwd", Canary: canary})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "403") {
		t.Fatalf("the record does not carry the status: %s", rec.Observed)
	}
}

func TestProveTraversalRefusesANormalisingServer(t *testing.T) {
	const canary = "eino-canary-7f3a91"
	srv, g := readServer(t, canary)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofTraversal, ProofTarget{
		URL: srv.URL + "/file?path=index.html", Param: "path", Value: "index.html",
		Payload: "../../normalised/../../../etc/passwd", Canary: canary})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a normalised path was confirmed as a read: %s", rec.Observed)
	}
}

func TestProveTraversalDoesNotConfirmAGenericErrorPage(t *testing.T) {
	const canary = "eino-canary-7f3a91"
	srv, g := readServer(t, canary)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofTraversal, ProofTarget{
		URL: srv.URL + "/file?path=index.html", Param: "path", Value: "index.html",
		Payload: "../../generic/../../etc/passwd", Canary: canary})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "did not come back") {
		t.Fatalf("the record does not say the token never came back: %s", rec.Observed)
	}
}

// A file that any visitor can read anyway: the answer is the control's page, so
// the traversal proved nothing.
func TestProveTraversalDoesNotConfirmAPubliclyReadablePage(t *testing.T) {
	const canary = "eino-canary-7f3a91"
	srv, g := readServer(t, canary)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofTraversal, ProofTarget{
		URL: srv.URL + "/file?path=public", Param: "path", Value: "public",
		Payload: "public", Canary: canary})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("the page the control already serves was confirmed as a read: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, "exactly the page the control returned") {
		t.Fatalf("the record does not say the answer was the control's page: %s", rec.Observed)
	}
}

func TestProveTraversalDoesNotConfirmAReadThatDoesNotRepeat(t *testing.T) {
	const canary = "eino-canary-7f3a91"
	srv, g := readServer(t, canary)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofTraversal, ProofTarget{
		URL: srv.URL + "/file?path=index.html", Param: "path", Value: "index.html",
		Payload: "../../once/../../tmp/eino-canary.txt", Canary: canary})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a read that happened once was confirmed: %s", rec.Observed)
	}
}

func TestProveTraversalRefusesWithoutACanary(t *testing.T) {
	srv, g := readServer(t, "eino-canary-7f3a91")
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofTraversal, ProofTarget{
		URL: srv.URL + "/file?path=index.html", Param: "path", Value: "index.html",
		Payload: "../../../../tmp/eino-canary.txt"})
	if err == nil {
		t.Fatal("a read proof without a canary was allowed to run")
	}
	if rec.Outcome != OutcomeRefused {
		t.Fatalf("outcome %q, want refused", rec.Outcome)
	}
	if n := atomic.LoadInt32(&g.calls); n != 0 {
		t.Fatalf("%d request(s) went out before the refusal", n)
	}
}

// ---- GraphQL introspection ----

func gqlServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "__schema"):
			fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
		case strings.Contains(q, "disabled"):
			fmt.Fprint(w, `{"errors":[{"message":"introspection is disabled"}]}`)
		default:
			fmt.Fprint(w, `{"data":{"ok":true}}`)
		}
	})
	// Introspection answered with an error and a 200.
	mux.HandleFunc("/gql-error", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"errors":[{"message":"Cannot query field __schema"}]}`)
	})
	// Introspection turned off: the endpoint answers, and says no.
	mux.HandleFunc("/gql-disabled", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"errors":[{"message":"introspection is disabled"}]}`)
	})
	// A generic HTML page with a 200.
	mux.HandleFunc("/gql-html", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>welcome</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveGraphQLConfirmsIntrospection(t *testing.T) {
	srv, g := gqlServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofGraphQL, ProofTarget{URL: srv.URL + "/graphql?query=ok", Param: "query", Value: "ok"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "does not by itself prove") {
		t.Fatalf("the record claims more than it proved: %s", rec.Observed)
	}
}

func TestProveGraphQLRefusesAnErrorAnswerWithA200(t *testing.T) {
	srv, g := gqlServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofGraphQL, ProofTarget{URL: srv.URL + "/gql-error?query=ok", Param: "query", Value: "ok"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "Cannot query field") {
		t.Fatalf("the record does not carry the server's error: %s", rec.Observed)
	}
}

func TestProveGraphQLRefusesAnHTMLPageWithA200(t *testing.T) {
	srv, g := gqlServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofGraphQL, ProofTarget{URL: srv.URL + "/gql-html?query=ok", Param: "query", Value: "ok"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "HTML page") {
		t.Fatalf("the record does not say it was a page: %s", rec.Observed)
	}
}

func TestProveGraphQLRefusesADisabledSchema(t *testing.T) {
	srv, g := gqlServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofGraphQL, ProofTarget{URL: srv.URL + "/gql-disabled?query=ok", Param: "query", Value: "ok"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("introspection with no schema was confirmed: %s", rec.Observed)
	}
}

// ---- upload ----

func uploadServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	var stored string
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "bad form")
			return
		}
		for _, fhs := range r.MultipartForm.File {
			for _, fh := range fhs {
				f, _ := fh.Open()
				b := make([]byte, fh.Size)
				f.Read(b)
				f.Close()
				stored = string(b)
			}
		}
		fmt.Fprint(w, `{"stored":true}`)
	})
	// Serves whatever was stored, which is what a real upload directory does.
	// A real upload directory serves whatever name it was given.
	mux.HandleFunc("/files/", func(w http.ResponseWriter, r *http.Request) {
		if stored == "" {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "not found")
			return
		}
		fmt.Fprint(w, stored)
	})
	// Accepts and drops: the false positive.
	mux.HandleFunc("/upload-drop", func(w http.ResponseWriter, r *http.Request) {
		r.ParseMultipartForm(1 << 20)
		fmt.Fprint(w, `{"ok":true}`)
	})
	mux.HandleFunc("/dropfiles/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "not found")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveUploadConfirmsAFileThatComesBack(t *testing.T) {
	srv, g := uploadServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofUpload, ProofTarget{
		URL: srv.URL + "/upload", Payload: srv.URL + "/files/canary.txt"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "/files/canary.txt") {
		t.Fatalf("the record does not say where the file went: %s", rec.Observed)
	}
	if !strings.Contains(rec.Request.Note, "text/plain") {
		t.Fatalf("the record does not say the file was plain text: %s", rec.Request.Note)
	}
}

// An app that sniffs the file's own bytes rejects text with a pdf name, so the
// extension has to change the payload and not only the file name.
func TestProveUploadSendsAPdfWhenAskedForOne(t *testing.T) {
	srv, g := uploadServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofUpload, ProofTarget{URL: srv.URL + "/upload",
		Payload: srv.URL + "/files/canary.pdf", FileExt: "pdf"})
	if !strings.Contains(rec.Request.Note, "application/pdf") || !strings.Contains(rec.Request.Note, ".pdf") {
		t.Fatalf("the record does not describe a pdf upload: %s", rec.Request.Note)
	}
	if !strings.Contains(rec.Replay, "type=application/pdf") || !strings.Contains(rec.Replay, "%PDF-1.4") {
		t.Fatalf("the replay would not reproduce a pdf upload: %s", rec.Replay)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
}

func TestProveUploadSaysLikelyWhenItCannotReadItBack(t *testing.T) {
	srv, g := uploadServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofUpload, ProofTarget{URL: srv.URL + "/upload"})
	if rec.Outcome != OutcomeLikely {
		t.Fatalf("outcome %q, want likely without a URL to read back: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "acceptance alone is not proof") {
		t.Fatalf("the record does not say what is missing: %s", rec.Observed)
	}
}

func TestProveUploadRefusesAFileThatIsNeverRetrievable(t *testing.T) {
	srv, g := uploadServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofUpload, ProofTarget{
		URL: srv.URL + "/upload-drop", Payload: srv.URL + "/dropfiles/"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
}

// The operator cannot know the random file name, so a directory gets the name
// appended and {name} is replaced. Both are the difference between a class that
// can confirm in the field and one that cannot.
func TestProveUploadResolvesTheReadBackURL(t *testing.T) {
	srv, g := uploadServer(t)
	for _, tmpl := range []string{"/files/", "/files/{name}"} {
		p := &Prover{Get: g}
		rec, _ := p.Prove(context.Background(), ProofUpload, ProofTarget{
			URL: srv.URL + "/upload", Payload: srv.URL + tmpl})
		if rec.Outcome != OutcomeConfirmed {
			t.Fatalf("%s: outcome %q, want confirmed: %s", tmpl, rec.Outcome, rec.Observed)
		}
		if !strings.Contains(rec.Observed, "eino-canary-eino") {
			t.Fatalf("%s: the record does not name the file it read back: %s", tmpl, rec.Observed)
		}
	}
}

// The replay has to run as printed: it creates the file and pipes it in.
func TestProveUploadReplayIsSelfContained(t *testing.T) {
	srv, g := uploadServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofUpload, ProofTarget{URL: srv.URL + "/upload"})
	if !strings.Contains(rec.Replay, "printf") || !strings.Contains(rec.Replay, "@-") {
		t.Fatalf("the replay depends on a file the operator does not have: %s", rec.Replay)
	}
	if strings.Contains(rec.Replay, "@eino-canary") {
		t.Fatalf("the replay still uploads a file by name: %s", rec.Replay)
	}
}

// ---- SSRF ----

func ssrfServer(t *testing.T) (*httptest.Server, *httptest.Server, *countingGetter) {
	t.Helper()
	// The internal target: only reachable from the app, in a real engagement.
	const internal = "internal-only-token-91af"
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>admin console "+internal+"</body></html>")
	}))
	t.Cleanup(inner.Close)

	var once int32
	mux := http.NewServeMux()
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		switch {
		case strings.Contains(u, "127.0.0.1") && strings.Contains(u, "/admin"):
			fmt.Fprint(w, "<html><body>admin console internal-only-token-91af</body></html>")
		case strings.Contains(u, "echo"):
			fmt.Fprintf(w, "<html><body>you asked for %s</body></html>", u)
		case strings.Contains(u, "blocked"):
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<html><body>host not allowed</body></html>")
		case strings.Contains(u, "once"):
			if atomic.AddInt32(&once, 1) == 1 {
				fmt.Fprint(w, "<html><body>admin console internal-only-token-91af</body></html>")
				return
			}
			fmt.Fprint(w, "<html><body>nothing here</body></html>")
		default:
			fmt.Fprint(w, "<html><body>could not fetch</body></html>")
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, inner, &countingGetter{inner: HTTPGet{}}
}

func TestProveSSRFConfirmsContentFromAnInternalTarget(t *testing.T) {
	srv, inner, g := ssrfServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofSSRF, ProofTarget{
		URL: srv.URL + "/fetch?url=http://example.com", Param: "url", Value: "http://example.com",
		Payload: inner.URL + "/admin", Canary: "internal-only-token-91af"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
}

func TestProveSSRFRefusesAReflectedURL(t *testing.T) {
	srv, inner, g := ssrfServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofSSRF, ProofTarget{
		URL: srv.URL + "/fetch?url=http://example.com", Param: "url", Value: "http://example.com",
		Payload: inner.URL + "/echo", Canary: "internal-only-token-91af"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "reflected and not fetched") {
		t.Fatalf("the record does not say the url was only reflected: %s", rec.Observed)
	}
}

func TestProveSSRFRefusesAnAllowlistedProxy(t *testing.T) {
	srv, inner, g := ssrfServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofSSRF, ProofTarget{
		URL: srv.URL + "/fetch?url=http://example.com", Param: "url", Value: "http://example.com",
		Payload: inner.URL + "/blocked", Canary: "internal-only-token-91af"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
}

func TestProveSSRFRefusesAFetchThatDoesNotRepeat(t *testing.T) {
	srv, inner, g := ssrfServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofSSRF, ProofTarget{
		URL: srv.URL + "/fetch?url=http://example.com", Param: "url", Value: "http://example.com",
		Payload: inner.URL + "/once", Canary: "internal-only-token-91af"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a fetch that happened once was confirmed: %s", rec.Observed)
	}
}

// No canary means no listener: the out-of-band variant can only say likely.
func TestProveSSRFIsOnlyLikelyWithoutAListener(t *testing.T) {
	srv, inner, g := ssrfServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofSSRF, ProofTarget{
		URL: srv.URL + "/fetch?url=http://example.com", Param: "url", Value: "http://example.com",
		Payload: inner.URL + "/admin"})
	if rec.Outcome != OutcomeLikely {
		t.Fatalf("outcome %q, want likely: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "likely at most") {
		t.Fatalf("the record does not say what it cannot see: %s", rec.Observed)
	}
}

// ---- XXE ----

func xxeServer(t *testing.T, canary string) (*httptest.Server, *countingGetter) {
	t.Helper()
	mux := http.NewServeMux()
	read := func(body string) (string, bool) {
		return body, strings.Contains(body, "&xxe;")
	}
	// A parser that resolves external entities.
	mux.HandleFunc("/parse", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, _ := read(string(b))
		if strings.Contains(body, "&xxe;") {
			fmt.Fprint(w, "<html><body>parsed: "+canary+"</body></html>")
			return
		}
		fmt.Fprint(w, "<html><body>parsed: plain</body></html>")
	})
	// Entities disabled: the text comes back unexpanded.
	mux.HandleFunc("/disabled", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprint(w, "<html><body>parsed: "+string(b)+"</body></html>")
	})
	// Internal entities resolve, external ones do not.
	mux.HandleFunc("/internal-only", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		start := strings.Index(body, `<!ENTITY inner "`)
		inner := ""
		if start >= 0 {
			rest := body[start+len(`<!ENTITY inner "`):]
			if end := strings.Index(rest, `"`); end >= 0 {
				inner = rest[:end]
			}
		}
		fmt.Fprint(w, "<html><body>parsed: "+inner+" &xxe;</body></html>")
	})
	// Rejects the document but answers 200 with an error page.
	mux.HandleFunc("/reject200", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>invalid document, please check your xml</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveXXEConfirmsAnExternalEntityRead(t *testing.T) {
	const canary = "eino-canary-5d21ab"
	srv, g := xxeServer(t, canary)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofXXE, ProofTarget{
		URL: srv.URL + "/parse", Payload: "/tmp/eino-canary.txt", Canary: canary})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed != 3 {
		t.Fatalf("used %d requests, want 3", rec.BudgetUsed)
	}
}

func TestProveXXERefusesDisabledEntities(t *testing.T) {
	const canary = "eino-canary-5d21ab"
	srv, g := xxeServer(t, canary)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofXXE, ProofTarget{
		URL: srv.URL + "/disabled", Payload: "/tmp/eino-canary.txt", Canary: canary})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "entities are disabled") {
		t.Fatalf("the record does not say entities are off: %s", rec.Observed)
	}
}

func TestProveXXERefusesInternalEntitiesOnly(t *testing.T) {
	const canary = "eino-canary-5d21ab"
	srv, g := xxeServer(t, canary)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofXXE, ProofTarget{
		URL: srv.URL + "/internal-only", Payload: "/tmp/eino-canary.txt", Canary: canary})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "external one did not") {
		t.Fatalf("the record does not distinguish the two: %s", rec.Observed)
	}
}

func TestProveXXERefusesARejectionWithA200(t *testing.T) {
	const canary = "eino-canary-5d21ab"
	srv, g := xxeServer(t, canary)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofXXE, ProofTarget{
		URL: srv.URL + "/reject200", Payload: "/tmp/eino-canary.txt", Canary: canary})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
}

func TestProveXXERefusesWithoutAFileOrCanary(t *testing.T) {
	srv, g := xxeServer(t, "eino-canary-5d21ab")
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofXXE, ProofTarget{URL: srv.URL + "/parse", Canary: "x"})
	if err == nil || rec.Outcome != OutcomeRefused {
		t.Fatalf("a proof with no file was not refused: %v %q", err, rec.Outcome)
	}
	if n := atomic.LoadInt32(&g.calls); n != 0 {
		t.Fatalf("%d request(s) went out before the refusal", n)
	}
}

// ---- stored write (grant class) ----

func writeServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	var stored string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		r.ParseForm()
		stored = r.PostFormValue("comment")
		// The post response echoes it, which is not the proof: the proof is the
		// other page.
		fmt.Fprintf(w, "<html><body>thanks: %s</body></html>", stored)
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>your comments: %s</body></html>", stored)
	})
	// Escapes what it stores.
	mux.HandleFunc("/safe-post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		v := r.PostFormValue("comment")
		stored = strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(v)
		fmt.Fprint(w, "<html><body>thanks</body></html>")
	})
	mux.HandleFunc("/safe-profile", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>your comments: %s</body></html>", stored)
	})
	// Accepts and stores nothing.
	mux.HandleFunc("/drop-post", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>thanks</body></html>")
	})
	mux.HandleFunc("/drop-profile", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>your comments: </body></html>")
	})
	// Echoes the value in the post response and stores nothing: the echo is not
	// the proof, the other page is.
	mux.HandleFunc("/echo-post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		fmt.Fprintf(w, "<html><body>you said: %s</body></html>", r.PostFormValue("comment"))
	})
	// Refuses the write.
	mux.HandleFunc("/reject-post", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "<html><body>not allowed</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveWriteConfirmsStoredMarkup(t *testing.T) {
	srv, g := writeServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofStoredXSS, ProofTarget{
		URL: srv.URL + "/post", Param: "comment", Payload: srv.URL + "/profile"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed != 4 {
		t.Fatalf("used %d requests, want 4 for a write", rec.BudgetUsed)
	}
	if !strings.Contains(rec.Observed, "did not contain it before the write") {
		t.Fatalf("the record does not show the before/after: %s", rec.Observed)
	}
}

func TestProveWriteRefusesAnEscapedValue(t *testing.T) {
	srv, g := writeServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofStoredXSS, ProofTarget{
		URL: srv.URL + "/safe-post", Param: "comment", Payload: srv.URL + "/safe-profile"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "escaped it") {
		t.Fatalf("the record does not say it was escaped: %s", rec.Observed)
	}
}

func TestProveWriteRefusesAValueThatWasNotStored(t *testing.T) {
	srv, g := writeServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofStoredXSS, ProofTarget{
		URL: srv.URL + "/drop-post", Param: "comment", Payload: srv.URL + "/drop-profile"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "did not appear on the read-back page") {
		t.Fatalf("the record does not say it was not stored: %s", rec.Observed)
	}
}

func TestProveWriteDoesNotCountThePostEcho(t *testing.T) {
	srv, g := writeServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofStoredXSS, ProofTarget{
		URL: srv.URL + "/echo-post", Param: "comment", Payload: srv.URL + "/drop-profile"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a value echoed in the post response was confirmed as stored: %s", rec.Observed)
	}
}

func TestProveWriteRefusesARejectedWrite(t *testing.T) {
	srv, g := writeServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofStoredXSS, ProofTarget{
		URL: srv.URL + "/reject-post", Param: "comment", Payload: srv.URL + "/profile"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "refused the write with 403") {
		t.Fatalf("the record does not carry the status: %s", rec.Observed)
	}
}

// The write and the read are two sessions: one account stores the value, another
// one sees it. Without that, a page showing what it was just sent proves nothing.
func twoSessionServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	var stored string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sess"); err != nil || c.Value != "writer" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		r.ParseForm()
		stored = r.PostFormValue("comment")
		fmt.Fprint(w, "<html><body>saved</body></html>")
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sess"); err != nil || c.Value != "reader" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, "<html><body><div class=\"comments\">%s</div></body></html>", stored)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveStoredXSSConfirmsAcrossTwoSessions(t *testing.T) {
	srv, g := twoSessionServer(t)
	pa, pb := sessionFiles(t, "sess=writer", "sess=reader")
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofStoredXSS, ProofTarget{
		URL: srv.URL + "/post", Param: "comment", Payload: srv.URL + "/profile", SessionA: pa, SessionB: pb})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "written as session ") || !strings.Contains(rec.Observed, "read as session ") {
		t.Fatalf("the record does not say which session wrote and which read: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, "raw context") {
		t.Fatalf("the record carries no context around the marker: %s", rec.Observed)
	}
}

func TestProveStoredXSSSaysWhenOneSessionDidBoth(t *testing.T) {
	srv, g := writeServer(t)
	pa, pb := sessionFiles(t, "sess=same", "sess=same")
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofStoredXSS, ProofTarget{
		URL: srv.URL + "/post", Param: "comment", Payload: srv.URL + "/profile", SessionA: pa, SessionB: pb})
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "same session") {
		t.Fatalf("the record does not say the same session wrote and read: %s", rec.Observed)
	}
}

func TestProveStoredXSSRefusesAValueThatRenderedOnlyOnce(t *testing.T) {
	var n int32
	var stored string
	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		stored = r.PostFormValue("comment")
		fmt.Fprint(w, "<html><body>saved</body></html>")
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) > 2 {
			fmt.Fprint(w, "<html><body>nothing here</body></html>")
			return
		}
		fmt.Fprintf(w, "<html><body>%s</body></html>", stored)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, _ := p.Prove(context.Background(), ProofStoredXSS, ProofTarget{
		URL: srv.URL + "/post", Param: "comment", Payload: srv.URL + "/profile"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a value that rendered once was confirmed: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, "not on the repeat") {
		t.Fatalf("the record does not say the repeat was missing: %s", rec.Observed)
	}
}

// ---- mass assignment (grant class) ----

func massServer(t *testing.T) (*httptest.Server, *countingGetter) {
	t.Helper()
	obj := map[string]string{"name": "ahmed", "role": "user"}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"name":%q,"role":%q}`, obj["name"], obj["role"])
	})
	mux.HandleFunc("/api/save", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if v := r.PostFormValue("role"); v != "" {
			obj["role"] = v
		}
		fmt.Fprint(w, `{"ok":true}`)
	})
	// Answers 200 and never stores the field.
	mux.HandleFunc("/api/ignore", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ok":true}`)
	})
	// Echoes the field back in the answer and stores nothing.
	mux.HandleFunc("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		fmt.Fprintf(w, `{"ok":true,"role":%q}`, r.PostFormValue("role"))
	})
	// Answers 200 with an error body.
	mux.HandleFunc("/api/refuse200", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ok":false,"error":"unknown field"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &countingGetter{inner: HTTPGet{}}
}

func TestProveMassAssignConfirmsTheObjectChanged(t *testing.T) {
	srv, g := massServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofMassAssign, ProofTarget{
		URL: srv.URL + "/api/save", Param: "role", Payload: srv.URL + "/api/me", Canary: "eino-admin-4f2a"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if rec.BudgetUsed != 4 {
		t.Fatalf("used %d requests, want 4", rec.BudgetUsed)
	}
	if !strings.Contains(rec.Observed, srv.URL+"/api/me") {
		t.Fatalf("the record does not name the object it changed: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, `"role":"user"`) {
		t.Fatalf("the record does not say what the object was before: %s", rec.Observed)
	}
}

func TestProveMassAssignRefusesAFieldThatWasIgnored(t *testing.T) {
	srv, g := massServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofMassAssign, ProofTarget{
		URL: srv.URL + "/api/ignore", Param: "role", Payload: srv.URL + "/api/me", Canary: "eino-admin-4f2a"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "the field was ignored") {
		t.Fatalf("the record does not say the field was ignored: %s", rec.Observed)
	}
}

func TestProveMassAssignDoesNotCountAnEchoInThePost(t *testing.T) {
	srv, g := massServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofMassAssign, ProofTarget{
		URL: srv.URL + "/api/echo", Param: "role", Payload: srv.URL + "/api/me", Canary: "eino-admin-4f2a"})
	if rec.Outcome == OutcomeConfirmed {
		t.Fatalf("a field echoed in the post answer was confirmed as stored: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, "echoed and not stored") {
		t.Fatalf("the record does not say it was echoed: %s", rec.Observed)
	}
}

func TestProveMassAssignRefusesA200WithAnErrorBody(t *testing.T) {
	srv, g := massServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofMassAssign, ProofTarget{
		URL: srv.URL + "/api/refuse200", Param: "role", Payload: srv.URL + "/api/me", Canary: "eino-admin-4f2a"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "200 and an error body") {
		t.Fatalf("the record does not name the 200 with an error: %s", rec.Observed)
	}
}

func TestProveMassAssignRefusesAValueAlreadyOnTheObject(t *testing.T) {
	srv, g := massServer(t)
	p := &Prover{Get: g}
	rec, _ := p.Prove(context.Background(), ProofMassAssign, ProofTarget{
		URL: srv.URL + "/api/save", Param: "role", Payload: srv.URL + "/api/me", Canary: "user"})
	if rec.Outcome != OutcomeInconclusive {
		t.Fatalf("outcome %q, want inconclusive: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "already had that value") {
		t.Fatalf("the record does not say the value was already there: %s", rec.Observed)
	}
}

func TestProveMassAssignRefusesWithoutAnObjectToRead(t *testing.T) {
	srv, g := massServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofMassAssign, ProofTarget{URL: srv.URL + "/api/save", Param: "role"})
	if err == nil || rec.Outcome != OutcomeRefused {
		t.Fatalf("a write with no object to read back was not refused: %v %q", err, rec.Outcome)
	}
	if n := atomic.LoadInt32(&g.calls); n != 0 {
		t.Fatalf("%d request(s) went out before the refusal", n)
	}
}

func TestProveWriteRefusesWithoutAReadBackPage(t *testing.T) {
	srv, g := writeServer(t)
	p := &Prover{Get: g}
	rec, err := p.Prove(context.Background(), ProofStoredXSS, ProofTarget{URL: srv.URL + "/post", Param: "comment"})
	if err == nil || rec.Outcome != OutcomeRefused {
		t.Fatalf("a write with no read-back page was not refused: %v %q", err, rec.Outcome)
	}
	if n := atomic.LoadInt32(&g.calls); n != 0 {
		t.Fatalf("%d request(s) went out before the refusal", n)
	}
}

// The evidence a reader gets is the returned line carrying the value, not the
// top of the body: a page whose token sits deep would otherwise show nothing.
func TestProveEchoKeepsTheWindowAroundTheReflectedValue(t *testing.T) {
	pad := strings.Repeat("filler line. ", 40)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>%s<div>echo: %s</div>%s</body></html>",
			pad, r.URL.Query().Get("q"), pad)
	}))
	t.Cleanup(srv.Close)
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, err := p.Prove(context.Background(), ProofEcho, ProofTarget{
		URL: srv.URL + "/s", Param: "q", Value: "phone"})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Response.Excerpt, "echo: <eino") {
		t.Fatalf("the excerpt does not carry the reflected value: %q", rec.Response.Excerpt)
	}
	if len(rec.Response.Excerpt) > 220 {
		t.Fatalf("the excerpt is %d bytes; it has to be a window, not the body", len(rec.Response.Excerpt))
	}
}

// Some apps carry the session in a bearer token, not a cookie. A session file
// that holds a whole header line has to be sent as that header: a class that
// only ever sets Cookie cannot measure this app at all, and would report
// no_effect on a vulnerable object.
func TestProveAuthzSendsTheHeaderTheSessionFileNames(t *testing.T) {
	object := "<html><body>order 8891, owner b, card ending 4242</body></html>"
	mux := http.NewServeMux()
	mux.HandleFunc("/order/8891", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.Write([]byte(object))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dir := t.TempDir()
	pa := filepath.Join(dir, "a.txt")
	pb := filepath.Join(dir, "b.txt")
	os.WriteFile(pa, []byte("Authorization: Bearer aaa\n"), 0o600)
	os.WriteFile(pb, []byte("Authorization: Bearer bbb\n"), 0o600)
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, err := p.Prove(context.Background(), ProofAuthz, ProofTarget{URL: srv.URL + "/order/8891", SessionA: pa, SessionB: pb})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("want confirmed through the Authorization header, got %s: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Request.Note, "Authorization header") {
		t.Errorf("the record does not name the header it used: %s", rec.Request.Note)
	}
}

// An authenticated upload is most real targets. The class has to send the
// session it is given, for the upload and for the read-back, or it measures a
// 401 and calls the endpoint clean.
func TestProveUploadSendsTheSessionItIsGiven(t *testing.T) {
	var stored string
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer aaa" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f, hdr, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b := make([]byte, hdr.Size)
		f.Read(b)
		stored = string(b)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/files/canary.txt", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer aaa" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(stored))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dir := t.TempDir()
	sa := filepath.Join(dir, "a.txt")
	os.WriteFile(sa, []byte("Authorization: Bearer aaa\n"), 0o600)
	p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
	rec, err := p.Prove(context.Background(), ProofUpload, ProofTarget{
		URL: srv.URL + "/upload", Param: "file", SessionA: sa,
		Payload: srv.URL + "/files/canary.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("want confirmed through the session, got %s: %s", rec.Outcome, rec.Observed)
	}
}

// An unstable run must not print a bare "differentiated": that reads as a hit.
func TestProofTextSaysWhyAnUnstableRunIsNotAHit(t *testing.T) {
	rec := ProofRecord{Outcome: OutcomeInconclusive, Observed: "the page changes",
		Contexts: []string{"quote"}, Context: "quote"}
	text := ProofText("hdr", rec, ProofDifferential)
	if !strings.Contains(text, "differentiated, then unstable: quote") {
		t.Fatalf("the line reads as a hit: %s", text)
	}
}

// bolaServer is Main's corpus for the new class, in Go: four endpoints, one per
// way this proof can be wrong.
func bolaServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	// Public catalogue: every item carries a seller id, and it is public on
	// purpose. Readable is not leaked.
	mux.HandleFunc("/public/products", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":[{"id":1,"seller":"seller1"},{"id":2,"seller":"seller2"}]}`)
	})
	// Answers any id with the same generic body.
	mux.HandleFunc("/generic/42", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"status":"ok","user":"42"}`)
	})
	mux.HandleFunc("/generic/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"status":"ok","user":"42"}`)
	})
	// Owner only.
	mux.HandleFunc("/owner/7", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer owner" {
			fmt.Fprint(w, `{"id":7,"owner":"owner7","card":"4242"}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	})
	// The real one: a second logged-in account gets the record, the body names
	// the owner, an anonymous request does not, and a bogus id is a 404.
	mux.HandleFunc("/record/9", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"id":9,"owner":"victim9","card":"4111"}`)
	})
	mux.HandleFunc("/record/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func bolaSession(t *testing.T, token, self string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.txt")
	body := "Authorization: Bearer " + token + "\n"
	if self != "" {
		body += "X-Eino-Self: " + self + "\n"
	}
	os.WriteFile(p, []byte(body), 0o600)
	return p
}

func TestProveBOLACorpus(t *testing.T) {
	srv := bolaServer(t)
	attacker := bolaSession(t, "attacker", "attacker9")
	cases := []struct{ path, value, want string }{
		{"/public/products", "seller1", OutcomeNoEffect},
		{"/generic/42", "42", OutcomeInconclusive},
		{"/owner/7", "7", OutcomeNoEffect},
		{"/record/9", "victim9", OutcomeConfirmed},
	}
	for _, c := range cases {
		p := &Prover{Get: &countingGetter{inner: HTTPGet{}}}
		rec, err := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + c.path, Value: c.value, SessionA: attacker})
		if err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		if rec.Outcome != c.want {
			t.Errorf("%s: outcome %s, want %s: %s", c.path, rec.Outcome, c.want, rec.Observed)
		}
	}
}

// No ownership field in the body means no finding, however readable it is. The
// object's own id is not an owner: every record carries its id, so matching on
// it would make every endpoint a leak.
func TestProveBOLARefusesABodyWithNoOwnerIdentifier(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/thing/5", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"id":"5","title":"a thing","price":10}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/thing/5", Value: "5", SessionA: bolaSession(t, "attacker", "attacker9")})
	if rec.Outcome != OutcomeInconclusive {
		t.Fatalf("want inconclusive, got %s: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "owner") {
		t.Fatalf("the record does not say the owner identifier is missing: %s", rec.Observed)
	}
}

// A user reading their own record is not a leak, however the path is shaped.
// The session file names the asking account on a line the tool strips before
// sending, and the body's owner is compared with it.
func TestProveBOLAIsQuietWhenTheAskingAccountOwnsTheRecord(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users/u2", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"id":"u2","owner":"bob","email":"bob@example.test"}`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	// bob asks for bob's own record.
	// --value names the victim the way the body names it: the owner identifier,
	// which is not always the id in the path.
	rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/users/u2", Value: "bob", SessionA: bolaSession(t, "attacker", "bob")})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("an account reading its own record was called %s: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "asking account") {
		t.Fatalf("the record does not say it is the asking account's own: %s", rec.Observed)
	}
	// alice asking for bob's record is the leak.
	p2 := &Prover{Get: HTTPGet{}}
	rec2, _ := p2.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/users/u2", Value: "bob", SessionA: bolaSession(t, "attacker", "alice")})
	if rec2.Outcome != OutcomeConfirmed {
		t.Fatalf("a real cross-user read was called %s: %s", rec2.Outcome, rec2.Observed)
	}
}

// Without the asking account's identity in the session file, the class cannot
// tell a leak from a user reading their own object, and that is not a pass.
func TestProveBOLAIsInconclusiveWithoutTheAskingAccount(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users/u1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"id":"u1","owner":"alice","email":"alice@example.test"}`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/users/u1", Value: "u1", SessionA: bolaSession(t, "attacker", "")})
	if rec.Outcome != OutcomeInconclusive {
		t.Fatalf("want inconclusive, got %s: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "X-Eino-Self") {
		t.Fatalf("the record does not say how to name the asking account: %s", rec.Observed)
	}
}

// A wrong --value is a misconfiguration, not a clean result. Reporting
// no_effect here would let a typo score a real leak as a miss.
func TestProveBOLAIsInconclusiveWhenTheVictimNameIsWrong(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users/u1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"id":"u1","owner":"alice"}`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/users/u1", Value: "x1", SessionA: bolaSession(t, "attacker", "bob")})
	if rec.Outcome != OutcomeInconclusive {
		t.Fatalf("a wrong --value was called %s: %s", rec.Outcome, rec.Observed)
	}
	for _, want := range []string{`"alice"`, `"x1"`, `"bob"`, "--value"} {
		if !strings.Contains(rec.Observed, want) {
			t.Errorf("the sentence does not contain %s: %s", want, rec.Observed)
		}
	}
}

// The class once picked whichever ownership field map iteration handed it, so
// the same proof flipped its verdict between runs. A verdict that changes when
// you run it again is worse than a wrong one: nobody can catch it.
func TestProveBOLAIsDeterministicAcrossRuns(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users/u1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"id":"u1","owner":"alice","email":"alice@example.test"}`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sess := bolaSession(t, "attacker", "bob")
	var first ProofRecord
	for i := 0; i < 10; i++ {
		p := &Prover{Get: HTTPGet{}}
		rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/users/u1", Value: "alice", SessionA: sess})
		if i == 0 {
			first = rec
			if rec.Outcome != OutcomeConfirmed {
				t.Fatalf("the leak case was called %s: %s", rec.Outcome, rec.Observed)
			}
			for _, want := range []string{`"alice"`, `"alice@example.test"`} {
				if !strings.Contains(rec.Observed, want) {
					t.Errorf("the sentence does not name every ownership value (%s): %s", want, rec.Observed)
				}
			}
			continue
		}
		if rec.Outcome != first.Outcome || rec.Observed != first.Observed {
			t.Fatalf("run %d disagreed with run 1:\n  %s\n  %s", i+1, first.Observed, rec.Observed)
		}
	}
}

// The same body asked by its owner: every ownership value is compared, and the
// email must not win over the owner.
func TestProveBOLAComparesEveryOwnershipValue(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users/u2", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"id":"u2","owner":"bob","email":"bob@example.test"}`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for i := 0; i < 5; i++ {
		p := &Prover{Get: HTTPGet{}}
		rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/users/u2", Value: "bob", SessionA: bolaSession(t, "attacker", "bob")})
		if rec.Outcome != OutcomeNoEffect {
			t.Fatalf("the owner reading their own record was called %s: %s", rec.Outcome, rec.Observed)
		}
	}
	// The email alone must not be mistaken for a different owner: asked by
	// bob@example.test, this is still bob's own record.
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/users/u2", Value: "bob@example.test", SessionA: bolaSession(t, "attacker", "bob")})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("a victim named by email was not matched to the owner value: %s", rec.Observed)
	}
}

// An endpoint whose path carries no record id answers the same body whatever
// you put in the path. Varying that segment proves nothing, and calling it a
// leak was a real false positive found by Main's corpus.
func TestProveBOLAIsInconclusiveWhenThePathCarriesNoRecordID(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/vague", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"owner":"alice"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/vague", Value: "alice", SessionA: bolaSession(t, "attacker", "bob")})
	if rec.Outcome != OutcomeInconclusive {
		t.Fatalf("an endpoint with no id in the path was called %s: %s", rec.Outcome, rec.Observed)
	}
	if !strings.Contains(rec.Observed, "does not echo the path segment") {
		t.Fatalf("the record does not say why varying the path proves nothing: %s", rec.Observed)
	}
	// The sentence must not claim to know how the endpoint selects: the body not
	// echoing the id is all that was seen.
	if strings.Contains(rec.Observed, "does not select the record by that path") {
		t.Fatalf("the sentence claims a fact the evidence does not support: %s", rec.Observed)
	}
	if !strings.Contains(rec.Observed, "--id-field") {
		t.Fatalf("the sentence does not say what the operator can do about it: %s", rec.Observed)
	}
}

// The sentence must not claim the endpoint is not object-scoped: the body simply
// does not echo the id, and this tool cannot tell the two apart. And the way out
// is naming the field that carries the id.
func TestProveBOLAIDFieldTiesTheRecordToThePath(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/notes/7", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"note_ref":"7","owner":"alice","title":"a note"}`)
	})
	mux.HandleFunc("/api/notes/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sess := bolaSession(t, "attacker", "bob")

	// With the field named, the tie is an explicit comparison and the record
	// says which field made it.
	p2 := &Prover{Get: HTTPGet{}}
	rec2, _ := p2.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/notes/7", Value: "alice", SessionA: sess, IDField: "note_ref"})
	if rec2.Outcome != OutcomeConfirmed {
		t.Fatalf("with --id-field note_ref want confirmed, got %s: %s", rec2.Outcome, rec2.Observed)
	}
	if !strings.Contains(rec2.Observed, `the body's note_ref is "7"`) {
		t.Fatalf("the record does not say which field tied the record to the path: %s", rec2.Observed)
	}

	// A field whose value is not the path segment is a misconfiguration, not a
	// finding.
	p3 := &Prover{Get: HTTPGet{}}
	rec3, _ := p3.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/notes/7", Value: "alice", SessionA: sess, IDField: "title"})
	if rec3.Outcome != OutcomeInconclusive {
		t.Fatalf("a wrong --id-field was called %s: %s", rec3.Outcome, rec3.Observed)
	}
}

// A person testing one object should not have to know --id-field when the body
// says which field is the id: exactly one field equal to the path segment is an
// inference the tool can stand behind, and the record says it inferred it.
func TestProveBOLAInfersTheIDFieldAndSaysSo(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users/u1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"user_ref":"u1","owner":"alice","email":"alice@example.test"}`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/users/u1", Value: "alice", SessionA: bolaSession(t, "attacker", "bob")})
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("want confirmed, got %s: %s", rec.Outcome, rec.Observed)
	}
	if rec.IDFieldUsed != "user_ref" || !rec.Inferred {
		t.Fatalf("the record does not say it inferred user_ref: used=%q inferred=%v", rec.IDFieldUsed, rec.Inferred)
	}
	if !strings.Contains(rec.Observed, "inferred from the body") {
		t.Fatalf("the sentence does not say the field was inferred: %s", rec.Observed)
	}
}

// Two fields equal to the path segment: the tool cannot tell which is the id,
// and it says so instead of picking one.
func TestProveBOLAIsInconclusiveWhenTwoFieldsMatchThePath(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/users/u1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"user_ref":"u1","slug":"u1","owner":"alice"}`)
	})
	mux.HandleFunc("/api/users/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofBOLA, ProofTarget{URL: srv.URL + "/api/users/u1", Value: "alice", SessionA: bolaSession(t, "attacker", "bob")})
	if rec.Outcome != OutcomeInconclusive {
		t.Fatalf("two matching fields was called %s: %s", rec.Outcome, rec.Observed)
	}
	for _, want := range []string{"more than one field", "slug", "user_ref"} {
		if !strings.Contains(rec.Observed, want) {
			t.Errorf("the sentence does not name %q: %s", want, rec.Observed)
		}
	}
}
