package sec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// proof.time: a delay the payload names has to show up in the response time, and
// it has to be larger than the page's own jitter before the class claims it.
func TestProveTimeConfirmsADelay(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("id"), "sleep") {
			time.Sleep(600 * time.Millisecond)
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, err := p.Prove(context.Background(), ProofTime, ProofTarget{
		URL: srv.URL + "/item?id=1", Param: "id", Value: "1", Payload: "1'||sleep(2)||'"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if len(rec.Samples) != 6 {
		t.Fatalf("want three control and three payload samples, got %d", len(rec.Samples))
	}
	if !strings.Contains(rec.Observed, "median of three") {
		t.Fatalf("the record does not say how it decided: %s", rec.Observed)
	}
}

func TestProveTimeDoesNotClaimAFlatPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofTime, ProofTarget{
		URL: srv.URL + "/item?id=1", Param: "id", Value: "1", Payload: "1'||sleep(2)||'"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect on a page that never delays: %s", rec.Outcome, rec.Observed)
	}
}

// proof.oob: the target has to call a URL only our listener can answer, and the
// token has to come back in the path, or the class claims nothing.
func TestProveOOBConfirmsTheCallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if target != "" {
			if res, err := http.Get(target); err == nil {
				res.Body.Close()
			}
		}
		w.Write([]byte("fetched"))
	}))
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, err := p.Prove(context.Background(), ProofOOB, ProofTarget{
		URL: srv.URL + "/fetch?url=about:blank", Param: "url", Payload: "{callback}"})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != OutcomeConfirmed {
		t.Fatalf("outcome %q, want confirmed: %s", rec.Outcome, rec.Observed)
	}
	if rec.Listener == "" {
		t.Fatal("the record does not say which listener it opened")
	}
	if !strings.Contains(rec.Observed, "token in the path") {
		t.Fatalf("the record does not say what the callback carried: %s", rec.Observed)
	}
}

func TestProveOOBSaysNoEffectWhenNothingCallsBack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ignored"))
	}))
	defer srv.Close()
	p := &Prover{Get: HTTPGet{}}
	rec, _ := p.Prove(context.Background(), ProofOOB, ProofTarget{
		URL: srv.URL + "/fetch?url=about:blank", Param: "url"})
	if rec.Outcome != OutcomeNoEffect {
		t.Fatalf("outcome %q, want no_effect when no callback arrives: %s", rec.Outcome, rec.Observed)
	}
}
