package agent

import (
	"net/http"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// A rate limit with a stated wait must be waited out, not treated as a dead
// end: with a single provider in the route there is nowhere else to go, and the
// model may be one call from finishing.
func TestRateLimitWithARetryAfterIsWaitedOut(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			stream(w, `{"error":{"message":"Rate limit reached for model `+"`m1`"+` on tokens per minute (TPM)"}}`)
			return
		}
		stream(w, textChunk("m1", "finished after the wait"))
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "do the work")

	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("a stated rate limit ended the turn: %q", e.Text)
	}
	if f.count() < 2 {
		t.Fatalf("the model was not retried after the rate limit: %d requests", f.count())
	}
	waited := false
	for _, e := range evs {
		if e.Kind == KindStatus && strings.Contains(e.Text, "rate limited") {
			waited = true
		}
	}
	if !waited {
		t.Error("the wait was silent; a person watching should see why nothing is happening")
	}
}

// A model id the provider does not know must be skipped, not fatal: one bad
// entry in a route cannot be allowed to cost the task.
func TestUnknownModelInTheChainIsSkipped(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if req.Model == "bad-model" {
			w.WriteHeader(http.StatusNotFound)
			stream(w, `{"error":{"message":"The model `+"`bad-model`"+` does not exist or you do not have access to it."}}`)
			return
		}
		stream(w, textChunk(req.Model, "finished on the second model"))
	})
	cfg := testCfg(srv.URL, "p1/bad-model", "p2/m2")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "do the work")

	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("a bad model id ended the turn: %q", e.Text)
	}
	text := ""
	for _, e := range evs {
		if e.Kind == KindText {
			text += e.Text
		}
	}
	if !strings.Contains(text, "second model") {
		t.Errorf("the chain did not move past the bad model: %q", text)
	}
	if f.count() < 2 {
		t.Errorf("only %d requests: the next model was never tried", f.count())
	}
}

// A provider that rejects the key must not end the turn when another provider
// in the route can answer. That is the shape of a stale key left first in the
// chain, and it used to cost the whole task.
func TestRejectedKeyFallsThroughToTheNextProvider(t *testing.T) {
	dir := t.TempDir()
	f, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		if req.Model == "dead-model" {
			w.WriteHeader(http.StatusUnauthorized)
			stream(w, `{"error":{"message":"Invalid API key provided"}}`)
			return
		}
		stream(w, textChunk(req.Model, "answered by the live provider"))
	})
	cfg := testCfg(srv.URL, "p1/dead-model", "p2/m2")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "do the work")

	if e, ok := findEvent(evs, KindError); ok {
		t.Fatalf("a rejected key ended the turn: %q", e.Text)
	}
	text := ""
	switched := false
	for _, e := range evs {
		if e.Kind == KindText {
			text += e.Text
		}
		if e.Kind == KindRoute && e.Route != nil && e.Route.Type == "switch" && e.Route.To == "p2/m2" {
			switched = true
		}
	}
	if !strings.Contains(text, "live provider") {
		t.Errorf("the chain did not move past the rejected key: %q", text)
	}
	if !switched {
		t.Error("the switch was silent; a person watching cannot tell why the model changed")
	}
	if !s.Pool.Exhausted("p1/dead-model") {
		t.Error("the dead provider was not parked, so every later turn pays the same 401")
	}
	if f.count() < 2 {
		t.Errorf("only %d requests: the second provider was never tried", f.count())
	}
}
