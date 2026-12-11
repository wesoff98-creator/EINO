package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

func TestDiagnoseNamesTheClassProviderAndFix(t *testing.T) {
	cases := []struct {
		name string
		err  error
		ref  string
		want []string
	}{
		{
			name: "auth",
			err:  gateway.NewAPIErrorForTest(401, `{"error":{"message":"User not found."}}`),
			ref:  "openrouter/some/model:free",
			want: []string{"openrouter/some/model:free", "auth", "401", "keys/openrouter.key", "eino doctor"},
		},
		{
			name: "quota",
			err:  gateway.NewAPIErrorForTest(429, `{"error":{"message":"insufficient_quota"}}`),
			ref:  "omniroute/auto",
			want: []string{"budget left", "add another provider", "/connect"},
		},
		{
			name: "context",
			err:  gateway.NewAPIErrorForTest(400, `{"error":{"message":"maximum context length is 8192 tokens"}}`),
			ref:  "openrouter/x/y",
			want: []string{"context", "did not fit", "context_tokens"},
		},
		{
			name: "timeout",
			err:  context.DeadlineExceeded,
			ref:  "p/m",
			want: []string{"timeout", "retry"},
		},
		{
			name: "network",
			err:  &url.Error{Op: "Post", URL: "http://127.0.0.1:1/v1", Err: errors.New("connection refused")},
			ref:  "local/auto",
			want: []string{"network", "base URL"},
		},
		{
			name: "no tools",
			err:  gateway.NewAPIErrorForTest(400, `{"error":{"message":"this model does not support tool calling"}}`),
			ref:  "openrouter/x/y",
			want: []string{"tools", "supports tools"},
		},
	}
	for _, c := range cases {
		got := Diagnose(c.err, c.ref, []string{"a/auto (first)"})
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q does not mention %q", c.name, got, w)
			}
		}
		// Quota exhaustion is the one diagnosis allowed to span lines: it
		// lists what each provider said and both ways forward. Everything
		// else stays one line.
		if c.name != "quota" && strings.Contains(got, "\n") {
			t.Errorf("%s: diagnosis spans lines: %q", c.name, got)
		}
	}
}

func TestDiagnoseUsesTheTriedListWhenTheRefIsUnknown(t *testing.T) {
	got := Diagnose(fmt.Errorf("boom"), "", []string{"openrouter/auto (500 upstream)", "local/auto (refused)"})
	if !strings.Contains(got, "local/auto") {
		t.Errorf("the diagnosis did not fall back to the last attempt: %q", got)
	}
}

func TestRunReportsADiagnosisInsteadOfARawError(t *testing.T) {
	dir := t.TempDir()
	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":{"message":"User not found.","code":401}}`)
	})
	cfg := testCfg(srv.URL, "p1/auto")
	s := New(cfg, gateway.NewPool(cfg), tools.New(), dir)
	s.Auto = true

	evs := runSession(t, s, "hello")
	e, ok := findEvent(evs, KindError)
	if !ok {
		t.Fatal("no error event")
	}
	// The route alias is p1/auto; the diagnosis must name the model it reached.
	for _, w := range []string{"p1/m1", "auth", "Fix:"} {
		if !strings.Contains(e.Text, w) {
			t.Errorf("error text %q does not mention %q", e.Text, w)
		}
	}
}

// The number he does free-tier arithmetic with is the used figure. A panel that
// says "Limit 200000" and drops "Used 199850" is the least useful half.
func TestQuotaPanelShowsUsedAndLimit(t *testing.T) {
	err := gateway.NewAPIErrorForTest(429, `{"error":{"message":"Rate limit reached for model x on tokens per day (TPD): Limit 200000, Used 199850, Requested 3000. Please try again in 2h3m."}}`)
	got := Diagnose(err, "wall/auto", []string{"wall/auto (" + shortErr(err) + ")"})
	for _, want := range []string{"Limit 200000", "Used 199850", "2h3m", "/connect"} {
		if !strings.Contains(got, want) {
			t.Errorf("the quota panel does not mention %q:\n%s", want, got)
		}
	}
}
