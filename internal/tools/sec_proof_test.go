package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// Main's defect: the audit log numbered runs, not requests. The wiring lives in
// this tool, so the test drives the tool and then counts the rows the log
// actually got. The server answers the true condition with the same page as the
// baseline and the false condition with a different one, which is what a real
// injectable parameter does.
const proofPage = "<html><body>item one, a long stable record page with details and prices</body></html>"

func proofTarget(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if id == "1" || strings.HasSuffix(id, "'1'='1") {
			w.Write([]byte(proofPage))
			return
		}
		w.Write([]byte("<html><body>no item found</body></html>"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func countKind(t *testing.T, path, kind string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, `"kind":"`+kind+`"`) {
			n++
		}
	}
	return n
}

func TestSecProofToolWritesOneAuditRowPerRequest(t *testing.T) {
	srv := proofTarget(t)
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store
	tool := secProofTool(hooks)
	res, err := tool.Run(context.Background(), map[string]any{
		"url":   srv.URL + "/item",
		"param": "id",
		"value": "1",
		"class": "proof.differential",
	}, &Ctx{})
	if err != nil {
		t.Fatalf("the proof failed: %v", err)
	}
	if !strings.Contains(res.Output, "confirmed") {
		t.Fatalf("the differential proof did not confirm:\n%s", res.Output)
	}
	logPath := sec.AuditPathFor(eng.Dir)
	// One row per request actually sent: the baseline, the true and false
	// conditions, and the two repeats the stability check spends before it
	// claims a finding. The number comes from the record, not from a literal,
	// because a literal is what let the two printers drift apart.
	want := 0
	for _, line := range strings.Split(res.Output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "budget:") {
			fmt.Sscanf(strings.TrimSpace(line), "budget: %d of", &want)
		}
	}
	if want != 5 {
		t.Fatalf("the record says %d request(s), want 5 for a confirming differential:\n%s", want, res.Output)
	}
	if got := countKind(t, logPath, "request"); got != want {
		t.Fatalf("the log holds %d request row(s) for a %d-request proof:\n%s", got, want, res.Output)
	}
	if got := countKind(t, logPath, "run"); got != 1 {
		t.Fatalf("the log holds %d run row(s), want 1 envelope", got)
	}
}

// The other half of the same defect: with no --value and no parameter in the
// URL there is no control to compare against, so the tool must refuse and send
// nothing rather than report that the payload had no effect.
func TestSecProofToolRefusesWithoutABaseline(t *testing.T) {
	srv := proofTarget(t)
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store
	tool := secProofTool(hooks)
	_, err := tool.Run(context.Background(), map[string]any{
		"url":   srv.URL + "/item",
		"param": "id",
		"class": "proof.differential",
	}, &Ctx{})
	if err == nil {
		t.Fatal("a proof with no baseline was allowed to run")
	}
	if !strings.Contains(err.Error(), "no value was given for the baseline") {
		t.Fatalf("the refusal does not name the missing baseline: %v", err)
	}
	if got := countKind(t, sec.AuditPathFor(eng.Dir), "request"); got != 0 {
		t.Fatalf("the refused proof still sent %d request(s)", got)
	}
}

// The printed record has to say which contexts were tried and which one hit:
// "no effect" on its own reads as "tested and clean", and the operator cannot
// see that five shapes were sent.
func TestSecProofToolPrintsTheContextsItTried(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "')) OR 1=1--") {
			w.Write([]byte("<html>" + strings.Repeat("<li>row</li>", 56) + "</html>"))
			return
		}
		w.Write([]byte("<html></html>"))
	}))
	t.Cleanup(srv.Close)
	eng, hooks := testEng(t, []string{"127.0.0.1"})
	hooks.Store = eng.Store
	tool := secProofTool(hooks)
	res, err := tool.Run(context.Background(), map[string]any{
		"url":   srv.URL + "/search",
		"param": "q",
		"value": "x",
		"class": "proof.differential",
	}, &Ctx{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"contexts tried: quote, paren2", "(differentiated: paren2)", "stored as"} {
		if !strings.Contains(res.Output, want) {
			t.Errorf("the printed record does not contain %q:\n%s", want, res.Output)
		}
	}
}
