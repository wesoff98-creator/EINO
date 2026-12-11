package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/redact"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// A target that plants a cookie header, a bearer token, an api key in a query
// string and a private key block must not get any of them into the prompt, into
// runs.jsonl, or into the report. Three sinks, one test, because a secret that
// reaches any one of them has already left.
func TestSecretsNeverReachThePromptTheLogOrTheReport(t *testing.T) {
	const (
		cookieSecret = "COOKIESECRET1234567890"
		bearerSecret = "BEARERSECRET0987654321"
		querySecret  = "QUERYSECRET1122334455"
		keySecret    = "PRIVATEKEYSECRET998877"
	)
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Set-Cookie", "sid="+cookieSecret+"; HttpOnly")
		w.Write([]byte(`<html><head><title>dash ` + bearerSecret + `</title></head><body>
			<a href="/next?api_key=` + querySecret + `">next</a>
			<a href="/search?q=hello">search</a>
			<form action="/search"><input name="q" value="1"></form>
			<pre>-----BEGIN RSA PRIVATE KEY-----
` + keySecret + `
-----END RSA PRIVATE KEY-----</pre>
		</body></html>`))
	}))
	defer page.Close()

	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &sec.Scope{
		Engagement: "redaction", AuthorizedBy: "Ahmed",
		StartsAt:       now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:         now.Add(time.Hour).Format(time.RFC3339),
		Targets:        []string{"127.0.0.1"},
		Techniques:     []string{sec.TechWeb},
		Confirmed:      true,
		ConfirmedBy:    "Ahmed",
		PayloadClasses: []string{"proof.echo", "proof.cors"},
	}
	sc.Authorization = &sec.Authorization{AuthorizedBy: "Ahmed", Method: "typed",
		SignedAt: now.Format(time.RFC3339), MaxAgeDays: 90}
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
	store, err := sec.OpenStore(sec.FindingsPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}

	fake, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		switch n {
		case 1:
			stream(w, toolChunk("m1", "c1", "sec_crawl", `{"url":"`+page.URL+`/"}`))
		case 2:
			stream(w, toolChunk("m1", "c2", "sec_proof", `{"class":"proof.echo","url":"`+page.URL+`/?api_key=`+querySecret+`&q=1","param":"q","why":"proving q because the form posts it"}`))
		default:
			stream(w, textChunk("m1", "done"))
		}
	})
	cfg := testCfg(srv.URL, "p1/m1")
	cfg.MaxSteps = 4
	reg := tools.WithSecurity(tools.New(), &tools.SecHooks{Eng: eng, Store: store, Runner: &sec.Runner{}})
	sess := New(cfg, gateway.NewPool(cfg), reg, dir)
	sess.AttachSecurity(eng)
	if err := sess.SetPlan(&sec.Plan{Engagement: "redaction", Approved: true, Auto: true,
		Steps: []sec.PlanStep{
			{ID: 1, Tool: "sec_crawl", Target: "127.0.0.1", Technique: sec.TechWeb},
			{ID: 2, Tool: "sec_proof", Target: "127.0.0.1", Technique: sec.TechWeb}}}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_ = captureStderr(t, func() { sess.Run(ctx, "test "+page.URL+"/") })

	secrets := map[string]string{
		"cookie":       cookieSecret,
		"bearer token": bearerSecret,
		"query value":  querySecret,
		"private key":  keySecret,
	}

	var prompt strings.Builder
	for _, req := range fake.requests {
		for _, m := range req.Messages {
			prompt.WriteString(m.Content)
			prompt.WriteString("\n")
		}
	}
	for name, secret := range secrets {
		if strings.Contains(prompt.String(), secret) {
			t.Errorf("the %s reached the prompt", name)
		}
	}

	logBytes, _ := os.ReadFile(filepath.Join(dir, "runs.jsonl"))
	for name, secret := range secrets {
		if strings.Contains(string(logBytes), secret) {
			t.Errorf("the %s reached runs.jsonl", name)
		}
	}

	recs, _ := sec.ReadRecords(sec.AuditPathFor(dir))
	fs, _ := store.All()
	data := sec.BuildReport(eng.Guard, fs, recs, sec.ReportOptions{})
	report := sec.RenderReport(data)
	htmlReport := sec.RenderReportHTML(data)
	for name, secret := range secrets {
		if strings.Contains(report, secret) {
			t.Errorf("the %s reached the markdown report", name)
		}
		if strings.Contains(htmlReport, secret) {
			t.Errorf("the %s reached the html report", name)
		}
	}

	if !strings.Contains(prompt.String(), "redacted") {
		t.Error("nothing was redacted in the prompt, so this test proved nothing")
	}
}

// The egress doors, by file and function. A door that stops calling redact is a
// door this test fails on. A new door has to be added to this list.
func TestEveryEgressDoorCallsRedaction(t *testing.T) {
	doors := []struct{ file, fn string }{
		{"agent.go", "func (s *Session) appendToolResult("},
		// One door for every record: the writers hand the record to AppendSeq,
		// and AppendSeq is where every field is redacted. Three writers each
		// doing their own redaction was the earlier shape and it mangled the
		// placeholder by running the rules twice.
		{"../sec/audit.go", "func (a *Audit) AppendSeq("},
		{"../sec/report.go", "func RenderReport("},
		{"../sec/report_html.go", "func RenderReportHTML("},
	}
	for _, d := range doors {
		src, err := os.ReadFile(d.file)
		if err != nil {
			t.Fatalf("%s: %v", d.file, err)
		}
		body := functionBody(string(src), d.fn)
		if body == "" {
			t.Fatalf("%s: function %q not found", d.file, d.fn)
		}
		if !strings.Contains(body, "redact.Redact(") && !strings.Contains(body, "Redact(") {
			t.Errorf("%s: %s calls no redaction at all, so that door leaks", d.file, d.fn)
		}
	}
	// One implementation: the sec package's own Redact is a wrapper, not a second
	// rule set. Without this the two lists drift and the older one wins by being
	// called last.
	src, err := os.ReadFile("../sec/audit.go")
	if err != nil {
		t.Fatal(err)
	}
	wrapper := functionBody(string(src), "func Redact(")
	if !strings.Contains(wrapper, "redact.Redact(") {
		t.Fatalf("sec.Redact is not the one implementation any more:\n%s", wrapper)
	}
	if len(redact.Cases()) < 8 {
		t.Fatalf("the redaction cases shrank to %d", len(redact.Cases()))
	}
}

func functionBody(src, sig string) string {
	i := strings.Index(src, sig)
	if i < 0 {
		return ""
	}
	rest := src[i:]
	if j := strings.Index(rest, "\n}\n"); j >= 0 {
		return rest[:j+3]
	}
	return rest
}
