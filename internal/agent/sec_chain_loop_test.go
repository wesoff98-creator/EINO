package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// The whole recon chain, driven through the agent loop rather than called tool
// by tool. The decider is a stand-in (no provider key belongs in a test), but it
// is a decider that only moves when it can read the previous step's real output:
// it looks for the port the scan reported before it probes, the URL the probe
// reported before it crawls, the parameter the crawl found before it proves. If
// the loop stops handing tool results back, this test stops at the first step.
//
// Everything else is real: the scope guard, the plan gate, the two scanner
// binaries (stand-ins that print output captured from the real ones), the HTTP
// server, discovery, the proof, the audit chain and the findings store.
func TestTheReconChainRunsThroughTheAgentLoop(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/search?q=hello">search</a></body></html>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body>results for %s<form action="/search"><input name="q"></form></body></html>`,
			r.URL.Query().Get("q"))
	})
	site := httptest.NewServer(mux)
	defer site.Close()
	u, _ := url.Parse(site.URL)

	dir := t.TempDir()
	now := time.Now().UTC()
	sc := &sec.Scope{
		Engagement:   "chain loop",
		AuthorizedBy: "Ahmed",
		StartsAt:     now.Add(-time.Hour).Format(time.RFC3339),
		EndsAt:       now.Add(time.Hour).Format(time.RFC3339),
		Targets:      []string{"127.0.0.1"},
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
	defer eng.Close()
	store, err := sec.OpenStore(sec.FindingsPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}

	// The two scanners are stand-ins that print what the real binaries printed,
	// aimed at the port this test's server is on.
	// The scanners are put on PATH, which is the same lookup the real tools go
	// through: the session builds its own runner, so a test that wants a
	// stand-in has to stand in where the code actually looks.
	fakeBin := t.TempDir()
	t.Setenv("PATH", fakeBin+":"+os.Getenv("PATH"))
	writeFake(t, fakeBin, "nmap", "Nmap version 7.95 ( https://nmap.org )", fmt.Sprintf(`<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 127.0.0.1">
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="%s"><state state="open"/>
<service name="http" product="Werkzeug httpd" version="2.2.3" extrainfo="Python 3.10.12"><cpe>cpe:/a:pallets:werkzeug:2.2.3</cpe></service></port></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>`, u.Port()))
	writeFake(t, fakeBin, "httpx", "projectdiscovery httpx v1.13.1", fmt.Sprintf(
		`{"url":%q,"input":%q,"status_code":200,"title":"Acme search","tech":["Flask:2.2.3"],"host":"127.0.0.1","port":%q,"scheme":"http","path":"/","method":"GET","content_type":"text/html","content_length":120}`,
		site.URL, site.URL, u.Port()))

	// What the stand-in saw at each step, so the test can show the handoff.
	var sawPort, sawEndpoint, sawParam bool
	var proofSaw string

	_, srv := newFake(t, func(n int, req gateway.ChatRequest, w http.ResponseWriter) {
		all := ""
		for _, m := range req.Messages {
			all += m.Content + "\n"
		}
		switch n {
		case 1:
			stream(w, toolChunk("m1", "c1", "nmap_scan", `{"target":"127.0.0.1","profile":"top"}`))
		case 2:
			// The scan's port has to be in what the model was handed.
			if strings.Contains(all, u.Port()) && strings.Contains(all, "Werkzeug") {
				sawPort = true
			}
			stream(w, toolChunk("m1", "c2", "httpx_probe", `{"target":"127.0.0.1"}`))
		case 3:
			if strings.Contains(all, site.URL) {
				sawEndpoint = true
			}
			stream(w, toolChunk("m1", "c3", "sec_crawl", fmt.Sprintf(`{"url":%q,"max_pages":10,"max_depth":2}`, site.URL+"/")))
		case 4:
			if strings.Contains(all, "params: q") {
				sawParam = true
			}
			stream(w, toolChunk("m1", "c4", "sec_params", fmt.Sprintf(`{"urls":[%q]}`, site.URL+"/search")))
		case 5:
			if !strings.Contains(all, "q") {
				stream(w, textChunk("m1", "discovery named no parameter, so there is nothing to prove"))
				return
			}
			stream(w, toolChunk("m1", "c5", "sec_proof", fmt.Sprintf(`{"class":"proof.echo","param":"q","why":"proving q because the search page reflects it","urls":[%q]}`, site.URL+"/search")))
		default:
			proofSaw = all
			stream(w, textChunk("m1", "done"))
		}
	})

	cfg := testCfg(srv.URL, "p1/m1")
	cfg.MaxSteps = 12
	reg := tools.WithSecurity(tools.New(), &tools.SecHooks{Eng: eng, Store: store})
	sess := New(cfg, gateway.NewPool(cfg), reg, dir)
	sess.AttachSecurity(eng)
	sess.Policy = tools.NewPolicy(tools.ModeAsk)
	sess.Auto = false
	plan := &sec.Plan{Engagement: "chain loop", Approved: true, Auto: true, Steps: []sec.PlanStep{
		{ID: 1, Tool: "nmap_scan", Target: "127.0.0.1", Technique: sec.TechEnum},
		{ID: 2, Tool: "httpx_probe", Target: "127.0.0.1", Technique: sec.TechWeb},
		{ID: 3, Tool: "sec_crawl", Target: "127.0.0.1", Technique: sec.TechWeb},
		{ID: 4, Tool: "sec_params", Target: "127.0.0.1", Technique: sec.TechWeb},
		{ID: 5, Tool: "sec_proof", Target: "127.0.0.1", Technique: sec.TechWeb, ProofClass: sec.ProofEcho},
	}}
	if err := sess.SetPlan(plan); err != nil {
		t.Fatalf("installing the plan: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	go sess.Run(ctx, "map "+site.URL+" and prove anything injectable")

	var statuses []string
	var summary string
	for ev := range sess.Events {
		if ev.Kind == KindText {
			summary += ev.Text
		}
		if ev.Kind == KindToolEnd {
			statuses = append(statuses, fmt.Sprintf("%s:%s", ev.Name, ev.Status))
			t.Logf("%s -> %s: %s", ev.Name, ev.Status, firstLineOf(ev.Output))
		}
		if ev.Kind == KindDone {
			break
		}
	}

	// Every step the chain needs actually ran, in order, and succeeded.
	want := []string{"nmap_scan:ok", "httpx_probe:ok", "sec_crawl:ok", "sec_params:ok", "sec_proof:ok"}
	got := strings.Join(statuses, " ")
	if !strings.Contains(got, strings.Join(want, " ")) {
		t.Fatalf("the chain did not run in order.\nwant: %v\ngot:  %v", want, statuses)
	}
	if !sawPort {
		t.Fatal("the model was not handed the port the scan reported")
	}
	if !sawEndpoint {
		t.Fatal("the model was not handed the URL the probe reported")
	}
	if !sawParam {
		t.Fatal("the model was not handed the parameter the crawl found")
	}
	// The playbook ends the turn on a confirmation, so the model does not get
	// another turn to describe it: the loop states the result itself, from the
	// records. That is the point of the structural stop - the sentence about
	// what happened is not written by the model.
	if !strings.Contains(summary, "1 confirmed") || !strings.Contains(summary, "confirmed q") {
		t.Fatalf("the end state must state the confirmation from the records:\n%s", summary)
	}
	if proofSaw != "" {
		t.Logf("the model saw the proof result too:\n%s", proofSaw)
	}

	// And the engagement holds a confirmed finding with its evidence.
	found, err := store.All()
	if err != nil {
		t.Fatal(err)
	}
	confirmed := 0
	for _, fd := range found {
		if fd.Confidence == sec.ConfidenceConfirmed {
			confirmed++
		}
	}
	if confirmed == 0 {
		t.Fatalf("the chain confirmed an echo and stored nothing confirmed: %+v", found)
	}
}

// writeFake writes a stand-in binary that answers a version check and then
// prints the given output.
func writeFake(t *testing.T, dir, name, version, out string) string {
	t.Helper()
	path := fmt.Sprintf("%s/%s", dir, name)
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ] || [ \"$1\" = \"-version\" ] || [ \"$1\" = \"-V\" ]; then\n" +
		"  echo '" + version + "'\n  exit 0\nfi\n" +
		"cat <<'OUT'\n" + out + "\nOUT\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}
