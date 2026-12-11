package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// fakeTool writes a script that answers the version flag and, for a scan,
// prints canned output. It also drops a marker file whenever it is actually
// executed, so a test can prove a tool never ran.
func fakeTool(t *testing.T, dir, name, version, scan string) (string, string) {
	t.Helper()
	marker := filepath.Join(dir, name+".ran")
	path := filepath.Join(dir, name)
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ] || [ \"$1\" = \"-version\" ] || [ \"$1\" = \"-V\" ]; then\n" +
		"  echo '" + version + "'\n  exit 0\nfi\n" +
		"echo run >> '" + marker + "'\n" +
		"cat <<'OUT'\n" + scan + "\nOUT\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, marker
}

const nmapXML = `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 10.0.0.5">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="8080"><state state="filtered"/><service name="http-proxy"/></port>
</ports></host></nmaprun>`

const httpxJSONL = `{"url":"http://10.0.0.5/","status_code":200,"title":"Acme admin","tech":["nginx"],"webserver":"nginx/1.24.0"}
{"url":"http://10.0.0.5/login","status_code":401,"title":"Login"}`

func scanHooks(t *testing.T, path, bin string) (*SecHooks, string) {
	t.Helper()
	eng, hooks := testEng(t, []string{"10.0.0.5"})
	hooks.Runner = &sec.Runner{Look: func(name string) (string, error) {
		if name != bin {
			t.Fatalf("the wrapper looked up %q, expected %q", name, bin)
		}
		return path, nil
	}}
	hooks.Store = eng.Store
	return hooks, eng.Dir
}

func TestNmapWrapperStoresFindingsWithEvidence(t *testing.T) {
	dir := t.TempDir()
	path, marker := fakeTool(t, dir, "nmap", "Nmap version 7.94 ( https://nmap.org )", nmapXML)
	hooks, _ := scanHooks(t, path, "nmap")

	tool := nmapScanTool(hooks)
	res, err := tool.Run(context.Background(), map[string]any{"target": "10.0.0.5", "profile": "top"}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("nmap_scan: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the scanner was never executed")
	}
	if !strings.Contains(res.Output, "22/tcp open (ssh)") || !strings.Contains(res.Output, "23/tcp open (telnet)") {
		t.Fatalf("output does not name the open ports:\n%s", res.Output)
	}
	if strings.Contains(res.Output, "8080") {
		t.Fatalf("a filtered port was reported as a result:\n%s", res.Output)
	}

	fs, err := hooks.Store.All()
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("want 2 findings (one per open port), got %d: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if err := f.Evidence.Validate(); err != nil {
			t.Fatalf("finding %q has no usable evidence: %v", f.Title, err)
		}
		if f.Evidence.AuditSeq == 0 {
			t.Fatalf("finding %q does not point at the audit chain", f.Title)
		}
		if f.Confidence != sec.ConfidenceObserved {
			t.Fatalf("phase 2 may only claim observed, got %q", f.Confidence)
		}
		if !strings.Contains(f.Evidence.Raw, "portid") {
			t.Fatalf("evidence does not carry the nmap element: %q", f.Evidence.Raw)
		}
	}
	// telnet is the one with a reason, and it is low, not high: phase 2 does
	// not claim vulnerabilities.
	var telnet *sec.Finding
	for i := range fs {
		if fs[i].Port == 23 {
			telnet = &fs[i]
		}
	}
	if telnet == nil || telnet.Severity != "low" || !strings.Contains(telnet.Detail, "clear text") {
		t.Fatalf("telnet finding is wrong: %+v", telnet)
	}
}

func TestHttpxWrapperStoresFindings(t *testing.T) {
	dir := t.TempDir()
	path, _ := fakeTool(t, dir, "httpx", "projectdiscovery httpx v1.6.0", httpxJSONL)
	hooks, _ := scanHooks(t, path, "httpx")
	tool := httpxProbeTool(hooks)
	// An explicit URL is probed as given; a bare host is resolved from the
	// stored open ports, which is a different test.
	res, err := tool.Run(context.Background(), map[string]any{"target": "http://10.0.0.5:8080/"}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("httpx_probe: %v", err)
	}
	if !strings.Contains(res.Output, "Acme admin") {
		t.Fatalf("output lost the title:\n%s", res.Output)
	}
	fs, _ := hooks.Store.All()
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d", len(fs))
	}
	for _, f := range fs {
		if !strings.Contains(f.Evidence.Raw, `"status_code"`) {
			t.Fatalf("evidence is not the httpx line: %q", f.Evidence.Raw)
		}
	}
}

// The collision check: a program called httpx that is not the scanner must be
// refused before it is handed scanner arguments.
func TestWrapperRefusesTheWrongProgram(t *testing.T) {
	dir := t.TempDir()
	path, marker := fakeTool(t, dir, "httpx", "The httpx command line client could not run because the required dependencies were not installed.", "")
	hooks, _ := scanHooks(t, path, "httpx")
	tool := httpxProbeTool(hooks)
	_, err := tool.Run(context.Background(), map[string]any{"target": "10.0.0.5"}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatal("the wrong program was accepted")
	}
	if !strings.Contains(err.Error(), "not httpx") {
		t.Fatalf("the error does not say what is wrong: %v", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the wrong program was executed anyway")
	}
}

func TestWrapperRefusesAMissingTool(t *testing.T) {
	eng, hooks := testEng(t, []string{"10.0.0.5"})
	hooks.Store = eng.Store
	hooks.Runner = &sec.Runner{Look: func(name string) (string, error) {
		return "", os.ErrNotExist
	}}
	_, err := nmapScanTool(hooks).Run(context.Background(), map[string]any{"target": "10.0.0.5"}, &Ctx{SecHooks: hooks})
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("want an install hint, got %v", err)
	}
	if !strings.Contains(err.Error(), "pkg install nmap") {
		t.Fatalf("the hint should be the Termux command: %v", err)
	}
}

// The wrapper asks the guard itself, so a target outside the scope never
// reaches the scanner even if the plan gate were bypassed.
func TestWrapperRefusesOutOfScopeTarget(t *testing.T) {
	dir := t.TempDir()
	path, marker := fakeTool(t, dir, "nmap", "Nmap version 7.94", nmapXML)
	hooks, _ := scanHooks(t, path, "nmap")
	_, err := nmapScanTool(hooks).Run(context.Background(), map[string]any{"target": "10.0.0.7"}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatal("an out-of-scope target was scanned")
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the scanner ran on an out-of-scope target")
	}
	var r *sec.Refusal
	if !asRefusal(err, &r) || r.Code != sec.CodeOutOfScope {
		t.Fatalf("want an out_of_scope refusal, got %v", err)
	}
}

// A finding with no evidence is not storable. This is the rule the whole store
// exists for: the report may not say anything the tool output does not say.
func TestFindingWithoutEvidenceIsRefused(t *testing.T) {
	dir := t.TempDir()
	st, err := sec.OpenStore(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	base := sec.Finding{
		Title: "something", Severity: "low", Confidence: sec.ConfidenceObserved,
		Target: "10.0.0.5", Technique: "enum", Tool: "nmap",
		Evidence: sec.Evidence{Tool: "nmap", Argv: []string{"-sV", "10.0.0.5"}, Target: "10.0.0.5", Raw: "<port/>"},
	}
	if _, err := st.Add(base); err != nil {
		t.Fatalf("the base finding should store: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*sec.Finding)
	}{
		{"no raw output", func(f *sec.Finding) { f.Evidence.Raw = "  " }},
		{"no tool", func(f *sec.Finding) { f.Evidence.Tool = "" }},
		{"no argv", func(f *sec.Finding) { f.Evidence.Argv = nil }},
		{"no target", func(f *sec.Finding) { f.Evidence.Target = "" }},
		{"no severity", func(f *sec.Finding) { f.Severity = "" }},
		{"invented confidence", func(f *sec.Finding) { f.Confidence = "certain" }},
	}
	for _, c := range cases {
		f := base
		f.Evidence = base.Evidence
		f.Title = "second"
		c.mut(&f)
		if _, err := st.Add(f); err == nil {
			t.Fatalf("%s: the store accepted a finding it cannot support", c.name)
		}
	}
	fs, _ := st.All()
	if len(fs) != 1 {
		t.Fatalf("a rejected finding was written anyway: %d in the store", len(fs))
	}
}

// A retest that reports the same fact updates the finding instead of adding a
// second one: a report that counts the same port twice is a wrong report.
func TestRetestUpdatesInsteadOfDuplicating(t *testing.T) {
	dir := t.TempDir()
	st, err := sec.OpenStore(filepath.Join(dir, "findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	f := sec.Finding{
		Title: "22/tcp open (ssh)", Severity: "info", Confidence: sec.ConfidenceObserved,
		Target: "10.0.0.5", Port: 22, Technique: "enum", Tool: "nmap",
		Evidence: sec.Evidence{Tool: "nmap", Argv: []string{"-sV", "10.0.0.5"}, Target: "10.0.0.5", Raw: "<port/>"},
	}
	first, err := st.Add(f)
	if err != nil {
		t.Fatal(err)
	}
	f.Evidence.Raw = "<port second run/>"
	second, err := st.Add(f)
	if err != nil {
		t.Fatal(err)
	}
	if first.ID != second.ID {
		t.Fatalf("the same fact got two ids: %s and %s", first.ID, second.ID)
	}
	fs, _ := st.All()
	if len(fs) != 1 {
		t.Fatalf("want one finding after a retest, got %d", len(fs))
	}
	if fs[0].Evidence.Raw != "<port second run/>" {
		t.Fatal("the retest did not refresh the evidence")
	}
}

func asRefusal(err error, target **sec.Refusal) bool {
	for err != nil {
		if r, ok := err.(*sec.Refusal); ok {
			*target = r
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// Every wrapped tool runs a binary found on PATH, and PATH can hold a different
// program with the same name. httpx is the dangerous one (a Python HTTP client
// ships under that name), nmap is the plausible one (a wrapper script). Both
// must be refused before anything runs.
func TestEveryWrapperRefusesTheWrongProgram(t *testing.T) {
	cases := []struct {
		tool    string
		bin     string
		version string
		run     func(hooks *SecHooks) (*Tool, map[string]any)
	}{
		{"nmap_scan", "nmap", "some-other-tool 1.0", func(h *SecHooks) (*Tool, map[string]any) {
			return nmapScanTool(h), map[string]any{"target": "10.0.0.5", "profile": "top"}
		}},
		{"httpx_probe", "httpx", "Python httpx 0.27.0", func(h *SecHooks) (*Tool, map[string]any) {
			return httpxProbeTool(h), map[string]any{"target": "10.0.0.5"}
		}},
	}
	for _, c := range cases {
		t.Run(c.tool, func(t *testing.T) {
			dir := t.TempDir()
			path, marker := fakeTool(t, dir, c.bin, c.version, "")
			hooks, _ := scanHooks(t, path, c.bin)
			tool, args := c.run(hooks)
			_, err := tool.Run(context.Background(), args, &Ctx{SecHooks: hooks})
			if err == nil {
				t.Fatal("the wrong program was accepted")
			}
			if !strings.Contains(err.Error(), "not "+c.bin) {
				t.Fatalf("the error does not say what is wrong: %v", err)
			}
			if _, statErr := os.Stat(marker); statErr == nil {
				t.Fatal("the wrong program was executed anyway")
			}
		})
	}
}

// stdinTool writes a script that answers its version flag, records the stdin it
// received and prints canned output.
func stdinTool(t *testing.T, dir, name, version, out string) (path, stdinFile string) {
	t.Helper()
	stdinFile = filepath.Join(dir, name+".stdin")
	path = filepath.Join(dir, name)
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"-version\" ] || [ \"$1\" = \"--version\" ]; then\n  echo '" + version + "'\n  exit 0\nfi\n" +
		"cat > '" + stdinFile + "'\n" +
		"cat <<'OUT'\n" + out + "\nOUT\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, stdinFile
}

// The web probe has to follow the port scan: probing port 80 on a host whose
// only web service is on 8080 produces a clean-looking zero that says nothing.
func TestHttpxProbesThePortsNmapFound(t *testing.T) {
	dir := t.TempDir()
	nmapPath, _ := fakeTool(t, dir, "nmap", "Nmap version 7.94", nmapXML)
	hooks, _ := scanHooks(t, nmapPath, "nmap")
	if _, err := nmapScanTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5", "profile": "top"}, &Ctx{SecHooks: hooks}); err != nil {
		t.Fatal(err)
	}

	// nmapXML keeps 8080 filtered on purpose, so the web port is added here the
	// way a scan that saw it open would have stored it.
	if _, err := hooks.Store.Add(sec.Finding{
		Title: "8080/tcp open (http-proxy)", Severity: "info", Confidence: sec.ConfidenceObserved,
		Target: "10.0.0.5", Port: 8080, Service: "http-proxy", Technique: sec.TechEnum, Tool: "nmap",
		Detail: "open port",
		Evidence: sec.Evidence{Tool: "nmap", Argv: []string{"-oX", "-", "-sV", "10.0.0.5"}, Exit: 0,
			Target: "10.0.0.5", Raw: `<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>`},
	}); err != nil {
		t.Fatal(err)
	}
	httpxPath, stdinFile := stdinTool(t, dir, "httpx", "projectdiscovery httpx v1.13.1",
		`{"url":"http://10.0.0.5:8080/","status_code":200,"title":"Acme admin"}`)
	hooks.Runner = &sec.Runner{Look: func(name string) (string, error) {
		if name != "httpx" {
			t.Fatalf("unexpected lookup %q", name)
		}
		return httpxPath, nil
	}}
	res, err := httpxProbeTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5"}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("httpx_probe: %v", err)
	}
	got, _ := os.ReadFile(stdinFile)
	if !strings.Contains(string(got), "http://10.0.0.5:8080") {
		t.Fatalf("httpx was not given the port nmap found; stdin was %q", string(got))
	}
	if strings.Contains(string(got), "10.0.0.5:80\n") {
		t.Fatalf("httpx was given a guessed port 80: %q", string(got))
	}
	if !strings.Contains(res.Output, "probing http://10.0.0.5:8080 (nmap found http-proxy on port 8080)") {
		t.Fatalf("the block does not say which URL it chose and why:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "Acme admin") {
		t.Fatalf("output lost the title:\n%s", res.Output)
	}
}

// With nothing scanned, there is no basis for a probe. It must refuse, not
// guess port 80.
func TestHttpxRefusesToGuessWithNoStoredPorts(t *testing.T) {
	dir := t.TempDir()
	path, stdinFile := stdinTool(t, dir, "httpx", "projectdiscovery httpx v1.13.1", "")
	hooks, _ := scanHooks(t, path, "httpx")
	_, err := httpxProbeTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5"}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatal("a bare host with no scanned ports was probed anyway")
	}
	if !strings.Contains(err.Error(), "no open ports are stored") {
		t.Fatalf("the refusal does not say why: %v", err)
	}
	if _, statErr := os.Stat(stdinFile); statErr == nil {
		t.Fatal("httpx was executed with no basis for the target")
	}
}

// nmap writes valid XML that says the scan failed. That must never be read as a
// host with no open ports.
const nmapFailedXML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -oX - -T3 -Pn -sV --version-light 10.0.0.5">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports></ports></host>
<runstats><finished time="1700000000" timestr="Thu Dec 11 06:00:00 2026" summary="Nmap done" elapsed="0.10" exit="error" errormsg="NSE: failed to initialize the script engine:&#xa;could not locate nse_main.lua"/></runstats>
</nmaprun>`

func TestFailedNmapIsNotACleanEmptyScan(t *testing.T) {
	dir := t.TempDir()
	path, _ := fakeTool(t, dir, "nmap", "Nmap version 6.49BETA1", nmapFailedXML)
	hooks, engDir := scanHooks(t, path, "nmap")
	res, err := nmapScanTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5", "profile": "top"}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatalf("a failed scan returned success:\n%s", res.Output)
	}
	if strings.Contains(res.Output, "0 open port(s)") || strings.Contains(res.Output, "0 finding(s) stored") {
		t.Fatalf("a failed scan printed an empty-result line:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "FAILED") || !strings.Contains(res.Output, "nse_main.lua") {
		t.Fatalf("the block does not say the scan failed and why:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "this host was not scanned") {
		t.Fatalf("the block does not say the host was not scanned:\n%s", res.Output)
	}
	if fs, _ := hooks.Store.All(); len(fs) != 0 {
		t.Fatalf("a failed scan stored %d findings", len(fs))
	}
	runs, _ := os.ReadFile(filepath.Join(engDir, "runs.jsonl"))
	if !strings.Contains(string(runs), "scan failed") {
		t.Fatalf("the audit log does not record the failure:\n%s", string(runs))
	}
}

// A static nmap has no NSE engine, so -sV fails while a plain scan works. The
// scan must be re-run without version detection, and say so.
func TestNmapRetriesWithoutVersionDetection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nmap")
	marker := filepath.Join(dir, "runs.log")
	script := "#!/bin/sh\n" +
		"case \"$1\" in --version) echo 'Nmap version 6.49BETA1'; exit 0;; esac\n" +
		"echo \"$*\" >> '" + marker + "'\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$a\" = \"-sV\" ]; then\n" +
		"    printf '%s' '" + strings.ReplaceAll(nmapFailedXML, "'", "") + "'\n" +
		"    exit 1\n" +
		"  fi\n" +
		"done\n" +
		"cat <<'OUT'\n" + nmapXML + "\nOUT\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	hooks, _ := scanHooks(t, path, "nmap")
	res, err := nmapScanTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5", "profile": "top"}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("the retry without -sV did not happen: %v\n%s", err, res.Output)
	}
	if !strings.Contains(res.Output, "version detection is unavailable") {
		t.Fatalf("the block does not say version detection was skipped:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "22/tcp open (ssh)") {
		t.Fatalf("the retry did not produce the ports:\n%s", res.Output)
	}
	log, _ := os.ReadFile(marker)
	if !strings.Contains(string(log), "-sV") || strings.Count(string(log), "\n") < 2 {
		t.Fatalf("the scan was not tried twice:\n%s", string(log))
	}
	if !hooks.Runner.NSEMissing() {
		t.Fatal("the missing NSE engine was not remembered, so the next scan pays for it again")
	}
}

// A tool's -version output starts with a banner, not a version. httpx prints
// ASCII art and nmap prints a blank line first, so the block header used to
// read "tool __    __  __       _  __" or "()" instead of the version.
func TestVerifyReportsAVersionNotABanner(t *testing.T) {
	cases := []struct {
		bin, out, want string
	}{
		{"httpx", "   __    __  __       _  __\n  / /_  / /_/ /_____ | |/ /\n\n\t\tprojectdiscovery.io\n\nCurrent Version: v1.13.1\n", "1.13.1"},
		{"nmap", "\nNmap version 6.49BETA1 ( https://nmap.org )\nPlatform: x86_64\n", "6.49BETA1"},
	}
	for _, c := range cases {
		t.Run(c.bin, func(t *testing.T) {
			dir := t.TempDir()
			path, _ := fakeTool(t, dir, c.bin, c.out, "")
			r := &sec.Runner{Look: func(string) (string, error) { return path, nil }}
			v, err := r.Verify(context.Background(), c.bin)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if !strings.Contains(v.Version, c.want) {
				t.Fatalf("version %q does not contain %q", v.Version, c.want)
			}
			if strings.Contains(v.Version, "__") {
				t.Fatalf("the version is the ASCII banner: %q", v.Version)
			}
		})
	}
}

// A refused tool is a refusal, not a step that vanished: it must be in the
// audit log with a result record, next to the run that preceded it.
func TestRefusedToolIsRecordedInTheAudit(t *testing.T) {
	dir := t.TempDir()
	path, marker := fakeTool(t, dir, "nmap", "impostor 1.0", "")
	hooks, engDir := scanHooks(t, path, "nmap")
	res, err := nmapScanTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5", "profile": "top"}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatal("the impostor was accepted")
	}
	if !strings.Contains(res.Output, "refused before it ran") || !strings.Contains(res.Output, "impostor 1.0") {
		t.Fatalf("the refusal does not name the program and what it said: %q", res.Output)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the impostor was executed")
	}
	runs, _ := os.ReadFile(filepath.Join(engDir, "runs.jsonl"))
	if !strings.Contains(string(runs), `"refused: `) || !strings.Contains(string(runs), "impostor 1.0") {
		t.Fatalf("the refusal is not in the audit log:\n%s", string(runs))
	}
	if !strings.Contains(string(runs), `"kind":"result"`) {
		t.Fatalf("no result record was written for the refusal:\n%s", string(runs))
	}
}

// httpx v1.13.1 does not read stdin through -l: it prints "[FTL] No input
// provided" and exits 1. The wrapper must not ask for that, and a non-zero exit
// must be reported as a failed probe, never as "0 endpoint(s)".
func TestHttpxReadsStdinWithoutTheListFlag(t *testing.T) {
	dir := t.TempDir()
	nmapPath, _ := fakeTool(t, dir, "nmap", "Nmap version 6.49BETA1", nmapXML)
	hooks, _ := scanHooks(t, nmapPath, "nmap")
	if _, err := nmapScanTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5", "profile": "top"}, &Ctx{SecHooks: hooks}); err != nil {
		t.Fatal(err)
	}
	if _, err := hooks.Store.Add(sec.Finding{
		Title: "8080/tcp open (http-alt)", Severity: "info", Confidence: sec.ConfidenceObserved,
		Target: "10.0.0.5", Port: 8080, Service: "http-alt", Technique: sec.TechEnum, Tool: "nmap",
		Evidence: sec.Evidence{Tool: "nmap", Argv: []string{"-oX", "-"}, Target: "10.0.0.5",
			Raw: `<port protocol="tcp" portid="8080"><state state="open"/><service name="http-alt"/></port>`},
	}); err != nil {
		t.Fatal(err)
	}

	// A stand-in with the real tool's behaviour: -l is a fatal error, and
	// otherwise it reads URLs from stdin.
	path := filepath.Join(dir, "httpx")
	argvFile := filepath.Join(dir, "httpx.argv")
	stdinFile := filepath.Join(dir, "httpx.stdin")
	script := "#!/bin/sh\n" +
		"case \"$1\" in -version|--version) printf '   __    __  __       _  __\\n  / /_  / /_/ /_____ | |/ /\\n\\n\\t\\tprojectdiscovery.io\\n\\nCurrent Version: v1.13.1\\n'; exit 0;; esac\n" +
		"echo \"$*\" > '" + argvFile + "'\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$a\" = \"-l\" ]; then echo '[FTL] No input provided: no files found' >&2; exit 1; fi\n" +
		"done\n" +
		"cat > '" + stdinFile + "'\n" +
		"echo '{\"url\":\"http://10.0.0.5:8080/\",\"status_code\":200,\"title\":\"Acme Internal Portal\",\"tech\":[\"Python\"]}'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	hooks.Runner = &sec.Runner{Look: func(string) (string, error) { return path, nil }}

	res, err := httpxProbeTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5"}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatalf("httpx_probe: %v\n%s", err, res.Output)
	}
	argv, _ := os.ReadFile(argvFile)
	if strings.Contains(string(argv), " -l") {
		t.Fatalf("the wrapper still passes -l: %q", string(argv))
	}
	got, _ := os.ReadFile(stdinFile)
	if !strings.Contains(string(got), "http://10.0.0.5:8080") {
		t.Fatalf("the URL never reached stdin: %q", string(got))
	}
	if !strings.Contains(res.Output, "Acme Internal Portal") {
		t.Fatalf("the endpoint was not reported:\n%s", res.Output)
	}
	if fs, _ := hooks.Store.All(); len(fs) == 0 {
		t.Fatal("the web finding was not stored")
	}
}

// A probe that exits non-zero did nothing, and must not read as a clean zero.
func TestFailedHttpxIsNotAnEmptyProbe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "httpx")
	script := "#!/bin/sh\n" +
		"case \"$1\" in -version|--version) printf '   __    __  __       _  __\\n  / /_  / /_/ /_____ | |/ /\\n\\n\\t\\tprojectdiscovery.io\\n\\nCurrent Version: v1.13.1\\n'; exit 0;; esac\n" +
		"echo '[FTL] No input provided: no files found' >&2\n" +
		"exit 1\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	hooks, engDir := scanHooks(t, path, "httpx")
	if _, err := hooks.Store.Add(sec.Finding{
		Title: "8080/tcp open (http-alt)", Severity: "info", Confidence: sec.ConfidenceObserved,
		Target: "10.0.0.5", Port: 8080, Service: "http-alt", Technique: sec.TechEnum, Tool: "nmap",
		Evidence: sec.Evidence{Tool: "nmap", Argv: []string{"-oX", "-"}, Target: "10.0.0.5",
			Raw: `<port protocol="tcp" portid="8080"><state state="open"/></port>`},
	}); err != nil {
		t.Fatal(err)
	}
	res, err := httpxProbeTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5"}, &Ctx{SecHooks: hooks})
	if err == nil {
		t.Fatalf("a failed probe returned success:\n%s", res.Output)
	}
	if strings.Contains(res.Output, "0 endpoint(s)") || strings.Contains(res.Output, "no HTTP response was reported") {
		t.Fatalf("a failed probe printed an empty-result line:\n%s", res.Output)
	}
	if !strings.Contains(res.Output, "FAILED") || !strings.Contains(res.Output, "No input provided") {
		t.Fatalf("the block does not say the probe failed and why:\n%s", res.Output)
	}
	runs, _ := os.ReadFile(filepath.Join(engDir, "runs.jsonl"))
	if !strings.Contains(string(runs), "probe failed") {
		t.Fatalf("the audit log does not record the failed probe:\n%s", string(runs))
	}
}

// The caption closes the block. Above the rows it read backwards, and on a
// clipped block it looked like a heading for the evidence lines.
func TestFindingsCaptionComesLast(t *testing.T) {
	dir := t.TempDir()
	path, _ := fakeTool(t, dir, "nmap", "Nmap version 6.49BETA1", nmapXML)
	hooks, _ := scanHooks(t, path, "nmap")
	if _, err := nmapScanTool(hooks).Run(context.Background(),
		map[string]any{"target": "10.0.0.5", "profile": "top"}, &Ctx{SecHooks: hooks}); err != nil {
		t.Fatal(err)
	}
	res, err := secFindingsTool(hooks).Run(context.Background(), map[string]any{}, &Ctx{SecHooks: hooks})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(res.Output, "\n"), "\n")
	last := lines[len(lines)-1]
	if !strings.Contains(last, "every line above is backed by a stored finding") {
		t.Fatalf("the caption is not the last line; the block ends with %q", last)
	}
	// And the evidence lines are below the ranked rows, not above them.
	var row, evidence int
	for i, l := range lines {
		if strings.Contains(l, "22/tcp open (ssh)") && !strings.Contains(l, "evidence:") {
			row = i
		}
		if strings.Contains(l, "evidence: nmap") {
			evidence = i
		}
	}
	if row == 0 || evidence < row {
		t.Fatalf("rows and evidence are out of order (row %d, evidence %d):\n%s", row, evidence, res.Output)
	}
}
