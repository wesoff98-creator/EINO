package main

import (
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// These tests run the real binary, because the bug they pin was in what the
// process printed and which code it exited with, not in a function's return
// value.

var (
	buildOnce sync.Once
	builtPath string
	buildErr  error
)

func testBinary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "eino-bin-")
		if err != nil {
			buildErr = err
			return
		}
		builtPath = filepath.Join(dir, "eino")
		cmd := exec.Command("go", "build", "-o", builtPath, ".")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = err
			builtPath = string(out)
			return
		}
	})
	if buildErr != nil {
		t.Fatalf("building the binary: %v\n%s", buildErr, builtPath)
	}
	return builtPath
}

type run struct {
	stdout string
	stderr string
	code   int
}

func runSec(t *testing.T, home string, args ...string) run {
	t.Helper()
	bin := testBinary(t)
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "EINO_HOME="+home)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("running %v: %v", args, err)
	}
	return run{stdout: out.String(), stderr: errb.String(), code: code}
}

// The bug from the live run: with no --dir the command printed nothing and
// exited quietly. Silence from a guard reads as "allowed", so every one of
// these must say something on stdout and exit non-zero.
func TestSecCommandsNeverGoQuietWithoutDir(t *testing.T) {
	home := t.TempDir()
	for _, args := range [][]string{
		{"sec", "show"},
		{"sec", "check", "10.0.0.5"},
		{"sec", "doctor"},
		{"sec", "confirm", "--by", "Ahmed"},
	} {
		name := strings.Join(args, " ")
		t.Run(name, func(t *testing.T) {
			r := runSec(t, home, args...)
			if r.code == 0 {
				t.Errorf("%q exited 0 with no engagement; a guard must not answer silence", name)
			}
			if strings.TrimSpace(r.stdout) == "" {
				t.Errorf("%q printed nothing on stdout (stderr was %q); a terminal that hides stderr would show an empty screen", name, r.stderr)
			}
			if !strings.Contains(r.stdout, "--dir") {
				t.Errorf("%q does not say which flag to pass:\n%s", name, r.stdout)
			}
		})
	}
}

// With one engagement and no --dir, the command has to say which one it used.
func TestSecCheckSaysWhichEngagementItUsed(t *testing.T) {
	home := t.TempDir()
	if r := runSec(t, home, "sec", "init", "--engagement", "phone box", "--targets", "10.0.0.5"); r.code != 0 {
		t.Fatalf("init failed: %s%s", r.stdout, r.stderr)
	}
	// The very next command a person runs has no --dir either.
	if r := runSec(t, home, "sec", "confirm", "--by", "Ahmed", "--yes"); r.code != 0 {
		t.Fatalf("confirm without --dir failed: %s%s", r.stdout, r.stderr)
	}
	eng := filepath.Join(home, "sec", "phone-box")

	r := runSec(t, home, "sec", "check", "10.0.0.5")
	if r.code != 0 {
		t.Fatalf("an in-scope target should pass: %s%s", r.stdout, r.stderr)
	}
	if !strings.Contains(r.stdout, "using engagement") || !strings.Contains(r.stdout, eng) {
		t.Errorf("check did not say which engagement it used:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, "allowed") {
		t.Errorf("check did not say the target is allowed:\n%s", r.stdout)
	}

	// An out-of-scope target with no --dir is still a refusal, loudly.
	r = runSec(t, home, "sec", "check", "10.0.0.99")
	if r.code == 0 {
		t.Error("an out-of-scope target exited 0")
	}
	if !strings.Contains(r.stdout, "out_of_scope") {
		t.Errorf("the refusal code is not on stdout:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, "using engagement") {
		t.Errorf("the refusal does not say which engagement it applied:\n%s", r.stdout)
	}
}

// Two engagements, no --dir: the newest wins and is named.
func TestSecShowNamesTheEngagementItPicked(t *testing.T) {
	home := t.TempDir()
	older := filepath.Join(home, "sec", "old-eng")
	newer := filepath.Join(home, "sec", "new-eng")
	for _, e := range []string{older, newer} {
		if r := runSec(t, home, "sec", "init", "--engagement", filepath.Base(e), "--targets", "10.0.0.5", "--dir", e); r.code != 0 {
			t.Fatalf("init %s: %s%s", e, r.stdout, r.stderr)
		}
		if r := runSec(t, home, "sec", "confirm", "--by", "Ahmed", "--yes", "--dir", e); r.code != 0 {
			t.Fatalf("confirm %s: %s%s", e, r.stdout, r.stderr)
		}
	}
	// Make the second one unambiguously newer.
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(sec.ScopePathFor(newer), future, future); err != nil {
		t.Fatal(err)
	}
	r := runSec(t, home, "sec", "show")
	if r.code != 0 {
		t.Fatalf("show failed: %s%s", r.stdout, r.stderr)
	}
	if !strings.Contains(r.stdout, "using engagement") {
		t.Errorf("show does not say which engagement it used:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, newer) {
		t.Errorf("show did not pick the most recent engagement:\n%s", r.stdout)
	}
}

// Standing in the engagement directory is enough: no --dir needed.
func TestSecUsesTheScopeInTheCurrentDirectory(t *testing.T) {
	home := t.TempDir()
	eng := filepath.Join(home, "cwd-eng")
	if r := runSec(t, home, "sec", "init", "--engagement", "cwd", "--targets", "10.0.0.5", "--dir", eng); r.code != 0 {
		t.Fatalf("init: %s%s", r.stdout, r.stderr)
	}
	if r := runSec(t, home, "sec", "confirm", "--by", "Ahmed", "--yes", "--dir", eng); r.code != 0 {
		t.Fatalf("confirm: %s%s", r.stdout, r.stderr)
	}
	bin := testBinary(t)
	cmd := exec.Command(bin, "sec", "check", "10.0.0.5")
	cmd.Dir = eng
	cmd.Env = append(os.Environ(), "EINO_HOME="+home)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("check from inside the engagement: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "scope.json in the current directory") {
		t.Errorf("check did not use the scope in the current directory:\n%s", out)
	}
}

// A bad --dir is an error, and the error names the engagements that do exist.
func TestSecBadDirListsTheEngagements(t *testing.T) {
	home := t.TempDir()
	eng := filepath.Join(home, "real-eng")
	if r := runSec(t, home, "sec", "init", "--engagement", "real", "--targets", "10.0.0.5", "--dir", eng); r.code != 0 {
		t.Fatalf("init: %s%s", r.stdout, r.stderr)
	}
	r := runSec(t, home, "sec", "show", "--dir", filepath.Join(home, "nope"))
	if r.code == 0 {
		t.Fatal("a bad --dir exited 0")
	}
	if !strings.Contains(r.stdout, "nope") {
		t.Errorf("the error does not name the path that failed:\n%s", r.stdout)
	}
}

// The live report: `sec confirm | head -3` left the scope a draft because the
// process died on a broken pipe before it wrote the record. The test forces the
// failing world instead of hoping for the race: the reader exits without
// reading a byte, so the summary write cannot succeed. The authorization must
// still be recorded.
func TestSecConfirmWritesEvenWhenStdoutDies(t *testing.T) {
	home := t.TempDir()
	eng := filepath.Join(home, "eng")
	if r := runSec(t, home, "sec", "init", "--engagement", "piped", "--targets", "10.0.0.5", "--dir", eng); r.code != 0 {
		t.Fatalf("init: %s%s", r.stdout, r.stderr)
	}
	bin := testBinary(t)
	cmd := exec.Command("sh", "-c", fmt.Sprintf("%q sec confirm --dir %q --by Ahmed --yes | true", bin, eng))
	cmd.Env = append(os.Environ(), "EINO_HOME="+home)
	out, _ := cmd.CombinedOutput()

	raw, err := os.ReadFile(filepath.Join(eng, "scope.json"))
	if err != nil {
		t.Fatalf("scope.json: %v\n%s", err, out)
	}
	if !strings.Contains(string(raw), `"confirmed": true`) {
		t.Fatalf("the scope is still a draft after a broken pipe:\n%s\n%s", raw, out)
	}
	if _, err := os.Stat(filepath.Join(eng, "authorization.jsonl")); err != nil {
		t.Fatalf("no authorization record was written: %v\n%s", err, out)
	}
}

// The audit log's promise is per request, not per run. The wiring lives in the
// command, so this runs the command and counts the rows it wrote.
// The class list in the help comes from the table the guard reads, so a class
// added to the table cannot be missing from the help an operator reads.
func TestSecProofHelpListsEveryClass(t *testing.T) {
	home := t.TempDir()
	r := runSec(t, home, "sec", "proof", "--help")
	text := r.stdout + r.stderr
	if r.code != 0 {
		t.Fatalf("sec proof --help exited %d\n%s", r.code, text)
	}
	if !strings.Contains(text, "one of: ") {
		t.Fatalf("the help does not print a class list:\n%s", text)
	}
	var missing []string
	for _, c := range sec.AllProofClasses() {
		if !strings.Contains(text, c) {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("the help is missing %v", missing)
	}
}

// A refused class answers with its refusal before it asks for any argument: the
// operator's first answer has to be the true one.
func TestSecProofRefusedClassAnswersBeforeAskingForParam(t *testing.T) {
	home := t.TempDir()
	r := runSec(t, home, "sec", "proof", "--class", "proof.dos", "--url", "http://127.0.0.1:1/x")
	text := r.stdout + r.stderr
	if r.code == 0 {
		t.Fatalf("a refused class exited 0:\n%s", text)
	}
	if strings.Contains(text, "usage: eino sec proof") {
		t.Fatalf("a refused class printed the usage line instead of the refusal:\n%s", text)
	}
	if !strings.Contains(text, "proof.dos") {
		t.Fatalf("the refusal does not name the class:\n%s", text)
	}
}

// The report is written from the engagement, not from the session, and it names
// what was tested even when nothing was found.
func TestSecReportWritesAFileAndSaysWhatWasTested(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>you said: " + r.URL.Query().Get("q") + "</body></html>"))
	}))
	defer srv.Close()
	home := t.TempDir()
	eng := filepath.Join(home, "custom-draft-dir")
	if r := runSec(t, home, "sec", "init", "--engagement", "t", "--targets", "127.0.0.1", "--dir", eng); r.code != 0 {
		t.Fatalf("sec init exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := runSec(t, home, "sec", "confirm", "--by", "Ahmed", "--yes", "--dir", eng); r.code != 0 {
		t.Fatalf("sec confirm exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	// Empty engagement first: the report has to say so, and say in what.
	r := runSec(t, home, "sec", "report", "--dir", eng)
	if r.code != 0 {
		t.Fatalf("sec report exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	var md string
	for _, line := range strings.Split(r.stdout, "\n") {
		if strings.Contains(line, "markdown:") {
			md = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "markdown:"))
		}
	}
	if md == "" {
		t.Fatalf("the report printed no markdown path:\n%s", r.stdout)
	}
	body, err := os.ReadFile(md)
	if err != nil {
		t.Fatalf("reading the report: %v", err)
	}
	if !strings.Contains(string(body), "مفيش نتائج في اللي اتفحص") {
		t.Fatalf("an empty report does not say nothing was found:\n%s", body)
	}
	if !strings.Contains(string(body), "127.0.0.1") {
		t.Fatalf("the empty report does not say what was tested:\n%s", body)
	}
	if strings.Contains(string(body), "non-destructive") {
		t.Fatalf("the report still claims a non-destructive scan")
	}

	// Now one confirmed finding, and the report has to carry it with its class.
	if r := runSec(t, home, "sec", "proof", "--class", "proof.echo", "--url", srv.URL+"/s",
		"--param", "q", "--value", "hello", "--dir", eng); r.code != 0 {
		t.Fatalf("sec proof exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r2 := runSec(t, home, "sec", "report", "--dir", eng)
	if r2.code != 0 {
		t.Fatalf("sec report exited %d\n%s%s", r2.code, r2.stdout, r2.stderr)
	}
	if !strings.Contains(r2.stdout, "1 finding:") {
		t.Fatalf("the report summary does not count the finding:\n%s", r2.stdout)
	}
}

func TestCLIProofWritesOneAuditRowPerRequest(t *testing.T) {
	const page = "<html><body>item one, a long stable record page with details and prices</body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if id == "1" || strings.HasSuffix(id, "'1'='1") {
			w.Write([]byte(page))
			return
		}
		w.Write([]byte("<html><body>no item found</body></html>"))
	}))
	defer srv.Close()
	home := t.TempDir()
	eng := filepath.Join(home, "eng")
	if r := runSec(t, home, "sec", "init", "--engagement", "t", "--targets", "127.0.0.1", "--dir", eng); r.code != 0 {
		t.Fatalf("sec init exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := runSec(t, home, "sec", "confirm", "--by", "Ahmed", "--yes", "--dir", eng); r.code != 0 {
		t.Fatalf("sec confirm exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	count := func(kind string) int {
		b, err := os.ReadFile(filepath.Join(eng, "runs.jsonl"))
		if err != nil {
			t.Fatalf("reading the audit log: %v", err)
		}
		n := 0
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, `"kind":"`+kind+`"`) {
				n++
			}
		}
		return n
	}
	r := runSec(t, home, "sec", "proof", "--class", "proof.differential",
		"--url", srv.URL+"/item", "--param", "id", "--value", "1", "--dir", eng)
	if r.code != 0 {
		t.Fatalf("sec proof exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if !strings.Contains(r.stdout, "outcome:  confirmed") {
		t.Fatalf("the proof did not confirm:\n%s", r.stdout)
	}
	// Baseline, the true and false conditions, and the two stability repeats:
	// five requests, one audit row each. The CLI printer has to say so too, and
	// it has to name the contexts: this is the reader the operator actually
	// sees, and it once had its own copy of the printer that silently dropped
	// both facts while the tool's copy carried them.
	if got := count("request"); got != 5 {
		t.Fatalf("the log holds %d request row(s) for a 5-request proof:\n%s", got, r.stdout)
	}
	if !strings.Contains(r.stdout, "contexts tried: quote (differentiated: quote)") {
		t.Fatalf("the CLI output does not name the contexts it tried:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, "budget:   5 of") {
		t.Fatalf("the CLI output does not count the requests it spent:\n%s", r.stdout)
	}
	if got := count("run"); got != 1 {
		t.Fatalf("the log holds %d run row(s), want 1 envelope", got)
	}
	if !strings.Contains(r.stdout, "audit:    seq") {
		t.Fatalf("the proof did not print the audit seq of each request:\n%s", r.stdout)
	}
	// No --value and no parameter in the URL: refuse, send nothing.
	r2 := runSec(t, home, "sec", "proof", "--class", "proof.differential",
		"--url", srv.URL+"/item", "--param", "id", "--dir", eng)
	if r2.code == 0 {
		t.Fatalf("a proof with no baseline exited 0\n%s", r2.stdout)
	}
	if !strings.Contains(r2.stderr+r2.stdout, "no value was given for the baseline") {
		t.Fatalf("the refusal does not name the missing baseline:\n%s%s", r2.stdout, r2.stderr)
	}
	if got := count("request"); got != 5 {
		t.Fatalf("the refused proof added request rows: %d, want the 5 the first proof spent", got)
	}
}

// The usage line documents "sec import URL --dir PATH", and the flag package
// stops at the first positional: without reordering, --dir was silently ignored
// and the draft went to the default engagement directory instead.
func TestImportHonoursDirWrittenAfterTheURL(t *testing.T) {
	home := t.TempDir()
	eng := filepath.Join(home, "custom-draft-dir")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/a">a</a></body></html>`))
	}))
	defer srv.Close()
	// The shape the usage line documents: the URL first, the flags after it.
	r := runSec(t, home, "sec", "import", srv.URL+"/", "--dir", eng)
	if r.code != 0 {
		t.Fatalf("sec import exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if !strings.Contains(r.stdout, "custom-draft-dir") {
		t.Fatalf("the draft did not go to the directory given after the positional:\nstdout=%q", r.stdout)
	}
	// And an import must not clobber an engagement that already has a draft.
	eng2 := filepath.Join(home, "has-draft")
	if r := runSec(t, home, "sec", "init", "--engagement", "t", "--targets", "127.0.0.1", "--dir", eng2); r.code != 0 {
		t.Fatalf("sec init exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r2 := runSec(t, home, "sec", "import", srv.URL+"/", "--dir", eng2)
	if r2.code == 0 {
		t.Fatalf("an import replaced an engagement that already had a draft:\n%s", r2.stdout)
	}
	if !strings.Contains(r2.stderr+r2.stdout, "already exists") {
		t.Fatalf("the refusal does not say the draft exists: %s%s", r2.stdout, r2.stderr)
	}
	// And the reordering helper itself, including a boolean flag that must not
	// swallow the positional after it.
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.String("dir", "", "")
	fs.Bool("json", false, "")
	got := flagsFirst(fs, []string{"http://127.0.0.1:5000/", "--dir", "eng", "--json"})
	want := []string{"--dir", "eng", "--json", "http://127.0.0.1:5000/"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("flagsFirst returned %v, want %v", got, want)
	}
}

// A title with empty brackets is a title nobody can read.
func TestProofTitleHasNoEmptyBrackets(t *testing.T) {
	if got := titleForProof("proof.bola", "127.0.0.1", "", "http://127.0.0.1:5000/books/v1/alice-book"); strings.Contains(got, "()") {
		t.Fatalf("the title has empty brackets: %q", got)
	} else if !strings.Contains(got, "/books/v1/alice-book") {
		t.Fatalf("the title does not say what was tested: %q", got)
	}
	if got := titleForProof("proof.echo", "h", "q", "http://h/x?q=1"); !strings.Contains(got, "(q)") {
		t.Fatalf("a parameterised class lost its parameter: %q", got)
	}
}

// A person should create a session with one command instead of remembering a
// file format, and the command must never echo the credential it was given.
func TestSessionAddWritesTheFileTheClassesRead(t *testing.T) {
	home := t.TempDir()
	out := filepath.Join(home, "bob.session")
	r := runSec(t, home, "sec", "session", "add", "--name", "bob",
		"--header", "Authorization: Bearer SECRETVALUE", "--self", "bob", "--out", out)
	if r.code != 0 {
		t.Fatalf("session add exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("no session file: %v", err)
	}
	got := string(b)
	if !strings.Contains(got, "Authorization: Bearer SECRETVALUE") {
		t.Fatalf("the header is not in the file: %q", got)
	}
	if !strings.Contains(got, "X-Eino-Self: bob") {
		t.Fatalf("the self line is not in the file: %q", got)
	}
	if strings.Contains(r.stdout, "SECRETVALUE") {
		t.Fatalf("the command printed the credential:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, out) {
		t.Fatalf("the command does not say where the file went:\n%s", r.stdout)
	}
	if fi, err := os.Stat(out); err == nil && fi.Mode().Perm() != 0o600 {
		t.Fatalf("the session file is %v, want 0600", fi.Mode().Perm())
	}
}

// The account can be learned from the target, once, while a person watches.
func TestSessionAddLearnsTheAccountFromASelfURL(t *testing.T) {
	home := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer SECRETVALUE" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"user":{"username":"bob","admin":false}}`))
	}))
	defer srv.Close()
	out := filepath.Join(home, "bob.session")
	r := runSec(t, home, "sec", "session", "add", "--name", "bob",
		"--header", "Authorization: Bearer SECRETVALUE",
		"--self-url", srv.URL+"/api/me", "--self-field", "username", "--out", out)
	if r.code != 0 {
		t.Fatalf("session add exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if !strings.Contains(r.stdout, "learned bob from") {
		t.Fatalf("the command does not say what it learned:\n%s", r.stdout)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), "X-Eino-Self: bob") {
		t.Fatalf("the learned account is not in the file: %q", string(b))
	}
}

// When the account cannot be learned, the file is written without a self line
// and the command says so: the class then stays inconclusive instead of guessing.
func TestSessionAddSaysWhenItCouldNotLearnTheAccount(t *testing.T) {
	home := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	out := filepath.Join(home, "bob.session")
	r := runSec(t, home, "sec", "session", "add", "--name", "bob",
		"--header", "Authorization: Bearer SECRETVALUE",
		"--self-url", srv.URL+"/api/me", "--self-field", "username", "--out", out)
	if r.code != 0 {
		t.Fatalf("session add exited %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if !strings.Contains(r.stdout+r.stderr, "401") {
		t.Fatalf("the command does not say the self URL refused:\n%s%s", r.stdout, r.stderr)
	}
	b, _ := os.ReadFile(out)
	if strings.Contains(string(b), "X-Eino-Self") {
		t.Fatalf("a self line was written without learning the account: %q", string(b))
	}
	if !strings.Contains(r.stdout, "no self line") {
		t.Fatalf("the command does not warn that the file has no self line:\n%s", r.stdout)
	}
}
