package sec

import (
	"strings"
	"testing"
)

// The parser reads the JSON stream and skips ffuf's own chatter: a banner line
// is not a hit, and a hit is not lost because a banner came first.
func TestParseFfufJSONL(t *testing.T) {
	out := strings.Join([]string{
		"        /'___\\  /'___\\           /'___\\",
		"       /\\ \\__/ /\\ \\__/  __  __  /\\ \\__/",
		`{"input":{"FUZZ":"YWRtaW4="},"position":8,"status":200,"length":1234,"words":56,"lines":7,"content_type":"text/html","url":"http://127.0.0.1:5000/admin","duration":123}`,
		"[WARN] Something harmless",
		`{"input":{"FUZZ":"login"},"position":9,"status":302,"length":0,"words":0,"lines":0,"content_type":"text/html","url":"http://127.0.0.1:5000/login","redirectlocation":"/home"}`,
	}, "\n")
	hits, err := ParseFfufJSONL(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("got %d hits, want 2: %+v", len(hits), hits)
	}
	if hits[0].Input["FUZZ"] != "admin" || hits[0].Status != 200 || hits[0].Length != 1234 {
		t.Fatalf("the first hit parsed wrong: %+v", hits[0])
	}
	if hits[1].Redirect != "/home" {
		t.Fatalf("the redirect was lost: %+v", hits[1])
	}
}

// A stream with nothing parseable is an error, not an empty result: "found
// nothing" and "did not understand the output" must never look the same.
func TestParseFfufJSONLGarbageIsAnError(t *testing.T) {
	_, err := ParseFfufJSONL("{\nnot json at all\n")
	if err == nil {
		t.Fatal("garbage parsed as an empty result")
	}
}

// The command line is built in one place, and a target without FUZZ is refused
// before a request is made.
func TestFfufArgv(t *testing.T) {
	argv, err := FfufArgv(FfufParams{Target: "http://127.0.0.1:5000/FUZZ", Wordlist: "/tmp/w.txt", Threads: 10, Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(argv, " ")
	for _, want := range []string{"-u http://127.0.0.1:5000/FUZZ", "-w /tmp/w.txt", "-json", "-t 10", "-timeout 5"} {
		if !strings.Contains(got, want) {
			t.Fatalf("argv %q is missing %q", got, want)
		}
	}
	if _, err := FfufArgv(FfufParams{Target: "http://127.0.0.1:5000/", Wordlist: "/tmp/w.txt"}); err == nil {
		t.Fatal("a target with no FUZZ was accepted")
	}
	if _, err := FfufArgv(FfufParams{Target: "http://127.0.0.1:5000/FUZZ"}); err == nil {
		t.Fatal("a run with no wordlist was accepted")
	}
}

// A hit becomes an observation that keeps the word that found it, because that
// word is the only way back to the one request that mattered.
func TestFfufObservationKeepsTheWord(t *testing.T) {
	o := FfufObservation(FfufHit{Input: map[string]string{"FUZZ": "admin"}, Status: 200, Length: 1234, URL: "http://127.0.0.1:5000/admin", ContentType: "text/html"}, "http://127.0.0.1:5000")
	if !strings.Contains(o.Title, "/admin") || !strings.Contains(o.Title, "ok") {
		t.Fatalf("the title does not name the path and the status: %q", o.Title)
	}
	if !strings.Contains(o.Detail, "1234 bytes") {
		t.Fatalf("the detail lost the size: %q", o.Detail)
	}
	if o.Key() == "" {
		t.Fatal("the observation has no key")
	}
}
