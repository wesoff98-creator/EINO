package sec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/wesoff98-creator/eino/internal/redact"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Audit is an append-only JSONL log with a SHA-256 chain: every record carries
// the hash of the record before it, so deleting or editing a line breaks the
// chain and Open refuses to continue. It is the record of what was authorized,
// what was refused and what actually ran.
type Audit struct {
	Path string

	mu     sync.Mutex
	file   *os.File
	last   string
	seq    int64
	broken error
	// Recovered is true when a partial trailing line was dropped on open,
	// which is what an unclean shutdown leaves behind.
	Recovered bool
	// Now is the clock a record is stamped with. It is the same clock the rest
	// of the command reads, so a campaign demo that sets the day does not end up
	// with records stamped today and a timeline that says otherwise.
	Now func() time.Time
}

// Record is one audit line.
type Record struct {
	Seq       int64    `json:"seq"`
	At        string   `json:"at"`
	Kind      string   `json:"kind"`
	Tool      string   `json:"tool,omitempty"`
	Target    string   `json:"target,omitempty"`
	Technique string   `json:"technique,omitempty"`
	Argv      []string `json:"argv,omitempty"`
	Exit      *int     `json:"exit,omitempty"`
	Detail    string   `json:"detail,omitempty"`
	// The fields below exist so the coverage ledger can count what happened
	// instead of reading it out of a sentence. A number the report prints comes
	// from one of these, never from prose.
	//
	// RunSeq is on a result record and names the run it closes.
	RunSeq int64 `json:"run_seq,omitempty"`
	// Class is the proof class a run, result, refusal or discovery is about.
	Class string `json:"class,omitempty"`
	// Param is the parameter a proof injected into.
	Param string `json:"param,omitempty"`
	// URL is the page a discovery read, or the URL a proof sent to.
	URL string `json:"url,omitempty"`
	// Origin says who wrote a note: "model" or "human". Empty on every other
	// kind of record.
	Origin string `json:"origin,omitempty"`
	// TokenSHA256 is the hash of a planted canary's token. The token itself
	// never goes into the log: it is the only thing that proves a read, and a
	// log that held it would let anyone reading the log fabricate one.
	TokenSHA256 string `json:"token_sha256,omitempty"`
	// Outcome is what a proof decided: confirmed, likely, no_effect, ...
	Outcome string `json:"outcome,omitempty"`
	// Requests is how many requests a run spent, as the run itself counted.
	Requests int `json:"requests,omitempty"`
	// Params is what a discovery pass found on a page.
	Params []string `json:"params,omitempty"`
	// Local marks a run whose target was local and which therefore ran as a
	// local pass rather than under a signed scope. A report has to be able to
	// count these separately: they are not covered by anything anybody signed.
	Local    bool   `json:"local,omitempty"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// Kinds of audit record.
const (
	KindRun         = "run"           // a tool was about to run (intent)
	KindResult      = "result"        // the same tool finished
	KindRefusal     = "refusal"       // the guard refused something
	KindRequest     = "request"       // one HTTP request a proof sent
	KindApproval    = "approval"      // a human approved or rejected something
	KindScopeChange = "scope_change"  // the scope file changed
	KindAuthz       = "authorization" // an authorization record was written
	KindHalt        = "halt"          // the chain was found broken
	KindToolVer     = "tool_version"  // a wrapped tool's own version line
	KindDiscover    = "discover"      // a page was read for injectable parameters
	// The two canary kinds are the only records of a write this tool makes on a
	// target: one for the plant, one for the cleanup. The token is never in
	// them, only its hash.
	KindCanaryPlant   = "canary_plant"
	KindCanaryCleanup = "canary_cleanup"
	KindLocalPass     = "local_pass" // a local target ran without a confirmed engagement
)

// OpenAudit opens (or creates) the log, verifies the existing chain and drops a
// partial last line left by an unclean shutdown.
func OpenAudit(path string) (*Audit, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: %v", err)
	}
	a := &Audit{Path: path}
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("audit: %v", err)
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		// Unclean shutdown: the last line never finished. Drop it, and say so
		// in the log itself rather than silently.
		if i := strings.LastIndexByte(string(b), '\n'); i >= 0 {
			b = b[:i+1]
		} else {
			b = nil
		}
		a.Recovered = true
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return nil, fmt.Errorf("audit: repairing %s: %v", path, err)
		}
	}
	seq, last, verr := verifyChain(b)
	a.seq, a.last = seq, last
	if verr != nil {
		// The log is the evidence. If it does not verify, nothing else in this
		// engagement can be trusted, so opening fails and every caller stops.
		a.broken = verr
		return a, fmt.Errorf("audit chain broken in %s: %v", path, verr)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: %v", err)
	}
	a.file = f
	return a, nil
}

// Append writes one record and discards its sequence number.
func (a *Audit) Append(rec Record) error {
	_, err := a.AppendSeq(rec)
	return err
}

// AppendSeq writes one record and returns its sequence number, which is how a
// finding points at the run that produced it.
func (a *Audit) AppendSeq(rec Record) (int64, error) {
	if a == nil {
		return 0, fmt.Errorf("audit: no log")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.broken != nil {
		return 0, fmt.Errorf("audit: chain is broken, refusing to append: %v", a.broken)
	}
	if a.file == nil {
		return 0, fmt.Errorf("audit: log is not open")
	}
	rec.Seq = a.seq + 1
	if rec.At == "" {
		now := time.Now()
		if a.Now != nil {
			now = a.Now()
		}
		rec.At = now.UTC().Format(time.RFC3339)
	}
	rec.Tool = Redact(rec.Tool)
	rec.Target = Redact(rec.Target)
	rec.Technique = Redact(rec.Technique)
	rec.Detail = Redact(rec.Detail)
	rec.Param = Redact(rec.Param)
	rec.URL = Redact(rec.URL)
	if rec.Params != nil {
		params := make([]string, len(rec.Params))
		for i, s := range rec.Params {
			params[i] = Redact(s)
		}
		rec.Params = params
	}
	if rec.Argv != nil {
		argv := make([]string, len(rec.Argv))
		for i, s := range rec.Argv {
			argv[i] = Redact(s)
		}
		rec.Argv = argv
	}
	rec.PrevHash = a.last
	rec.Hash = ""
	h, err := hashRecord(rec)
	if err != nil {
		return 0, err
	}
	rec.Hash = h
	line, err := json.Marshal(rec)
	if err != nil {
		return 0, err
	}
	if _, err := a.file.Write(append(line, '\n')); err != nil {
		return 0, fmt.Errorf("audit: write: %v", err)
	}
	if err := a.file.Sync(); err != nil {
		return 0, fmt.Errorf("audit: fsync: %v", err)
	}
	a.seq = rec.Seq
	a.last = rec.Hash
	return rec.Seq, nil
}

// LastHash is the head of the chain, shown in the interface so a user can
// compare it with a copy kept elsewhere.
func (a *Audit) LastHash() string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last
}

// Count is how many records the log holds.
func (a *Audit) Count() int64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seq
}

// Close flushes and closes the file.
func (a *Audit) Close() error {
	if a == nil || a.file == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	err := a.file.Sync()
	if cerr := a.file.Close(); err == nil {
		err = cerr
	}
	a.file = nil
	return err
}

// Verify re-reads the whole file and checks the chain.
func (a *Audit) Verify() error {
	if a == nil {
		return fmt.Errorf("audit: no log")
	}
	b, err := os.ReadFile(a.Path)
	if err != nil {
		return err
	}
	_, _, verr := verifyChain(b)
	return verr
}

func hashRecord(rec Record) (string, error) {
	c := rec
	c.Hash = ""
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(rec.PrevHash+"\n"), b...))
	return hex.EncodeToString(sum[:]), nil
}

// VerifyChainBytes is verifyChain for a caller that holds the bytes and wants
// the head, without opening an engagement.
func VerifyChainBytes(b []byte) (int64, string, error) { return verifyChain(b) }

func verifyChain(b []byte) (int64, string, error) {
	var seq int64
	last := ""
	for i, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return seq, last, fmt.Errorf("audit: line %d is not a record: %v", i+1, err)
		}
		if rec.Seq != seq+1 {
			return seq, last, fmt.Errorf("audit: line %d has seq %d, expected %d (a record was removed)", i+1, rec.Seq, seq+1)
		}
		if rec.PrevHash != last {
			return seq, last, fmt.Errorf("audit: line %d does not chain to the previous record", i+1)
		}
		want, err := hashRecord(rec)
		if err != nil {
			return seq, last, err
		}
		if want != rec.Hash {
			return seq, last, fmt.Errorf("audit: line %d was edited after it was written (hash mismatch)", i+1)
		}
		seq = rec.Seq
		last = rec.Hash
	}
	return seq, last, nil
}

// Redact is the record door's rule set, and it is not its own rule set: it is
// internal/redact, the one implementation every egress path uses. Two lists of
// patterns is two answers to "is this a secret", and the older of the two wins
// only by being called last.
func Redact(s string) string { return redact.Redact(s) }

// AuditPathFor is where an engagement's log lives.
func AuditPathFor(dir string) string { return filepath.Join(dir, "runs.jsonl") }

// AuthzPathFor is where authorization records are appended.
func AuthzPathFor(dir string) string { return filepath.Join(dir, "authorization.jsonl") }

// ScopePathFor is the scope file's name inside an engagement directory.
func ScopePathFor(dir string) string { return filepath.Join(dir, "scope.json") }

// ReadRecords reads the whole log back, in order. The report is built from it,
// so a reader gets the same lines the chain holds, not a summary written
// somewhere else.
func ReadRecords(path string) ([]Record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Record
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, fmt.Errorf("audit %s line %d: %v", path, i+1, err)
		}
		out = append(out, rec)
	}
	return out, nil
}
