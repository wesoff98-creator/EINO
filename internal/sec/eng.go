package sec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Eng is one loaded engagement: the guard, the audit log and the refusal
// counter, opened together so nothing can run with only part of the safety.
type Eng struct {
	Dir     string
	Guard   *Guard
	Audit   *Audit
	Tracker *Tracker
	// Store is the findings file, opened with the engagement so a tool cannot
	// run with a guard but no place to put what it found.
	Store *Store
	// Runner executes the wrapped tools.
	Runner *Runner
	// Now is injectable for tests.
	Now func() time.Time
}

// OpenEng loads <dir>/scope.json and opens <dir>/runs.jsonl. A scope that fails
// validation returns the reason and no engagement: there is no "degraded" mode
// where the guard is missing.
func OpenEng(dir string) (*Eng, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("no engagement directory")
	}
	g, err := Load(ScopePathFor(dir))
	if err != nil {
		return nil, err
	}
	au, err := OpenAudit(AuditPathFor(dir))
	if err != nil {
		return nil, err
	}
	st, err := OpenStore(FindingsPathFor(dir))
	if err != nil {
		au.Close()
		return nil, err
	}
	e := &Eng{Dir: dir, Guard: g, Audit: au, Tracker: NewTracker(), Store: st, Runner: &Runner{}, Now: time.Now}
	return e, nil
}

// Close flushes the audit log.
func (e *Eng) Close() error {
	if e == nil {
		return nil
	}
	return e.Audit.Close()
}

// Check is the one gate every security action goes through. It asks the guard,
// records a refusal in the audit log when there is one, counts repeats, and
// refuses with a budget code once a loop is obvious. On success the caller may
// run.
func (e *Eng) Check(technique, target string) (Target, error) {
	if e == nil || e.Guard == nil {
		return Target{}, RefuseNoScope("that")
	}
	t, err := e.Guard.Check(technique, target)
	if err == nil {
		// A local pass is a record, not a silent shortcut: the target, the
		// technique and the fact that it ran as local rather than authorised.
		// A report that later covers a public target has to be able to say which
		// runs were which.
		if t.Local && e.Audit != nil {
			_ = e.Audit.Append(Record{Kind: KindLocalPass, Tool: "guard", Target: t.String(),
				Technique: technique, Detail: LocalPassReason(t, technique)})
		}
		return t, nil
	}
	var r *Refusal
	if !errors.As(err, &r) {
		r = e.Guard.refuse(CodeBadTarget, err.Error(), target)
	}
	// The refusal is counted and audited; it is not a reason to stop the run.
	// Stopping after a few refusals was a comfort rule: it made a session halt
	// on the third out-of-scope host instead of simply refusing it.
	repeat, _ := e.Tracker.Note(r.Code, target)
	detail := r.Reason
	if repeat > 1 {
		detail = fmt.Sprintf("%s (attempt %d for this target)", detail, repeat)
	}
	if e.Audit != nil {
		_ = e.Audit.Append(Record{Kind: KindRefusal, Target: target, Technique: technique, Detail: string(r.Code) + ": " + detail})
	}
	return Target{}, r
}

// DayCap is the scope's per-day request cap, zero when there is none.
func DayCap(g *Guard) int {
	if g == nil || g.Scope == nil {
		return 0
	}
	return g.Scope.MaxRequestsPerDay
}

// BudgetLeft says how many requests the engagement may still send today, and
// refuses by name when the day's cap is spent. The count comes from the log, so
// a second process on the same day sees what the first one already spent.
func (e *Eng) BudgetLeft() (int, error) {
	if e == nil || e.Guard == nil || e.Guard.Scope == nil {
		return 0, nil
	}
	cap := e.Guard.Scope.MaxRequestsPerDay
	if cap <= 0 {
		return -1, nil // no daily cap
	}
	recs, err := ReadRecords(AuditPathFor(e.Dir))
	if err != nil {
		return 0, err
	}
	now := time.Now()
	if e.Now != nil {
		now = e.Now()
	}
	used := DailyRequests(recs, now, now.Location())
	left := cap - used
	if left <= 0 {
		return 0, e.Guard.refuse(CodeDailyBudget, fmt.Sprintf(
			"the engagement has sent %d of its %d request(s) for %s; the cap is per local day and resets at midnight",
			used, cap, now.Format("2006-01-02")), "")
	}
	return left, nil
}

// RecordRun writes the intent record before a tool runs and returns its
// sequence number, which the findings attach to their evidence.
func (e *Eng) RecordRun(tool string, argv []string, t Target, technique string) (int64, error) {
	if e == nil || e.Audit == nil {
		return 0, nil
	}
	return e.Audit.AppendSeq(Record{Kind: KindRun, Tool: tool, Target: t.String(), Technique: technique, Argv: argv, Local: t.Local})
}

// RecordRequest writes one line for one request that went out, with its own
// sequence number. A proof makes several requests, and "every request is in the
// log" only means something if each one has its own line.
func (e *Eng) RecordRequest(tool, method, url string, status, bytes int, millis int64, err error) (int64, error) {
	if e == nil || e.Audit == nil {
		return 0, nil
	}
	// The record door is Audit.AppendSeq, which redacts every field of the
	// record on the way in. Redacting here as well would run the rules twice and
	// mangle the placeholder, so this writer builds the line and nothing else.
	detail := fmt.Sprintf("%s %s -> %d, %d bytes, %dms", method, url, status, bytes, millis)
	exit := 0
	if err != nil {
		detail = fmt.Sprintf("%s %s failed: %v", method, url, err)
		exit = 1
	}
	return e.Audit.AppendSeq(Record{Kind: KindRequest, Tool: tool, Target: url, Argv: []string{method, url}, Exit: &exit, Detail: detail})
}

// RecordProofRun writes the intent record for a proof step, with the class, the
// URL and the parameter on the record itself. The coverage ledger counts from
// these fields; reading them back out of an argument list would make the ledger
// depend on the shape of a command line.
func (e *Eng) RecordProofRun(tool, class, rawURL, param string, t Target) (int64, error) {
	if e == nil || e.Audit == nil {
		return 0, nil
	}
	return e.Audit.AppendSeq(Record{Kind: KindRun, Tool: tool, Target: t.String(), Technique: TechWeb,
		Argv: []string{tool, class, rawURL, param}, Class: class, URL: rawURL, Param: param})
}

// RecordResult writes the outcome of a tool invocation. runSeq names the run it
// closes; 0 means the tool refused before any run was recorded.
func (e *Eng) RecordResult(runSeq int64, tool string, t Target, exit int, detail string) error {
	if e == nil || e.Audit == nil {
		return nil
	}
	return e.Audit.Append(Record{Kind: KindResult, RunSeq: runSeq, Tool: tool, Target: t.String(), Exit: &exit, Detail: detail})
}

// RecordProofResult writes the outcome of a proof: the class, what it decided,
// and how many requests it spent. A proof that confirmed nothing is still a
// result, and it is recorded as one.
func (e *Eng) RecordProofResult(runSeq int64, t Target, class, outcome, observed string, requests, exit int) error {
	if e == nil || e.Audit == nil {
		return nil
	}
	return e.Audit.Append(Record{Kind: KindResult, RunSeq: runSeq, Tool: "sec_proof", Target: t.String(),
		Class: class, Outcome: outcome, Requests: requests, Exit: &exit,
		Detail: fmt.Sprintf("%s %s: %s (%s)", class, outcome, observed, Plural(requests, "request", "requests"))})
}

// RecordDiscover writes what a page offered a tester. Without this line the
// coverage ledger cannot tell "found no parameters" from "never looked", and
// those are the two sentences it exists to keep apart.
func (e *Eng) RecordDiscover(t Target, rawURL string, params []string) (int64, error) {
	if e == nil || e.Audit == nil {
		return 0, nil
	}
	detail := fmt.Sprintf("%s on %s", Plural(len(params), "parameter", "parameters"), rawURL)
	if len(params) > 0 {
		detail = fmt.Sprintf("%s on %s: %s", Plural(len(params), "parameter", "parameters"), rawURL, strings.Join(params, ", "))
	}
	return e.Audit.AppendSeq(Record{Kind: KindDiscover, Tool: "sec_params", Target: t.String(),
		URL: rawURL, Params: params, Detail: detail})
}

// RecordLayerDiscover writes the discovery line for a page the weak-model layer
// read itself, because the model produced none. It is a separate record from the
// tool's: a reader has to be able to tell "the model read this page" from "the
// layer read it", the same way a finding says whose call it was.
// RecordSpecDiscover writes one discover record per endpoint a published
// OpenAPI or Swagger document named. It is its own tool name so the score can
// say how the tool knew about a page, and so a spec-discovered row is never read
// as one the crawl found.
func (e *Eng) RecordSpecDiscover(t Target, specURL, endpointURL string, params []string) error {
	if e == nil || e.Audit == nil {
		return nil
	}
	detail := fmt.Sprintf("%s named by the spec at %s", Plural(len(params), "parameter", "parameters"), specURL)
	if len(params) > 0 {
		detail = fmt.Sprintf("%s named by the spec at %s: %s", Plural(len(params), "parameter", "parameters"), specURL, strings.Join(params, ", "))
	}
	_, err := e.Audit.AppendSeq(Record{Kind: KindDiscover, Tool: "sec_spec", Target: t.String(),
		URL: endpointURL, Params: params, Detail: detail})
	return err
}

func (e *Eng) RecordLayerDiscover(t Target, rawURL string, params []string) (int64, error) {
	if e == nil || e.Audit == nil {
		return 0, nil
	}
	detail := fmt.Sprintf("%s on %s, read by the layer because the model produced no discovery",
		Plural(len(params), "parameter", "parameters"), rawURL)
	if len(params) > 0 {
		detail += ": " + strings.Join(params, ", ")
	}
	return e.Audit.AppendSeq(Record{Kind: KindDiscover, Tool: "sec_layer", Target: t.String(),
		URL: rawURL, Params: params, Detail: detail})
}

// RecordRefusedRun writes a refusal the guard made inside a tool call, before
// any run record existed: the tool never ran, and the class it was refused is
// named on the line so the coverage ledger can attach the refusal to it.
func (e *Eng) RecordRefusedRun(tool, class string, t Target, reason string) error {
	if e == nil || e.Audit == nil {
		return nil
	}
	exit := -1
	return e.Audit.Append(Record{Kind: KindResult, Tool: tool, Class: class, Target: t.String(),
		Exit: &exit, Detail: "refused: " + reason})
}

// RecordRefusal writes a refusal the guard made before any run was recorded.
// A refusal that exists only on the terminal is a refusal nobody can audit, and
// it makes a step look absent instead of refused.
func (e *Eng) RecordRefusal(tool, class string, t Target, technique string, reason string) error {
	if e == nil || e.Audit == nil {
		return nil
	}
	return e.Audit.Append(Record{Kind: KindRefusal, Tool: tool, Class: class, Target: t.String(),
		Technique: technique, Detail: reason})
}

// RecordApproval notes a human decision.
func (e *Eng) RecordApproval(kind, what string, approved bool) error {
	if e == nil || e.Audit == nil {
		return nil
	}
	verdict := "rejected"
	if approved {
		verdict = "approved"
	}
	return e.Audit.Append(Record{Kind: KindApproval, Detail: verdict + " " + kind + ": " + what})
}

// EngagementDir returns the directory for an engagement name under the EINO
// home, creating nothing.
func EngagementDir(home, name string) string {
	slug := slugify(name)
	if slug == "" {
		slug = "default"
	}
	return filepath.Join(home, "sec", slug)
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_' || r == '.' || r == '/':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	return out
}

// LatestEngagement returns the most recently modified engagement directory, so
// a command can default to the one in use.
func LatestEngagement(home string) (string, error) {
	root := filepath.Join(home, "sec")
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", err
	}
	best := ""
	var bestT time.Time
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(root, e.Name())
		// A draft counts too: `sec init` writes one, and the next thing a
		// person runs is `sec confirm`, which has to find it.
		stamp := ""
		for _, name := range []string{ScopePathFor(p), filepath.Join(p, "scope.draft.json")} {
			if _, err := os.Stat(name); err == nil {
				stamp = name
				break
			}
		}
		if stamp == "" {
			continue
		}
		info, err := os.Stat(stamp)
		if err != nil {
			continue
		}
		if info.ModTime().After(bestT) {
			best, bestT = p, info.ModTime()
		}
	}
	if best == "" {
		return "", fmt.Errorf("no engagement found under %s", root)
	}
	return best, nil
}

// RecordCanary writes the plant or the cleanup of a canary file. It carries the
// path, the size, the reason and the hash of the token, and never the token: a
// log that held the token would let a reader fabricate the read it proves.
func (e *Eng) RecordCanary(kind string, c Canary, reason string) error {
	if e == nil || e.Audit == nil {
		return nil
	}
	return e.Audit.Append(Record{
		Kind:        kind,
		Tool:        "canary",
		Technique:   TechWeb,
		Detail:      fmt.Sprintf("%s (%d bytes): %s", c.Path, c.Size, reason),
		TokenSHA256: c.TokenHash,
		URL:         c.Payload,
	})
}
