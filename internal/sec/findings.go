package sec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Confidence is how much the tool is allowed to claim. Phase 2 only ever
// produces "observed": the scanner said it, and the raw line is attached.
// "confirmed" belongs to verification, which needs two independent paths.
const (
	ConfidenceObserved   = "observed"
	ConfidenceUnverified = "unverified"
	ConfidenceConfirmed  = "confirmed"
	// ConfidenceLikely is one strong path. It sits between a scanner's word and
	// two independent confirmations, and the report keeps it separate.
	ConfidenceLikely = "likely"
)

// Evidence is the proof behind a finding: what ran, against what, the exact
// output that says it, and where that output sits in the audit chain. A finding
// without evidence is not a finding, and the store refuses to write one.
type Evidence struct {
	Tool     string   `json:"tool"`
	Argv     []string `json:"argv"`
	Exit     int      `json:"exit"`
	Target   string   `json:"target"`
	Captured string   `json:"captured_at"`
	// AuditSeq is the sequence number of the run record in runs.jsonl, so the
	// evidence and the tamper-evident log can be matched up later.
	AuditSeq int64 `json:"audit_seq,omitempty"`
	// Raw is the exact text the tool produced that supports the claim.
	Raw string `json:"raw"`
	// Note says how to re-check it by hand.
	Note string `json:"note,omitempty"`
}

// Validate rejects evidence that cannot support a claim.
func (e Evidence) Validate() error {
	if strings.TrimSpace(e.Tool) == "" {
		return fmt.Errorf("evidence: no tool")
	}
	if len(e.Argv) == 0 {
		return fmt.Errorf("evidence: no command line recorded")
	}
	if strings.TrimSpace(e.Target) == "" {
		return fmt.Errorf("evidence: no target")
	}
	if strings.TrimSpace(e.Raw) == "" {
		return fmt.Errorf("evidence: no raw output; a finding without the line that says it is a guess")
	}
	return nil
}

// Finding is one thing worth reporting, with its evidence.
type Finding struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Target     string `json:"target"`
	Port       int    `json:"port,omitempty"`
	// Service is what the scanner called the service on that port (ssh,
	// http-proxy, ...). It is what makes "probe the web ports it found"
	// possible without guessing from the port number alone.
	Service   string   `json:"service,omitempty"`
	Technique string   `json:"technique"`
	Tool      string   `json:"tool"`
	Detail    string   `json:"detail,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	At        string   `json:"at"`
	// Proof is the effect that confirmed this finding, with the request, the
	// control and a replay command. A finding with no proof can still be
	// stored, but it can never claim to be confirmed.
	Proof *ProofRecord `json:"proof,omitempty"`
	// EvidenceRuns records what each verification path saw, in the order they
	// were tried. It is how a report can show why a finding is confirmed.
	EvidenceRuns []string `json:"evidence_runs,omitempty"`
	Evidence     Evidence `json:"evidence"`
	// Origin says who decided to make the call that produced this finding: the
	// model (empty), the weak-model layer when the model declined, or the
	// bench's own planner. A report reader has to be able to tell those apart.
	Origin string `json:"origin,omitempty"`
	// TargetURL is the full target: scheme, host, port and path. Target alone is
	// a host, and a host is not an endpoint: two proofs against two different
	// ports of the same box are two different claims, and merging them would
	// attribute one endpoint's evidence to another.
	TargetURL string `json:"target_url,omitempty"`

	// Sightings are the later times this same issue was met. A campaign that
	// finds the same thing on day two has one finding with two sightings, not
	// two findings with the same title.
	Sightings []Sighting `json:"sightings,omitempty"`
}

// Validate is the gate: a finding is only storable if it is specific, graded and
// backed by output.
func (f Finding) Validate() error {
	if strings.TrimSpace(f.Title) == "" {
		return fmt.Errorf("finding: no title")
	}
	if severityRank(f.Severity) == 0 {
		return fmt.Errorf("finding %q: severity %q is not one of critical, high, medium, low, info", f.Title, f.Severity)
	}
	switch f.Confidence {
	case ConfidenceObserved, ConfidenceUnverified, ConfidenceConfirmed, ConfidenceLikely:
	default:
		return fmt.Errorf("finding %q: confidence %q is not one of observed, unverified, confirmed", f.Title, f.Confidence)
	}
	if strings.TrimSpace(f.Target) == "" {
		return fmt.Errorf("finding %q: no target", f.Title)
	}
	if strings.TrimSpace(f.Technique) == "" {
		return fmt.Errorf("finding %q: no technique", f.Title)
	}
	return f.Evidence.Validate()
}

// ID derives a stable identifier from the target, the kind of fact and the
// tool, so a retest updates a finding instead of duplicating it.
func (f *Finding) ensureID(salt string) {
	if f.ID != "" {
		return
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{
		strings.ToLower(f.Target), fmt.Sprint(f.Port), strings.ToLower(f.Title), strings.ToLower(f.Tool),
		strings.ToLower(targetIdentity(f.TargetURL)), strings.ToLower(findingParam(*f)), salt,
	}, "|")))
	f.ID = "F-" + hex.EncodeToString(sum[:4])
}

// Store is the engagement's findings file: one JSON object per line, appended
// only, each line validated before it is written.
type Store struct {
	Path string

	mu sync.Mutex
}

// OpenStore opens (or creates) findings.jsonl next to the scope.
func OpenStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Read what is there so a corrupt line is reported now, not when the report
	// is being written.
	if _, err := os.ReadFile(path); err == nil {
		if _, err := readFindings(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return &Store{Path: path}, nil
}

// Add validates and appends one finding. A duplicate ID is updated in place:
// the file is rewritten atomically, so a retest does not double-count.
func (s *Store) Add(f Finding) (Finding, error) {
	if err := f.Validate(); err != nil {
		return f, err
	}
	if f.At == "" {
		f.At = time.Now().UTC().Format(time.RFC3339)
	}
	f.ensureID(s.Path)
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := readFindings(s.Path)
	if err != nil {
		return f, err
	}
	replaced := false
	for i := range existing {
		if existing[i].ID == f.ID {
			existing[i] = f
			replaced = true
			break
		}
	}
	if !replaced {
		existing = append(existing, f)
	}
	return f, s.rewrite(existing)
}

func (s *Store) rewrite(fs []Finding) error {
	var b strings.Builder
	for _, f := range fs {
		line, err := json.Marshal(f)
		if err != nil {
			return err
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

// All returns every finding in the file.
func (s *Store) All() ([]Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return readFindings(s.Path)
}

// Ranked returns the findings in report order.
func (s *Store) Ranked() ([]Finding, error) {
	fs, err := s.All()
	if err != nil {
		return nil, err
	}
	return Rank(fs), nil
}

func readFindings(path string) ([]Finding, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Finding
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var f Finding
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			return nil, fmt.Errorf("findings %s line %d: %v", path, i+1, err)
		}
		out = append(out, f)
	}
	return out, nil
}

// FindingsPathFor is where an engagement's findings live.
func FindingsPathFor(dir string) string { return filepath.Join(dir, "findings.jsonl") }

// Counts summarises a set for the screen: severity buckets and how many are
// backed by evidence.
func Counts(fs []Finding) map[string]int {
	out := map[string]int{"total": len(fs), "with_evidence": 0}
	for _, f := range fs {
		out[strings.ToLower(f.Severity)]++
		if f.Evidence.Validate() == nil {
			out["with_evidence"]++
		}
	}
	return out
}

// RenderFindings is the table the interface and the report both show: rank,
// severity, confidence, target and the one-line claim. Never a bare count
// without the evidence behind it.
func RenderFindings(fs []Finding) []string {
	ranked := Rank(fs)
	if len(ranked) == 0 {
		return []string{"no findings"}
	}
	out := make([]string, 0, len(ranked)+1)
	for i, f := range ranked {
		target := f.Target
		if f.Port > 0 {
			target = fmt.Sprintf("%s:%d", f.Target, f.Port)
		}
		origin := ""
		switch f.Origin {
		case OriginLayer:
			origin = "  [layer: the model declined]"
		case OriginScripted:
			origin = "  [scripted planner]"
		}
		out = append(out, fmt.Sprintf("%2d. %-8s %-10s %-28s %s%s",
			i+1, strings.ToUpper(f.Severity), f.Confidence, target, f.Title, origin))
	}
	return out
}

// SortedIDs is used by tests and by the report to keep output deterministic.
func SortedIDs(fs []Finding) []string {
	ids := make([]string, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	sort.Strings(ids)
	return ids
}

// SeverityAtLeast reports whether s is at or above min. An unknown severity is
// treated as below everything, so a typo filters rather than lets a finding
// through.
func SeverityAtLeast(s, min string) bool {
	rs, rm := severityRank(s), severityRank(min)
	if rs == 0 || rm == 0 {
		return false
	}
	return rs >= rm
}
