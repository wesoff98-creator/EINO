package sec

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// A campaign is an engagement that lasts more than one sitting. Two things make
// that work: notes, which are what an analyst knows that a scanner does not, and
// resume, which reads the log back and says where the work stands without
// redoing any of it.
//
// The log is the only source of truth. campaign.json is a snapshot written for a
// reader, never the thing resume trusts: a state file that disagrees with the
// audit chain would be a second truth, and the second one is always the one that
// gets edited.

// KindNote is an analyst note: a fact a person wrote down, tied to a target or a
// service. It goes in the same hash-chained log as everything else, so a note
// cannot be added or changed after the fact without breaking the chain.
const KindNote = "note"

// Note is one analyst note, as it was written.
type Note struct {
	Seq     int64  `json:"seq"`
	At      string `json:"at"`
	Target  string `json:"target,omitempty"`
	Service string `json:"service,omitempty"`
	Author  string `json:"author,omitempty"`
	// Origin says who wrote the note: "model" when it came through sec_note,
	// "human" when a person typed it. A note is not a finding, and a reader
	// skimming a report has to be able to see which words a model wrote.
	Origin string `json:"origin,omitempty"`
	Text   string `json:"text"`
}

// The two origins a note can have. A note is model words or human words, and a
// report that does not say which is a report that lets one pass as the other.
const (
	NoteOriginHuman = "human"
	NoteOriginModel = "model"
)

// RecordNote appends one note to the engagement log.
func (e *Eng) RecordNote(target, service, text, author string) (Note, error) {
	return e.RecordNoteFrom(target, service, text, author, NoteOriginHuman)
}

// RecordNoteFrom is RecordNote with the origin named: the tool passes
// NoteOriginModel, the command line NoteOriginHuman.
func (e *Eng) RecordNoteFrom(target, service, text, author, origin string) (Note, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return Note{}, fmt.Errorf("a note needs text")
	}
	if e == nil || e.Audit == nil {
		return Note{}, fmt.Errorf("no engagement is open")
	}
	detail := text
	if service != "" {
		detail = "[" + service + "] " + text
	}
	if author != "" {
		detail += " (by " + author + ")"
	}
	if origin == "" {
		origin = NoteOriginHuman
	}
	// The origin is a field, not a prefix in the text: a prefix would be parsed
	// back as the service, and a reader of runs.jsonl should not have to know
	// which binary wrote the line to see which words a model wrote.
	seq, err := e.Audit.AppendSeq(Record{Kind: KindNote, Tool: "sec_note", Target: target, Detail: detail, Origin: origin})
	if err != nil {
		return Note{}, err
	}
	at := time.Now()
	if e.Now != nil {
		at = e.Now()
	}
	if origin == "" {
		origin = NoteOriginHuman
	}
	return Note{Seq: seq, At: at.Format(time.RFC3339), Target: target, Service: service, Author: author, Origin: origin, Text: text}, nil
}

// NoteFromRecord turns one log record back into a note. The report and the
// reader both go through here, so a note read back cannot lose its origin on
// one path and keep it on the other.
func NoteFromRecord(r Record) Note {
	n := Note{Seq: r.Seq, At: r.At, Target: r.Target, Text: r.Detail, Origin: r.Origin}
	if n.Origin == "" {
		n.Origin = NoteOriginHuman
	}
	if i := strings.Index(r.Detail, "] "); strings.HasPrefix(r.Detail, "[") && i > 0 {
		n.Service = r.Detail[1:i]
		n.Text = r.Detail[i+2:]
	}
	return n
}

// Notes reads every analyst note out of the log, oldest first.
func Notes(dir string) ([]Note, error) {
	recs, err := ReadRecords(AuditPathFor(dir))
	if err != nil {
		return nil, err
	}
	var out []Note
	for _, r := range recs {
		if r.Kind != KindNote {
			continue
		}
		out = append(out, NoteFromRecord(r))
	}
	return out, nil
}

// CampaignState is where an engagement stands, read back from the log.
type CampaignState struct {
	Engagement   string `json:"engagement"`
	AuthorizedBy string `json:"authorized_by,omitempty"`
	Window       string `json:"window,omitempty"`

	// PlanSteps are the approved plan's steps with what happened to each.
	PlanSteps []CampaignStep `json:"plan_steps,omitempty"`
	// NextStep is the first step that has not run. Nil means the plan is done.
	NextStep *CampaignStep `json:"next_step,omitempty"`
	// Interrupted are runs the log has no result for: the machine stopped, or
	// the tool died. They are shown rather than hidden, because a run with no
	// result is exactly the state a resume has to be careful about.
	Interrupted []string `json:"interrupted,omitempty"`

	Notes []Note `json:"notes,omitempty"`

	Runs      int `json:"runs"`
	Requests  int `json:"requests"`
	Findings  int `json:"findings"`
	Confirmed int `json:"confirmed"`
	Pages     int `json:"pages"`
	Params    int `json:"params"`

	// WrittenAt says when this snapshot was taken, so a reader knows how stale
	// it is without guessing.
	WrittenAt string `json:"written_at"`
}

// CampaignStep is one approved step and its state.
type CampaignStep struct {
	ID        int    `json:"id"`
	Tool      string `json:"tool"`
	Target    string `json:"target"`
	Technique string `json:"technique"`
	Ports     string `json:"ports,omitempty"`
	Class     string `json:"proof_class,omitempty"`
	Why       string `json:"why,omitempty"`

	// State is done, failed, interrupted or pending.
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Step states.
const (
	StepDone        = "done"
	StepFailed      = "failed"
	StepInterrupted = "interrupted"
	StepPending     = "pending"
)

// Resume reads the engagement back and says where the work stands. It never
// runs anything and never rewrites the log: it is a reader with an opinion about
// what comes next.
func Resume(dir string, now time.Time) (CampaignState, error) {
	eng, err := OpenEng(dir)
	if err != nil {
		return CampaignState{}, err
	}
	defer eng.Close()

	st := CampaignState{Engagement: eng.Guard.Scope.Engagement,
		AuthorizedBy: eng.Guard.Scope.AuthorizedBy,
		Window:       eng.Guard.Scope.StartsAt + " → " + eng.Guard.Scope.EndsAt,
		WrittenAt:    now.Format(time.RFC3339)}

	recs, err := ReadRecords(AuditPathFor(dir))
	if err != nil {
		return st, err
	}

	// Match the plan against the log, in order and one run per step. Keying only
	// on tool and target marked two identical steps done from a single run: a
	// plan that scans the same host twice is two steps, and the second one has
	// not happened yet.
	type runResult struct {
		run Record
		res *Record
	}
	var runs []runResult
	resultFor := map[int64]Record{}
	for _, r := range recs {
		if r.Kind == KindResult {
			resultFor[r.RunSeq] = r
		}
	}
	for _, r := range recs {
		if r.Kind != KindRun || r.Tool == "sec_note" {
			continue
		}
		res, ok := resultFor[r.Seq]
		if !ok {
			st.Interrupted = append(st.Interrupted, fmt.Sprintf("run seq %d (%s on %s) has no result", r.Seq, r.Tool, r.Target))
			runs = append(runs, runResult{run: r})
			continue
		}
		cp := res
		runs = append(runs, runResult{run: r, res: &cp})
	}

	plan, _ := LoadPlan(PlanPathFor(dir))
	if plan != nil {
		used := make([]bool, len(runs))
		for _, s := range plan.Steps {
			cs := CampaignStep{ID: s.ID, Tool: s.Tool, Target: s.Target, Technique: s.Technique,
				Ports: s.Ports, Class: s.ProofClass, Why: s.Why, State: StepPending}
			pick := -1
			for i, rr := range runs {
				if used[i] || rr.run.Tool != s.Tool {
					continue
				}
				if normTarget(rr.run.Target) != normTarget(s.Target) {
					continue
				}
				pick = i
				// A later run of the same tool on the same target is a retry of
				// this step, so it wins: the campaign cares whether the step
				// ever worked, not that it failed once first.
				if rr.res != nil && (rr.res.Exit == nil || *rr.res.Exit == 0) {
					break
				}
			}
			for i, rr := range runs {
				if i != pick {
					continue
				}
				used[i] = true
				if rr.res == nil {
					cs.State = StepInterrupted
					cs.Detail = "the run has no result"
					break
				}
				if rr.res.Exit != nil && *rr.res.Exit != 0 {
					cs.State = StepFailed
				} else {
					cs.State = StepDone
				}
				cs.Detail = firstLine(rr.res.Detail)
				break
			}
			st.PlanSteps = append(st.PlanSteps, cs)
		}
		for i := range st.PlanSteps {
			if st.PlanSteps[i].State != StepDone {
				next := st.PlanSteps[i]
				st.NextStep = &next
				break
			}
		}
	}

	cov := BuildCoverage(eng.Guard, recs, nil)
	st.Requests = cov.Requests
	for _, ct := range cov.Targets {
		st.Pages += ct.Pages
		st.Params += len(ct.Params)
	}
	for _, r := range recs {
		if r.Kind == KindRun {
			st.Runs++
		}
	}

	if found, ferr := eng.Store.All(); ferr == nil {
		st.Findings = len(found)
		for _, f := range found {
			if f.Confidence == ConfidenceConfirmed {
				st.Confirmed++
			}
		}
	}

	if st.Notes, err = Notes(dir); err != nil {
		return st, err
	}
	return st, nil
}

// SaveCampaign writes the snapshot a reader can open later. It says in the file
// itself that the log is the source of truth, so nobody edits this one thinking
// it is the state.
func SaveCampaign(dir string, st CampaignState) error {
	b, err := json.MarshalIndent(struct {
		About string `json:"about"`
		CampaignState
	}{"a snapshot written from runs.jsonl, findings.jsonl and plan.json. The log is the source of truth; editing this file changes nothing.", st}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(CampaignPathFor(dir), b, 0o600)
}

// CampaignPathFor is where the snapshot lives.
func CampaignPathFor(dir string) string { return filepath.Join(dir, "campaign.json") }

// Progress is one line a person can read: how much of the plan is done.
func (c CampaignState) Progress() string {
	done, failed, interrupted := 0, 0, 0
	for _, s := range c.PlanSteps {
		switch s.State {
		case StepDone:
			done++
		case StepFailed:
			failed++
		case StepInterrupted:
			interrupted++
		}
	}
	if len(c.PlanSteps) == 0 {
		return "no approved plan is on file: the campaign has not been planned yet"
	}
	line := fmt.Sprintf("%d of %d plan step(s) done", done, len(c.PlanSteps))
	if failed > 0 {
		line += fmt.Sprintf(", %d failed", failed)
	}
	if interrupted > 0 {
		line += fmt.Sprintf(", %d interrupted", interrupted)
	}
	return line
}

// NextCommand is the one line a person can paste to continue. It names the tool
// and the target, and it never invents a step the plan does not contain.
func (c CampaignState) NextCommand() string {
	if c.NextStep == nil {
		return ""
	}
	s := c.NextStep
	if s.Tool == "sec_proof" {
		return fmt.Sprintf("eino sec proof --class %s --url <the URL this step names> --param <the parameter>", s.Class)
	}
	return fmt.Sprintf("eino run --profile security --scope DIR %q", "continue the plan: "+s.Tool+" on "+s.Target)
}

// SortNotesByTime keeps the report's note section in the order they were
// written, which is the order an analyst would read them.
func SortNotesByTime(in []Note) []Note {
	sort.SliceStable(in, func(i, j int) bool { return in[i].Seq < in[j].Seq })
	return in
}
