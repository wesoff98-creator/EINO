package sec

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Origin says who decided to make a proof call. It is not decoration: the
// difference between "the model found this" and "the layer found this" is the
// difference between a tool that reports its model's work and a tool that
// quietly does the work and shows the model's name on it. Every finding carries
// it, the findings list prints it, and the report keeps it.
const (
	// OriginModel: the model asked for this proof.
	OriginModel = ""
	// OriginLayer: the model declined twice and the weak-model layer made the
	// call in its declared class order.
	OriginLayer = "layer"
	// OriginScripted: the bench's own planner made the call.
	OriginScripted = "scripted"
)

// PrepareTraversal plants a canary for a traversal read and returns the target
// with the payload and the token filled in, the path that was written, and the
// cleanup to run when the proof is over. It is one function because three doors
// run traversal proofs - the model's tool, the weak-model layer and the command
// line - and a plant in one of them is a class the other two cannot prove.
//
// A traversal read proves nothing unless the file it read could not have come
// from the page, so the tool plants one itself. It used to be a separate step a
// caller had to take, and no model ever took it: the class stayed a miss in
// every sweep while the capability sat unused. The capability still decides:
// no grant, no plant, and the refusal is a line in the chain like any other.
func PrepareTraversal(e *Eng, class string, pt ProofTarget) (ProofTarget, string, func(), error) {
	noop := func() {}
	if e == nil || class != ProofTraversal || strings.TrimSpace(pt.Payload) != "" || strings.TrimSpace(pt.Canary) != "" {
		return pt, "", noop, nil
	}
	c, err := PlantCanary(e.Guard, e, CanaryDepthFor(pt.URL), "planted before proof.traversal on "+pt.URL)
	if err != nil {
		return pt, "", noop, err
	}
	token, terr := CanaryToken(c.Path)
	if terr != nil {
		_ = CleanupCanary(e, c, "the plant could not be read back, so it was removed")
		return pt, "", noop, terr
	}
	pt.Payload, pt.Canary = c.Payload, token
	cleanup := func() {
		// The cleanup is its own line, and a delete that fails is recorded as a
		// leftover rather than swallowed.
		_ = CleanupCanary(e, c, "removed after proof.traversal on "+pt.URL)
	}
	return pt, c.Path, cleanup, nil
}

// OriginNote is the line a finding carries when the layer, not the model, made
// the call. It is one sentence because a reader should not have to reconstruct
// it from a log.
const OriginNote = "the weak-model layer made this call: the model was asked twice and declined"

// RunProof runs one proof class against one target with the ledger writes and
// the finding that every caller owes. It is one function so the tool, the bench
// and the layer cannot drift into recording different things: the run line goes
// before the requests, the result line says what happened even when nothing
// did, and a finding is stored only when the effect was real.
//
// origin is one of the Origin constants. An empty origin means the model asked
// for this proof.
func (e *Eng) RunProof(ctx context.Context, class string, t Target, pt ProofTarget, origin string, timeout time.Duration) (ProofRecord, *Finding, error) {
	if e == nil || e.Store == nil {
		return ProofRecord{}, nil, fmt.Errorf("proof: no engagement")
	}
	dayLeft, err := e.BudgetLeft()
	if err != nil {
		return ProofRecord{}, nil, err
	}
	if dayLeft == 0 {
		return ProofRecord{}, nil, fmt.Errorf("proof: the day's request cap is spent")
	}
	pt, canaryPath, cleanup, cerr := PrepareTraversal(e, class, pt)
	if cerr != nil {
		return ProofRecord{}, nil, cerr
	}
	defer cleanup()
	seq, err := e.RecordProofRun("sec_proof", class, pt.URL, pt.Param, t)
	if err != nil {
		return ProofRecord{}, nil, err
	}
	p := &Prover{
		Get:       HTTPGet{Timeout: timeout},
		AuditSeq:  seq,
		Now:       e.Now,
		DailyLeft: dayLeft,
		OnRequest: func(method, url string, status, bytes int, millis int64, rerr error) int64 {
			n, _ := e.RecordRequest("sec_proof", method, url, status, bytes, millis, rerr)
			return n
		},
	}
	rec, perr := p.Prove(ctx, class, pt)
	if canaryPath != "" {
		rec.CanaryPath = canaryPath
	}
	_ = e.RecordProofResult(seq, t, class, rec.Outcome, rec.Observed, rec.BudgetUsed, proofExitFor(rec.Outcome))
	if perr != nil {
		return rec, nil, perr
	}
	if rec.Outcome != OutcomeConfirmed && rec.Outcome != OutcomeLikely {
		return rec, nil, nil
	}
	f := Finding{
		Title:      proofTitle(class, pt.URL, pt.Param),
		Severity:   proofSeverity(class),
		Confidence: rec.Outcome,
		Target:     t.Host,
		TargetURL:  t.URL,
		Technique:  TechWeb,
		Tool:       "sec_proof",
		Detail:     rec.Observed,
		Tags:       []string{"class:" + class, "param:" + pt.Param},
		Origin:     origin,
		At:         rec.At,
		Evidence: Evidence{Tool: "sec_proof", Argv: []string{"sec_proof", class, pt.URL, pt.Param},
			Target: t.Host, Captured: rec.At, AuditSeq: seq,
			Raw: rec.Request.URL + " -> " + fmt.Sprint(rec.Response.Status), Note: rec.Replay},
		Proof: &rec,
	}
	if origin == OriginLayer {
		f.Detail = OriginNote + ". " + f.Detail
	}
	stored, serr := e.Store.Add(f)
	if serr != nil {
		return rec, nil, serr
	}
	return rec, &stored, nil
}

func proofExitFor(outcome string) int {
	if outcome == OutcomeConfirmed || outcome == OutcomeLikely {
		return 0
	}
	return 1
}

func proofTitle(class, rawURL, param string) string {
	if strings.TrimSpace(param) == "" {
		return fmt.Sprintf("%s proved on %s", class, rawURL)
	}
	return fmt.Sprintf("%s proved on %s (%s)", class, rawURL, param)
}

func proofSeverity(class string) string {
	switch class {
	case ProofDifferential, ProofTraversal, ProofCMDI:
		return "high"
	case ProofEcho, ProofStoredXSS:
		return "medium"
	case ProofHeaders:
		return "low"
	}
	return "medium"
}
