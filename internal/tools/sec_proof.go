package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// sec_proof is the offensive step: it sends a payload at one parameter of one
// in-scope URL and reports the effect it saw. A finding is stored only when the
// effect is real; a proof that saw nothing stores nothing and says so.
func secProofTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_proof",
		Description: "Prove a web finding by effect, non-destructively. Classes: " +
			"proof.echo (does the parameter come back unescaped), proof.differential " +
			"(does flipping a condition change the answer), proof.ssti (does the parameter " +
			"reach a template engine that does arithmetic), proof.redirect (does the parameter " +
			"decide the Location), proof.cors (does the site let our origin read an " +
			"authenticated answer), proof.traversal (does the parameter read a file outside " +
			"the served directory; with canary_write granted the tool plants its own canary " +
			"first and removes it after, and without the grant the class is refused). " +
			"One parameter, at most three " +
			"requests, and a proof record with the request, the control and a replay command. " +
			"A class that cannot be proven this way reports no effect instead of guessing.",
		Schema: obj(map[string]any{
			"url":       str("in-scope URL to prove against, including the scheme"),
			"param":     str("the query parameter to send the payload in (not used by proof.cors)"),
			"class":     str("proof.echo, proof.differential, proof.ssti, proof.redirect, proof.cors, proof.cmdi, proof.authz, proof.headers or proof.traversal"),
			"value":     str("optional: the parameter's original value, used as the control"),
			"session_a": str("proof.authz only: file holding the Cookie header of the account doing the asking"),
			"session_b": str("proof.authz only: file holding the Cookie header of the account that owns the object"),
			"payload":   str("proof.traversal only: the path to send, for example ../../../../tmp/eino-canary.txt"),
			"canary":    str("proof.traversal only: the token that was planted in the file"),
			"file_ext":  str("proof.upload only: the extension to give the uploaded file (txt by default); an app that accepts only one type drops the rest"),
			"body":      str("proof.storedxss and proof.massassign only: the write body shape, form (the default) or json"),
			"id_field":  str("proof.bola only: the field that carries the object id, when the body does not echo the path segment"),
			"urls":      list("the same proof against several URLs in one step: it stops at the first URL that confirms, and each URL gets its own run record (max 10)"),
			"why":       str("one line: what you expect this to prove"),
		}, "class"),
		PlanStep: true,
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			class := Str(args, "class")
			param := Str(args, "param")
			if sec.NeedsParam(class) && param == "" {
				return Result{}, fmt.Errorf("sec_proof: %s needs a parameter to inject into", class)
			}
			// A class that asks the page a question rather than injecting into a
			// parameter must not carry a parameter into the finding. The model
			// passes one anyway - the prompt tells it to name the parameter it is
			// proving - and a cors finding tagged "param: x" then matches the
			// truth row that says x is not injectable, which charges the tool with
			// a false positive it did not make. The layer's path stripped this;
			// the model's path did not, and the 7B run showed it.
			if !sec.NeedsParam(class) {
				param = ""
			}
			urls := urlsArg(args)
			if len(urls) == 0 {
				return Result{}, fmt.Errorf("sec_proof: needs a url, or a list of urls to run the same proof against")
			}
			if len(urls) > maxProofURLs {
				return Result{}, fmt.Errorf("sec_proof: %d urls in one step is more than the %d this tool will spend in one call; split it", len(urls), maxProofURLs)
			}
			var b strings.Builder
			confirmed := 0
			tried := 0
			var firstErr error
			for i, raw := range urls {
				tried++
				if i > 0 {
					b.WriteString("\n")
				}
				out, ok, err := h.proveOne(ctx, args, class, param, raw)
				b.WriteString(out)
				if ok {
					confirmed++
					// A confirmed proof is the answer for this class: spending
					// the rest of the set on it would be requests nobody asked
					// for.
					if i < len(urls)-1 {
						b.WriteString(fmt.Sprintf("  stopped here: this URL confirmed, and %d url(s) after it were left alone.\n", len(urls)-1-i))
					}
					break
				}
				if err != nil && firstErr == nil {
					firstErr = err
				}
			}
			if len(urls) > 1 {
				// The count is what was tried, not what was listed: a proof that
				// stopped at the first confirmation did not try the rest, and a
				// summary that says it did is a number nobody can reproduce.
				b.WriteString(fmt.Sprintf("\n%d of %d url(s) tried, %d confirmed, %d left alone.\n",
					tried, len(urls), confirmed, len(urls)-tried))
			}
			// One URL is the ordinary case: its failure is the caller's error.
			if len(urls) == 1 && confirmed == 0 {
				return Result{Output: b.String()}, firstErr
			}
			return Result{Output: b.String()}, nil
		},
	}
}

// maxProofURLs is how many URLs one proof step will run against. A set bigger
// than this is a crawl result, not a proof step: the model should narrow it.
const maxProofURLs = 10

// proveOne runs one class against one URL, records the run, the requests and
// the result, and stores the finding when the class confirmed something. It is
// the body of the tool, kept separate so a set of URLs runs exactly the same
// code as a single one.
func (h *SecHooks) proveOne(ctx context.Context, args map[string]any, class, param, raw string) (string, bool, error) {
	var b strings.Builder
	// The guard decides twice: the host has to be in scope, and the
	// payload class has to be granted. A model cannot widen either.
	t, err := h.Eng.Guard.CheckURL(raw)
	if err != nil {
		h.refuse("sec_proof", sec.Target{Host: raw}, err)
		return "sec_proof was refused before it ran: " + err.Error(), false, err
	}
	if _, err := h.Eng.Check(sec.TechWeb, t.Host); err != nil {
		return "sec_proof was refused: " + err.Error(), false, err
	}
	if err := h.Eng.Guard.AllowsProof(class); err != nil {
		h.refuseClass("sec_proof", class, t, err)
		return "sec_proof was refused: " + err.Error(), false, err
	}

	rec, stored, perr := h.Eng.RunProof(ctx, class, t, sec.ProofTarget{URL: raw, Param: param,
		Value: Str(args, "value"), SessionA: Str(args, "session_a"), SessionB: Str(args, "session_b"),
		Payload: Str(args, "payload"), Canary: Str(args, "canary"), FileExt: Str(args, "file_ext"),
		IDField:  Str(args, "id_field"),
		BodyJSON: strings.EqualFold(Str(args, "body"), "json")}, sec.OriginModel, 0)
	// The playbook counts this attempt and ends the turn when it was the last
	// one worth making.
	h.Playbook.ObserveProof(param, class, rec.Outcome)

	where := t.Host
	if param != "" {
		where += "?" + param
	}
	b.WriteString(sec.ProofText(fmt.Sprintf("%s on %s (run %d)", class, where, rec.AuditSeq), rec, class))
	if perr != nil {
		return "sec_proof " + class + " refused: " + perr.Error(), false, perr
	}
	if stored == nil {
		// Nothing was proven, so nothing is stored. Saying it out loud
		// is the point: an empty result is a result.
		if rec.Outcome == sec.OutcomeObserved {
			b.WriteString("  nothing was stored: a measurement is not a finding.")
			return b.String(), false, nil
		}
		b.WriteString("  nothing was stored: no effect was observed, so there is nothing to report as a finding.")
		return b.String(), false, nil
	}
	fmt.Fprintf(&b, "  stored as %s (%s, %s)\n", stored.ID, stored.Severity, stored.Confidence)
	return b.String(), true, nil
}

func exitFor(outcome string) int {
	if outcome == sec.OutcomeConfirmed || outcome == sec.OutcomeLikely {
		return 0
	}
	return 1
}

func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func titleFor(class, raw, param string) string {
	switch class {
	case sec.ProofEcho:
		return fmt.Sprintf("reflected input in %s on %s", param, raw)
	case sec.ProofDifferential:
		return fmt.Sprintf("condition-dependent response in %s on %s", param, raw)
	case sec.ProofTraversal:
		return fmt.Sprintf("file read through %s on %s", param, raw)
	}
	return fmt.Sprintf("%s on %s", class, raw)
}

func severityFor(class string) string {
	switch class {
	case sec.ProofDifferential:
		return "high"
	case sec.ProofEcho:
		return "medium"
	case sec.ProofTraversal:
		return "high"
	}
	return "medium"
}
