package sec

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// A retest answers one question per finding: is the effect still there?
//
// The four verdicts are kept apart because a client reads them differently.
// Confirmed and fixed are answers. Changed is a question for a human: the
// target answers differently in a way the class cannot call either way, and
// saying "fixed" there would be a claim nobody checked. Not-reproducible means
// the test did not run at all - the page is gone, the host refuses, the
// parameter is no longer on it - and it must never be printed as fixed.
const (
	RetestConfirmed       = "confirmed"
	RetestFixed           = "fixed"
	RetestChanged         = "changed"
	RetestNotReproducible = "not-reproducible"
)

// RetestVerdicts is every verdict, in the order the report lists them.
func RetestVerdicts() []string {
	return []string{RetestConfirmed, RetestFixed, RetestChanged, RetestNotReproducible}
}

// RetestResult is one finding re-checked once.
type RetestResult struct {
	FindingID string `json:"finding_id"`
	Title     string `json:"title,omitempty"`
	Class     string `json:"class"`
	Target    string `json:"target"`
	Param     string `json:"param,omitempty"`
	Verdict   string `json:"verdict"`
	// Reason is why the verdict is that one, in one line, in the same words the
	// terminal prints. A verdict with no reason is an opinion.
	Reason string `json:"reason"`
	// ReasonCode is the same fact as a code, so the Arabic report can say it in
	// Arabic instead of pasting an English sentence into an Arabic page.
	ReasonCode string `json:"reason_code,omitempty"`
	// OriginalAt is when the finding was recorded; RetestedAt is now.
	OriginalAt string `json:"original_at,omitempty"`
	RetestedAt string `json:"retested_at"`

	// The replay: what was sent again, and what came back.
	Request    ProofRequest  `json:"request"`
	Response   ProofResponse `json:"response"`
	Control    ProofRequest  `json:"control"`
	ControlRes ProofResponse `json:"control_response"`
	Replay     string        `json:"replay,omitempty"`
	// Observed is the class's own sentence for this run, kept next to the
	// verdict so a reader sees the judgement's input.
	Observed string `json:"observed,omitempty"`
	// StatusBefore and RedirectsBefore are what the finding recorded, kept next
	// to what came back now so a reader can compare the two numbers.
	// ControlValue is the parameter's own value in the recorded baseline: the
	// benign value the parameter check reads the page with.
	ControlValue    string `json:"control_value,omitempty"`
	StatusBefore    int    `json:"status_before,omitempty"`
	RedirectsBefore int    `json:"redirects_before,omitempty"`
	// Requests is how many requests this retest sent.
	Requests  int     `json:"requests"`
	AuditSeq  int64   `json:"audit_seq,omitempty"`
	AuditSeqs []int64 `json:"audit_seqs,omitempty"`
}

// retestTool is the tool name a retest writes into the log. The coverage
// ledger keeps those runs on their own line so a re-check never inflates the
// numbers of the run that produced the finding.
const retestTool = "sec_retest"

// RetestsPathFor is the retest log next to the engagement's other files. It is
// append-only like the audit chain: a second retest is a second line, not an
// edit of the first.
func RetestsPathFor(dir string) string { return filepath.Join(dir, "retests.jsonl") }

// AppendRetest writes one result to the log.
func AppendRetest(dir string, r RetestResult) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(RetestsPathFor(dir), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
}

// LoadRetests reads the retest log, oldest first. A missing log is not an
// error: it means nothing has been retested yet.
func LoadRetests(dir string) ([]RetestResult, error) {
	f, err := os.Open(RetestsPathFor(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []RetestResult
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r RetestResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("retests.jsonl: %w", err)
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

// LatestRetests keeps the last result per finding, which is the one a report
// should show: an older retest is history, not a current verdict.
func LatestRetests(all []RetestResult) []RetestResult {
	last := map[string]int{}
	for i, r := range all {
		last[r.FindingID] = i
	}
	var out []RetestResult
	for _, i := range last {
		out = append(out, all[i])
	}
	sort.Slice(out, func(a, b int) bool { return out[a].FindingID < out[b].FindingID })
	return out
}

// retestToken finds the marker the class sent the first time. The token is in
// the recorded request URL (or body), and pinning it is what makes a retest a
// replay of the same request instead of a new request that happens to look
// similar.
var retestTokenRE = regexp.MustCompile(`eino[0-9a-f]{6,}`)

func retestToken(f Finding) string {
	if f.Proof == nil {
		return ""
	}
	for _, s := range []string{f.Proof.Request.URL, f.Proof.Request.Note, f.Proof.Replay} {
		if m := retestTokenRE.FindString(s); m != "" {
			return m
		}
	}
	return ""
}

// retestNeeds says what a class needs beyond a URL and a parameter. A record
// that does not carry it cannot be replayed, and that is a fact to report, not
// a verdict about the target.
func retestNeeds(class string) string {
	switch class {
	case ProofAuthz:
		return "two session files"
	case ProofTraversal:
		return "the payload path and its canary"
	case ProofStoredXSS:
		return "a session file and the page the value is read back from"
	case ProofBOLA:
		return "the session that should not see the object"
	}
	return ""
}

// RetestFinding replays one finding's own recorded request and classifies the
// answer. The judgement is the class's own: the same code that called the
// effect the first time calls it again, on the same request.
func RetestFinding(ctx context.Context, p *Prover, g *Guard, f Finding) (RetestResult, error) {
	return RetestFindingWith(ctx, p, g, f, RetestOpts{})
}

// RetestOpts carries what the recorded proof deliberately does not keep: the
// session a class needs and the victim identifier it was given. Without them a
// class that reads an object cannot be retested at all, and a class whose
// findings cannot be retested cannot be part of a multi-day engagement.
type RetestOpts struct {
	SessionA string
	SessionB string
	Value    string
	IDField  string
}

// RetestFindingWith replays one finding's own recorded request, with the
// sessions the caller supplies, and classifies what came back.
func RetestFindingWith(ctx context.Context, p *Prover, g *Guard, f Finding, o RetestOpts) (RetestResult, error) {
	res := RetestResult{FindingID: f.ID, Title: f.Title, Class: findingClass(f), Target: f.Target}
	if f.Proof == nil {
		return res, fmt.Errorf("finding %s has no proof record, so there is nothing to replay", f.ID)
	}
	pr := f.Proof
	if res.Class == "" {
		res.Class = pr.Class
	}
	res.Param = findingParam(f)
	res.OriginalAt = pr.At
	nowT := time.Now()
	if p != nil && p.Now != nil {
		nowT = p.Now()
	}
	res.RetestedAt = nowT.UTC().Format(time.RFC3339)
	res.Control = pr.Control
	res.Replay = pr.Replay
	res.ControlValue = controlValue(pr.Control.URL, res.Param)
	res.StatusBefore = pr.Response.Status
	res.RedirectsBefore = pr.Response.Redirects

	// The guard applies to a retest exactly as it applies to a proof: an
	// out-of-scope target or an expired authorization refuses by name, before
	// anything is sent.
	if g != nil {
		if err := g.AllowsProof(pr.Class); err != nil {
			return res, err
		}
		if _, err := g.CheckURL(pr.Request.URL); err != nil {
			return res, err
		}
	}
	if need := retestNeeds(pr.Class); need != "" && o.SessionA == "" {
		res.Verdict = RetestNotReproducible
		res.ReasonCode = ReasonCannotReplay
		res.Reason = "the record does not carry " + need + ", so this test cannot be replayed"
		return res, nil
	}
	if p == nil || p.Get == nil {
		return res, fmt.Errorf("retest: no client")
	}

	// Step 1: the finding's own baseline. If the target will not answer it, or
	// answers that the page is gone, the test did not run - and that is not a
	// fix, however much it looks like one.
	controlURL := pr.Control.URL
	if controlURL == "" {
		controlURL = pr.Request.URL
	}
	ctrl, err := p.Get.Get(ctx, controlURL)
	res.Requests++
	if err != nil {
		res.Verdict = RetestNotReproducible
		res.ReasonCode = ReasonBaselineFailed
		res.Reason = "the target did not answer the baseline request: " + err.Error()
		return res, nil
	}
	res.ControlRes = proofResponse(ctrl)
	if ctrl.Status == 404 || ctrl.Status == 410 {
		res.Verdict = RetestNotReproducible
		res.ReasonCode = ReasonPageGone
		res.Reason = fmt.Sprintf("the page is gone: the baseline answers %d now", ctrl.Status)
		return res, nil
	}
	if ctrl.Status >= 500 {
		res.Verdict = RetestNotReproducible
		res.ReasonCode = ReasonTargetFailing
		res.Reason = fmt.Sprintf("the target is failing: the baseline answers %d", ctrl.Status)
		return res, nil
	}

	// Step 2: the same request the finding was recorded from, with the same
	// marker, judged by the class that produced it.
	base, param := retestBaseURL(pr.Request.URL, res.Param)
	victim := controlValue(pr.Control.URL, param)
	if strings.TrimSpace(o.Value) != "" {
		victim = strings.TrimSpace(o.Value)
	}
	t := ProofTarget{URL: base, Param: param, Value: victim, SessionA: o.SessionA, SessionB: o.SessionB, IDField: o.IDField}
	p.Token = retestToken(f)
	rec, perr := p.Prove(ctx, pr.Class, t)
	res.Requests += rec.BudgetUsed
	res.AuditSeqs = rec.AuditSeqs
	res.Request = rec.Request
	res.Response = rec.Response
	res.Observed = rec.Observed
	if res.Replay == "" {
		res.Replay = rec.Replay
	}
	if perr != nil {
		return res, perr
	}

	// One classifier for every path that judges a recorded finding again: the
	// retest command and the campaign's second sighting cannot drift apart,
	// because they are the same function.
	paramPresent := true
	if rec.Outcome == OutcomeNoEffect {
		if found, derr := ParamStillOffered(ctx, p.Get, base, param, controlURL, res.ControlValue); derr == nil {
			paramPresent = found
			res.Requests++
		}
	}
	res.Verdict, res.ReasonCode, res.Reason = ClassifyAgainstRecord(pr, rec, paramPresent)
	return res, nil
}

// classifyAgainstRecord turns a fresh run of the same class into one of the
// four verdicts. It reads the recorded proof, the new proof and one fact from
// outside both: whether the parameter is still offered by the page.
func ClassifyAgainstRecord(pr *ProofRecord, rec ProofRecord, paramPresent bool) (verdict, code, reason string) {
	switch {
	case rec.Outcome == OutcomeConfirmed:
		return RetestConfirmed, ReasonStillThere,
			"the same request still produces the effect: " + rec.Observed
	case (pr.Class == ProofBOLA || pr.Class == ProofAuthz) && pr.Response.Status == 200 &&
		(rec.Response.Status == 401 || rec.Response.Status == 403):
		// For an access class the record coming back and the request being
		// refused are the two ends of the same test: a 401 or 403 where the
		// record used to arrive is the fix, not an unexplained change.
		return RetestFixed, ReasonEffectGone, fmt.Sprintf(
			"the same request that returned the record now answers %d, so the record no longer comes back to the wrong account",
			rec.Response.Status)
	case rec.Response.Status != pr.Response.Status && rec.Response.Status != 0:
		return RetestChanged, ReasonStatusChanged, fmt.Sprintf(
			"the target answers %d where the finding recorded %d, so the class cannot call it fixed or confirmed",
			rec.Response.Status, pr.Response.Status)
	case rec.Outcome != OutcomeConfirmed && rec.Response.Redirects != pr.Response.Redirects:
		return RetestChanged, ReasonRedirectChanged, fmt.Sprintf(
			"the target answers with %s where the finding recorded %d, so the value no longer lands where it did",
			Plural(rec.Response.Redirects, "redirect", "redirects"), pr.Response.Redirects)
	case rec.Outcome == OutcomeNoEffect && !paramPresent:
		return RetestNotReproducible, ReasonParamGone,
			"the parameter " + paramNameOf(pr) + " is no longer offered by the page, so the test no longer applies"
	case rec.Outcome == OutcomeNoEffect:
		return RetestFixed, ReasonEffectGone, "the effect is gone, the page still answers, and discovery still finds " +
			paramNameOf(pr) + " on the page with a plain value; the escaped response is the evidence"
	case rec.Outcome == OutcomeInconclusive:
		return RetestNotReproducible, ReasonTestDidNotRun, "the test did not run: " + rec.Observed
	}
	return RetestChanged, ReasonAnswerChanged,
		"the answer is not what the class can call fixed or confirmed: " + rec.Observed
}

// paramNameOf reads the parameter out of a proof record's note, which is where
// the class wrote it.
func paramNameOf(pr *ProofRecord) string {
	if pr == nil {
		return "the parameter"
	}
	if i := strings.LastIndex(pr.Request.Note, " in "); i >= 0 {
		return strings.TrimSpace(pr.Request.Note[i+4:])
	}
	return "the parameter"
}

// ParamStillOffered asks whether the parameter still applies, and it asks the way
// discovery asks: a read of the same page with a benign value, not with the
// marker. Looking for the marker would answer the wrong question - a page that
// escaped the value properly no longer contains the marker, so the check would
// fail exactly when the fix is correct, and the one verdict that says "they
// fixed it" could never be reached for a reflection.
func ParamStillOffered(ctx context.Context, get Getter, base, param, controlURL, controlValue string) (bool, error) {
	if param == "" {
		return true, nil
	}
	// The benign read: the recorded baseline, which carries the parameter with
	// its own value. Reading the payload URL would put the marker back in the
	// question, and the marker is exactly what a correct fix removes.
	probe := controlURL
	if probe == "" {
		probe = base
	}
	d, err := Discover(ctx, get, probe)
	if err != nil {
		return false, err
	}
	for _, name := range ParamNames(d.Params) {
		if strings.EqualFold(name, param) {
			return true, nil
		}
	}
	// The page may offer the parameter as a form field rather than in the query
	// string; the bare page is the second place to look.
	d2, err := Discover(ctx, get, base)
	if err != nil {
		return false, err
	}
	for _, name := range ParamNames(d2.Params) {
		if strings.EqualFold(name, param) {
			return true, nil
		}
	}
	return false, nil
}

// retestBaseURL turns the recorded payload URL back into the URL the class was
// pointed at: the same address with the parameter removed.
func retestBaseURL(raw, param string) (string, string) {
	u, err := url.Parse(raw)
	if err != nil || param == "" {
		return raw, param
	}
	q := u.Query()
	q.Del(param)
	u.RawQuery = q.Encode()
	return u.String(), param
}

// findingClass and findingParam read what the finding was tagged with when it
// was stored. The tags are part of the record, so a retest does not have to
// guess from the title.
func findingClass(f Finding) string {
	for _, tag := range f.Tags {
		if strings.HasPrefix(tag, "class:") {
			return strings.TrimPrefix(tag, "class:")
		}
	}
	if f.Proof != nil {
		return f.Proof.Class
	}
	return ""
}

func findingParam(f Finding) string {
	for _, tag := range f.Tags {
		if strings.HasPrefix(tag, "param:") {
			return strings.TrimPrefix(tag, "param:")
		}
	}
	return ""
}

// controlValue is the parameter's own value in the recorded baseline, which the
// class used as its comparison. Reading it back from the recorded URL keeps the
// retest's baseline identical to the original one.
func controlValue(controlURL, param string) string {
	u, err := url.Parse(controlURL)
	if err != nil || param == "" {
		return ""
	}
	return u.Query().Get(param)
}

// The reason codes. The report prints Arabic; the terminal prints the English
// sentence. One fact, two languages, one code between them.
const (
	ReasonStillThere      = "still-there"
	ReasonEffectGone      = "effect-gone"
	ReasonPageGone        = "page-gone"
	ReasonTargetFailing   = "target-failing"
	ReasonBaselineFailed  = "baseline-failed"
	ReasonParamGone       = "param-gone"
	ReasonRedirectChanged = "redirect-changed"
	ReasonStatusChanged   = "status-changed"
	ReasonCannotReplay    = "cannot-replay"
	ReasonTestDidNotRun   = "test-did-not-run"
	ReasonAnswerChanged   = "answer-changed"
)

// Param is the parameter a finding was proved in, as stored with it.
func (f Finding) Param() string { return findingParam(f) }

// VerdictTag is the terminal's marker for a verdict. Changed and
// not-reproducible are the two a client asks about, and they are the two that
// must not look alike at a glance.
func VerdictTag(v string) string {
	switch v {
	case RetestConfirmed:
		return "STILL THERE"
	case RetestFixed:
		return "FIXED"
	case RetestChanged:
		return "CHANGED  <- a person has to look"
	case RetestNotReproducible:
		return "DID NOT RUN  (not a fix)"
	}
	return strings.ToUpper(v)
}

// RetestSummaryLine is the one line the terminal prints after a batch.
func RetestSummaryLine(rs []RetestResult) string { return retestSummary(rs) }

// retestSummary is the one line a client reads first.
func retestSummary(rs []RetestResult) string {
	if len(rs) == 0 {
		return "مفيش أي إعادة اختبار على الـ engagement ده."
	}
	n := map[string]int{}
	for _, r := range rs {
		n[r.Verdict]++
	}
	return fmt.Sprintf("اتفحصت %d نتيجة تاني: %d لسه موجودة، %d اتصلحت، %d اتغيرت ومحتاجة حد يبص، و%d الاختبار نفسه ما اتنفذش.",
		len(rs), n[RetestConfirmed], n[RetestFixed], n[RetestChanged], n[RetestNotReproducible])
}
