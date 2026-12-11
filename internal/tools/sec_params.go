package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// sec_params reads one in-scope page for the inputs a proof can inject into and
// records what it found. The record is the point: it is what lets the coverage
// ledger say "no parameter was found here" instead of "this class was not
// tested", and those are different sentences in a report.
func secParamsTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_params",
		Description: "Read in-scope pages and list the inputs a proof can inject into: " +
			"the query parameters of the URL, the fields of its forms, and the query parameters " +
			"of its own links. Give one url, or a urls list to read a whole crawl result in one step. " +
			"Call it before a proof step so the step names a parameter that exists. A page with no " +
			"inputs is a result: the coverage ledger records it as nothing-to-test, which is not the " +
			"same as a class that ran and found nothing.",
		Schema: obj(map[string]any{
			"url":  str("one in-scope URL to read, including the scheme"),
			"urls": list("several in-scope URLs in one step, for example what a crawl returned (max 25)"),
		}),
		PlanStep: true,
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			urls := urlsArg(args)
			if len(urls) == 0 {
				return Result{}, fmt.Errorf("sec_params: needs a url, or a list of urls to read in one step")
			}
			if len(urls) > maxDiscoverURLs {
				return Result{}, fmt.Errorf("sec_params: %d urls in one step is more than the %d this tool will read in one call; narrow it to the pages that matter", len(urls), maxDiscoverURLs)
			}
			if len(urls) > 1 {
				return h.discoverMany(ctx, urls)
			}
			raw := urls[0]
			t, err := h.Eng.Guard.CheckURL(raw)
			if err != nil {
				_ = h.Eng.RecordRefusal("sec_params", "", sec.Target{Raw: raw}, sec.TechWeb, err.Error())
				return Result{Output: "sec_params was refused before it ran: " + err.Error()}, err
			}
			if _, err := h.Eng.Check(sec.TechWeb, t.Host); err != nil {
				return Result{Output: "sec_params was refused: " + err.Error()}, err
			}
			disc, derr := sec.Discover(ctx, sec.HTTPGet{}, raw)
			if derr != nil {
				// A page that did not answer is not a page with no inputs.
				return Result{Output: "sec_params failed: " + derr.Error() +
					"\nThat is not zero parameters: the page was not read."}, derr
			}
			names := sec.ParamNames(disc.Params)
			// A discovery is also a step: without a run and a result line the
			// campaign could never mark a sec_params plan step as done. The run
			// goes first, because a request line with no run before it is a
			// broken log and the ledger says so.
			runSeq, runErr := h.Eng.RecordRun("sec_params", []string{"sec_params", raw}, t, sec.TechWeb)
			if runErr != nil {
				return Result{}, runErr
			}
			// The page was fetched, so the ledger has to count it: a run with no
			// request lines reads as "0 requests" next to work that went out.
			_, _ = h.Eng.RecordRequest("sec_params", "GET", disc.URL, disc.Status, disc.Bytes, 0, nil)
			seq, rerr := h.Eng.RecordDiscover(t, raw, names)
			// The loop is told what the page actually offered, so the next
			// call can only be a proof on one of these names.
			h.Playbook.ObserveDiscovery(disc.URL, names)
			if rerr != nil {
				return Result{}, rerr
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%s: %s, status %d, %d bytes (run %d)\n", disc.URL, sec.Plural(len(disc.Params), "parameter", "parameters"), disc.Status, disc.Bytes, seq)
			_ = h.Eng.RecordResult(runSeq, "sec_params", t, 0, fmt.Sprintf("%s, status %d", sec.Plural(len(names), "parameter", "parameters"), disc.Status))
			if len(disc.Params) == 0 {
				b.WriteString("  no injectable input on this page: 0 query, 0 form field, 0 link parameter.\n")
				b.WriteString("  that is a result, not a failure: there is nothing here to inject into, and the coverage ledger records it as nothing-to-test.")
				return Result{Output: b.String()}, nil
			}
			for _, p := range disc.Params {
				fmt.Fprintf(&b, "  %-24s %s\n", p.Name, p.Where)
			}
			b.WriteString("next: sec_proof with one of these names as the parameter, and the class you want to prove.")
			return Result{Output: b.String()}, nil
		},
	}
}

// maxDiscoverURLs is how many pages one discovery step will read. A crawl can
// return more than this; the model is expected to pick, and a step that reads
// two hundred pages is a crawl, not a discovery.
const maxDiscoverURLs = 25

// discoverMany reads a set of pages in one approved step and reports them
// together. Each page still gets its own discovery record, so the ledger keeps
// the per-page answer: a page with no input is nothing-to-test for that page,
// not a blank in a list.
func (h *SecHooks) discoverMany(ctx context.Context, urls []string) (Result, error) {
	var b strings.Builder
	setSeq, runErr := h.Eng.RecordRun("sec_params", append([]string{"sec_params"}, urls...), sec.Target{}, sec.TechWeb)
	if runErr != nil {
		return Result{}, runErr
	}
	total := 0
	withInput := 0
	failed := 0
	refused := 0
	for _, raw := range urls {
		t, err := h.Eng.Guard.CheckURL(raw)
		if err != nil {
			_ = h.Eng.RecordRefusal("sec_params", "", sec.Target{Raw: raw}, sec.TechWeb, err.Error())
			fmt.Fprintf(&b, "%s: REFUSED, %v\n", raw, err)
			refused++
			continue
		}
		if _, err := h.Eng.Check(sec.TechWeb, t.Host); err != nil {
			fmt.Fprintf(&b, "%s: REFUSED, %v\n", raw, err)
			refused++
			continue
		}
		disc, derr := sec.Discover(ctx, sec.HTTPGet{}, raw)
		if derr != nil {
			// A page that did not answer is not a page with no inputs.
			fmt.Fprintf(&b, "%s: NOT READ, %v\n", raw, derr)
			failed++
			continue
		}
		names := sec.ParamNames(disc.Params)
		_, _ = h.Eng.RecordRequest("sec_params", "GET", disc.URL, disc.Status, disc.Bytes, 0, nil)
		if _, rerr := h.Eng.RecordDiscover(t, raw, names); rerr != nil {
			return Result{Output: b.String()}, rerr
		}
		// Only a page that answered counts as a discovery: a 404 from a URL the
		// model invented offered a query string, not an input.
		if len(names) > 0 && disc.Status >= 200 && disc.Status < 400 {
			h.Playbook.ObserveDiscovery(disc.URL, names)
		}
		if len(names) == 0 {
			fmt.Fprintf(&b, "%s: %d, no injectable input\n", raw, disc.Status)
			continue
		}
		withInput++
		total += len(names)
		fmt.Fprintf(&b, "%s: %d, params: %s\n", raw, disc.Status, strings.Join(names, ", "))
	}
	fmt.Fprintf(&b, "\n%d page(s) read, %d with input, %d parameter name(s), %d not read, %d refused.\n",
		len(urls)-failed-refused, withInput, total, failed, refused)
	_ = h.Eng.RecordResult(setSeq, "sec_params", sec.Target{}, 0,
		fmt.Sprintf("%d page(s), %d with input, %d parameter name(s)", len(urls)-failed-refused, withInput, total))
	if withInput > 0 {
		b.WriteString("next: sec_proof with a url, the parameter, and the class you want to prove. It takes a urls list too.")
	} else {
		b.WriteString("no parameter was found on any page that answered. That is a result, not a failure: each page is recorded as nothing-to-test.")
	}
	return Result{Output: b.String()}, nil
}
