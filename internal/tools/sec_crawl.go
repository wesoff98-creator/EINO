package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// secCrawlTool follows the links one in-scope page carries, so a site becomes a
// map instead of a single data point. It is the step between "a page exists" and
// "these are the pages worth testing": every page it reads is recorded as a
// discovery, so the coverage ledger can say which inputs were found and which
// were left.
//
// It stays inside the scope three times over: the seed is checked before the
// crawl starts, every link is checked again before it is fetched, and a refused
// link is written into the result rather than dropped.
func secCrawlTool(hooks *SecHooks) *Tool {
	return &Tool{
		Name: "sec_crawl",
		Description: "Crawl one in-scope page and the links it carries, up to a page and depth budget. " +
			"Every page it reads is recorded as a discovery, so the parameters found there can be tested " +
			"next. It never leaves the seed's host and port, and a link the scope refuses is reported " +
			"rather than followed. Use it after a probe says a web service answers.",
		Schema: obj(map[string]any{
			"url":       str("in-scope URL to start from, including the scheme"),
			"max_pages": num("stop after this many pages (default 25, max 200)"),
			"max_depth": num("how many links away from the seed to follow (default 2, max 5)"),
		}, "url"),
		PlanStep: true,
		Run: func(ctx context.Context, args map[string]any, tc *Ctx) (Result, error) {
			h := hooksOf(tc, hooks)
			if err := h.ready(); err != nil {
				return Result{}, err
			}
			raw := Str(args, "url")
			if raw == "" {
				return Result{}, fmt.Errorf("sec_crawl: needs a url")
			}
			t, err := h.Eng.Guard.CheckURL(raw)
			if err != nil {
				_ = h.Eng.RecordRefusal("sec_crawl", "", sec.Target{Raw: raw}, sec.TechWeb, err.Error())
				return Result{Output: "sec_crawl was refused before it ran: " + err.Error()}, err
			}
			if _, err := h.Eng.Check(sec.TechWeb, t.Host); err != nil {
				return Result{}, err
			}
			opts := sec.CrawlOpts{
				MaxPages: intArg(args, "max_pages", 0),
				MaxDepth: intArg(args, "max_depth", 0),
				Allow: func(u string) error {
					_, cerr := h.Eng.Guard.CheckURL(u)
					return cerr
				},
			}
			seq, err := h.Eng.RecordRun("sec_crawl", []string{"sec_crawl", raw}, t, sec.TechWeb)
			if err != nil {
				return Result{}, err
			}
			res, cerr := sec.Crawl(ctx, sec.HTTPGet{AllowPrivate: true}, raw, opts)
			if cerr != nil {
				// A crawl that died is not a site with no pages.
				_ = h.Eng.RecordResult(seq, "sec_crawl", t, 1, "crawl failed: "+cerr.Error())
				return Result{Output: "sec_crawl failed: " + cerr.Error() +
					"\nNothing was found and nothing was ruled out: the pages below the seed were not read."}, cerr
			}

			// Every page the crawl read is a discovery record, so the ledger
			// knows which inputs exist before any proof runs.
			discoverErr := h.Eng.RecordCrawl(t, res)

			// Only the pages that take input become findings: a site with two
			// hundred pages should not produce two hundred rows that all say
			// "a page exists". The crawl's output lists the rest.
			var obs []sec.Observation
			for _, p := range res.Pages {
				if p.Err != "" || len(p.Params) == 0 {
					continue
				}
				obs = append(obs, sec.Observation{
					Kind:       "endpoint",
					Host:       t.Host,
					URL:        p.URL,
					Status:     p.Status,
					Depth:      p.Depth,
					Source:     "crawl",
					ParamNames: sec.ParamNames(p.Params),
					Raw:        fmt.Sprintf("GET %s -> %d, %d bytes, %d parameter(s), depth %d", p.URL, p.Status, p.Bytes, len(p.Params), p.Depth),
				})
			}
			run := sec.Run{Tool: "sec_crawl", Argv: []string{"sec_crawl", raw}, Exit: 0}
			stored, seenAgain, addErr := h.storeObservations(obs, run, t, sec.TechWeb, seq)
			_ = h.Eng.RecordResult(seq, "sec_crawl", t, 0,
				fmt.Sprintf("%d page(s) read, %d with input, %d parameter(s), %d refused, %d left unfetched",
					res.PagesRead(), len(obs), len(res.Params), len(res.Refused), res.Skipped))

			var b strings.Builder
			fmt.Fprintf(&b, "crawl from %s: %d page(s) read, %d request(s), %d parameter name(s) (%d input(s)), %d refused, %d left unfetched\n",
				raw, res.PagesRead(), res.Requests, len(sec.ParamNames(res.Params)), len(res.Params), len(res.Refused), res.Skipped)
			for _, p := range res.Pages {
				if p.Err != "" {
					fmt.Fprintf(&b, "  %s [depth %d] NOT READ: %s\n", p.URL, p.Depth, clip(p.Err, 160))
					continue
				}
				line := fmt.Sprintf("  %s [depth %d] %d", p.URL, p.Depth, p.Status)
				if len(p.Params) > 0 {
					line += " params: " + strings.Join(sec.ParamNames(p.Params), ", ")
				}
				if p.Links > 0 {
					line += fmt.Sprintf(" · %d link(s)", p.Links)
				}
				b.WriteString(line + "\n")
			}
			if len(res.Refused) > 0 {
				b.WriteString("refused by the scope and never fetched:\n")
				for _, r := range res.Refused {
					fmt.Fprintf(&b, "  %s: %s\n", r.URL, clip(r.Reason, 160))
				}
			}
			if res.Skipped > 0 {
				fmt.Fprintf(&b, "%d link(s) were left unfetched when the page budget ran out: that is where the crawl stopped, not where the site ends\n", res.Skipped)
			}
			if len(res.Params) == 0 {
				b.WriteString("no parameter was found on any page that answered. That is a result, not a failure: there is nothing here to inject into, and the coverage ledger records each page as nothing-to-test.\n")
			} else {
				fmt.Fprintf(&b, "%s stored with evidence (audit seq %d)\n", sec.Plural(stored, "endpoint", "endpoints"), seq)
				if seenAgain > 0 {
					fmt.Fprintf(&b, "%d endpoint(s) seen again, recorded as sightings\n", seenAgain)
				}
				b.WriteString("next: sec_proof on one of these URLs, naming one of its parameters and the class you want to prove.\n")
			}
			if addErr != nil {
				fmt.Fprintf(&b, "warning: %v\n", addErr)
			}
			if discoverErr != nil {
				fmt.Fprintf(&b, "warning: a discovery record was not written: %v\n", discoverErr)
			}
			return Result{Output: b.String()}, nil
		},
	}
}
