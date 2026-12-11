package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// The bench is how "stronger than X" becomes a number instead of a claim. It
// runs the engagement's own tools against a set of pages whose answers are
// known, then joins what was found to what was planted.
//
// Two subcommands, because the two halves are worth separating:
//
//	run    drive the tools over a set and score it (the bench is the planner)
//	score  score whatever the engagement already did (a model or a person was
//	       the planner, and the log already holds the run)
//
// The second one is the honest way to measure a model: the bench does not get
// to help, it only counts.

func secBench(args []string) {
	if len(args) == 0 {
		benchUsage()
		die(2, "eino sec bench: give a subcommand: run, score, state, authorize or resume")
	}
	switch args[0] {
	case "job":
		secBenchJob(args[1:])
	case "run":
		secBenchRun(args[1:])
	case "score":
		secBenchScore(args[1:])
	case "state":
		secBenchState(args[1:])
	case "resume":
		secBenchResume(args[1:])
	case "authorize":
		secBenchAuthorize(args[1:])
	case "help", "--help", "-h":
		benchUsage()
	default:
		benchUsage()
		die(2, fmt.Sprintf("eino sec bench: unknown subcommand %q", args[0]))
	}
}

func benchUsage() {
	fmt.Print(`eino sec bench — measure the tools against known answers

  eino sec bench run    --set FILE [--out FILE] [--dir PATH]   drive the tools over a set and score it
  eino sec bench state  --set FILE --out FILE                  write a sweep state: every page pending
  eino sec bench authorize --state FILE --by NAME              sign the engagement's scope for this set's classes
  eino sec bench resume --state FILE --dir PATH --config CFG    run the next pending page, record it, repeat
                        [--plan FILE] [--max N]                  up to --max pages, or one by default
  eino sec bench score  --set FILE [--out FILE] [--dir PATH]   score what this engagement already did
                        [--planner NAME] [--model NAME]         recorded on the score, not used to run it

A set file names the root to crawl, the classes to try and the truth file:
  {"set":"webgoat-lite","root":"http://127.0.0.1:8099/","max_pages":25,"depth":2,
   "classes":["proof.echo","proof.differential"],"truth":"truth/webgoat-lite.jsonl"}

The truth file is one row per line: id, vuln, class (empty for a page that is
known clean), url, param. A row the tool could not reach is reported unreachable
and left out of precision and recall; a finding that matches no row is reported
as unknown, not as a false positive.
`)
}

// benchFlags are the flags both subcommands share.
type benchFlags struct {
	dir     string
	setPath string
	out     string
	timeout int
	planner string
	model   string
	only    string
	state   string
	partial bool
}

func parseBenchFlags(name string, args []string) benchFlags {
	fs := flag.NewFlagSet("eino sec bench "+name, flag.ExitOnError)
	dir := scopeDirFlag(fs)
	setPath := fs.String("set", "", "the set file: root, classes and truth")
	out := fs.String("out", "", "write the score as JSON here")
	timeout := fs.Int("timeout", 10, "seconds per request")
	planner := fs.String("planner", "scripted", "who drove the run: scripted, model or a person's name")
	model := fs.String("model", "", "which model drove it, when a model did")
	only := fs.String("only", "", "score only these truth ids, comma separated; the score names what was left out")
	state := fs.String("state", "", "a sweep state file: pages still pending make the score partial and name them")
	partial := fs.Bool("partial", false, "write a partial score (pages still pending); without it a partial score is refused")
	fs.Parse(args)
	if *setPath == "" {
		die(2, "eino sec bench: --set FILE is required; it names the root, the classes and the truth")
	}
	return benchFlags{dir: *dir, setPath: *setPath, out: *out, timeout: *timeout, planner: *planner, model: *model, only: *only, state: *state, partial: *partial}
}

// secBenchRun drives the tools over one set: crawl, then every discovered
// parameter against every class the set names, then score.
func secBenchRun(args []string) {
	f := parseBenchFlags("run", args)
	d, err := resolveDir(f.dir)
	if err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}
	set, truth, err := sec.LoadBenchSet(f.setPath)
	if err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}
	truth, err = benchOnly(truth, f.only)
	if err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}
	defer eng.Close()
	ctx := context.Background()
	started := time.Now()

	// The crawl is the discovery half: it reads every page it can reach and
	// records what each one offered. A page the crawl never reached cannot be
	// scored as a miss, and the score says so.
	t, err := eng.Guard.CheckURL(set.Root)
	if err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}
	if _, err := eng.Check(sec.TechWeb, t.Host); err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}
	res, cerr := sec.Crawl(ctx, sec.HTTPGet{Timeout: time.Duration(f.timeout) * time.Second}, set.Root, sec.CrawlOpts{
		MaxPages: set.MaxPages, MaxDepth: set.Depth,
		Allow: func(raw string) error {
			_, err := eng.Guard.CheckURL(raw)
			return err
		},
	})
	if cerr != nil {
		die(1, "eino sec bench run: crawl: "+cerr.Error())
	}
	// A root that does not answer is not a measurement of anything: scoring it
	// would report every row unreachable and call that a result.
	if res.PagesRead() == 0 {
		die(1, fmt.Sprintf("eino sec bench run: the root %s did not answer, so nothing was measured; start the target and run it again", set.Root))
	}
	fmt.Printf("crawl: %d page(s) read, %d with input, %d refused, %d not reached by the budget\n",
		res.PagesRead(), pagesWithInput(res), len(res.Refused), res.Skipped)

	// Seeds are pages the operator hands the run, the way a pentester starts
	// from a proxy log or an API spec. Each one goes through the same scope
	// guard as a crawled link, is fetched once (MaxDepth 0), and its requests
	// are counted with the crawl's. A seed that the guard refuses stays in the
	// refusal list: being told a URL is not a grant.
	if len(set.Seeds) > 0 {
		seedRes := res
		seedRes.Pages = nil
		seedRes.Params = nil
		seeded := 0
		for _, raw := range set.Seeds {
			if _, err := eng.Guard.CheckURL(raw); err != nil {
				seedRes.Refused = append(seedRes.Refused, sec.CrawlRefusal{URL: raw, Reason: err.Error()})
				continue
			}
			one, serr := sec.Crawl(ctx, sec.HTTPGet{Timeout: time.Duration(f.timeout) * time.Second}, raw, sec.CrawlOpts{
				MaxPages: 1, MaxDepth: 0,
				Allow: func(u string) error { _, err := eng.Guard.CheckURL(u); return err },
			})
			if serr != nil {
				fmt.Printf("seed: %s failed: %s\n", raw, serr)
				continue
			}
			seen := map[string]bool{}
			for _, p := range res.Pages {
				seen[sec.BenchURLKey(p.URL)] = true
			}
			for _, p := range one.Pages {
				if !seen[sec.BenchURLKey(p.URL)] {
					seedRes.Pages = append(seedRes.Pages, p)
					seeded++
				}
			}
			seedRes.Params = append(seedRes.Params, one.Params...)
			seedRes.Requests += one.Requests
			seedRes.Skipped += one.Skipped
			seedRes.Refused = append(seedRes.Refused, one.Refused...)
		}
		seedRes.Seed = res.Seed
		res = seedRes
		fmt.Printf("seeds: %d given, %d page(s) added, %d request(s)\n", len(set.Seeds), seeded, res.Requests)
	}
	// A published OpenAPI or Swagger document is the fastest honest way to learn
	// a service's endpoints, and the only way to see a single-page application's
	// API at all: its links exist only in JavaScript, so a crawl walks one page
	// and stops. Reading the document is discovery, not a finding. Every row it
	// yields is marked spec-discovered in the score, next to the seeded ones, so
	// "the tool knew where to look" never reads as "the tool found it".
	if doc, derr := sec.FetchSpec(ctx, sec.HTTPGet{Timeout: time.Duration(f.timeout) * time.Second}, set.Root,
		func(u string) error { _, err := eng.Guard.CheckURL(u); return err },
		func(method, u string, status, bytes int, ms int64, err error) {
			_, _ = eng.RecordRequest("sec_spec", method, u, status, bytes, ms, err)
		}); derr != nil {
		fmt.Printf("spec: none found (%s)\n", derr)
	} else {
		origin := set.Root
		if u, perr := url.Parse(set.Root); perr == nil {
			origin = u.Scheme + "://" + u.Host
		}
		seen := map[string]bool{}
		for _, p := range res.Pages {
			seen[sec.BenchURLKey(p.URL)] = true
		}
		added := 0
		for _, ep := range doc.Endpoints {
			if ep.Method != "GET" && len(ep.Body) == 0 {
				// A method with nothing to send is not a page this tool can
				// test yet. A POST endpoint that names body fields is, and only
				// the classes that write a body will run on those fields.
				continue
			}
			pageURL := sec.SpecPageURL(origin, ep.Path, ep.Query)
			if _, err := eng.Guard.CheckURL(pageURL); err != nil {
				res.Refused = append(res.Refused, sec.CrawlRefusal{URL: pageURL, Reason: err.Error()})
				continue
			}
			if seen[sec.BenchURLKey(pageURL)] {
				continue
			}
			seen[sec.BenchURLKey(pageURL)] = true
			params := make([]sec.Param, 0, len(ep.Query)+len(ep.Body))
			for _, q := range ep.Query {
				params = append(params, sec.Param{Name: q, Where: "query"})
			}
			for _, b := range ep.Body {
				params = append(params, sec.Param{Name: b, Where: "body"})
			}
			res.Pages = append(res.Pages, sec.CrawledPage{URL: pageURL, Status: 200, Depth: 0, Params: params})
			if err := eng.RecordSpecDiscover(t, doc.URL, pageURL, ep.Query); err != nil {
				die(1, "eino sec bench run: "+err.Error())
			}
			added++
		}
		fmt.Printf("spec: %s %s at %s: %d endpoint(s), %d page(s) added, %d body parameter(s) named\n",
			doc.Title, doc.Version, doc.URL, len(doc.Endpoints), added, doc.BodyParams)
		if doc.BodyParams > 0 {
			fmt.Printf("spec: %d body parameter(s) named by the document; the classes that write a body test them, and a class that sends its payload in the query string does not run on them\n", doc.BodyParams)
		}
	}

	// Recorded after the seeds merge, so the audit log and the score request
	// count cover every request this run actually sent.
	if err := eng.RecordCrawl(t, res); err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}
	if _, err := eng.RecordCrawlRequests(res); err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}

	proved, confirmed, err := benchDrive(ctx, eng, set, res, f.timeout, os.Stdout)
	if err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}
	fmt.Printf("proofs: %d run, %d confirmed\n", proved, confirmed)

	score, err := benchScore(ctx, eng, set, truth, f, started)
	if err != nil {
		die(1, "eino sec bench run: "+err.Error())
	}
	benchFinish(score, f)
}

// secBenchScore scores a run somebody else drove. It touches the target once
// per truth URL, with a plain GET, only to learn whether the page answers: that
// is what decides between "missed" and "unreachable".
func secBenchScore(args []string) {
	f := parseBenchFlags("score", args)
	d, err := resolveDir(f.dir)
	if err != nil {
		die(1, "eino sec bench score: "+err.Error())
	}
	set, truth, err := sec.LoadBenchSet(f.setPath)
	if err != nil {
		die(1, "eino sec bench score: "+err.Error())
	}
	truth, err = benchOnly(truth, f.only)
	if err != nil {
		die(1, "eino sec bench score: "+err.Error())
	}
	eng, err := sec.OpenEng(d)
	if err != nil {
		die(1, "eino sec bench score: "+err.Error())
	}
	defer eng.Close()
	score, err := benchScore(context.Background(), eng, set, truth, f, time.Time{})
	if err != nil {
		die(1, "eino sec bench score: "+err.Error())
	}
	benchFinish(score, f)
}

func benchFinish(score sec.BenchScore, f benchFlags) {
	out := f.out
	for _, line := range sec.RenderBenchScore(score) {
		fmt.Println(line)
	}
	if score.Partial && !f.partial {
		// A partial set does not get a score file unless somebody says out
		// loud that it is partial. Writing it quietly is how a resumed sweep
		// ends up quoted as a full-set number.
		die(1, fmt.Sprintf("eino sec bench: %d page(s) of the set were never run, so this is not the set's score. "+
			"Run them, or pass --partial to write a score that says so.", len(score.Missing)))
	}
	if out == "" {
		return
	}
	b, err := json.MarshalIndent(score, "", "  ")
	if err != nil {
		die(1, "eino sec bench: "+err.Error())
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		die(1, "eino sec bench: "+err.Error())
	}
	fmt.Printf("\nscore written to %s\n", out)
}

// benchDrive runs the scripted planner: every discovered parameter against
// every class the set names. It is deliberately dumb about which parameter
// matters, because the ground truth is the scorer's business, not the runner's.
func benchDrive(ctx context.Context, eng *sec.Eng, set sec.BenchSet, res sec.CrawlResult, timeout int, out io.Writer) (int, int, error) {
	proved, confirmed := 0, 0
	// A page is the same page with or without its query string, and the crawl
	// can reach it both ways: a link to ?x=1 and a form that posts back to the
	// bare path are one page. Proving it twice would spend requests on the same
	// question and count the same answer twice.
	seen := map[string]bool{}
	live := 0
	for _, page := range res.Pages {
		if page.Err != "" {
			continue
		}
		live++
		// One line per page and one per attempt, printed as it happens: a run
		// that prints only at the end looks dead while it works, on a CI log and
		// on a terminal alike. Nothing here is a secret; the URL is in scope and
		// the class names are the tool's own.
		fmt.Fprintf(out, "page %d/%d %s (%d param(s))\n", live, res.PagesRead(), page.URL, len(page.Params))
		for _, class := range set.Classes {
			if !sec.NeedsParam(class) {
				// A class that asks the page one question, not the parameter.
				key := class + "|" + sec.BenchURLKey(page.URL) + "|"
				if seen[key] {
					continue
				}
				seen[key] = true
				ok, err := benchProve(ctx, eng, class, page.URL, "", "", set, timeout)
				if err != nil {
					return proved, confirmed, err
				}
				proved++
				if ok {
					confirmed++
					fmt.Fprintf(out, "  %-22s %-12s %s -> confirmed\n", class, "-", page.URL)
				} else {
					fmt.Fprintf(out, "  %-22s %-12s %s -> nothing\n", class, "-", page.URL)
				}
				continue
			}
			for _, p := range page.Params {
				key := class + "|" + sec.BenchURLKey(page.URL) + "|" + p.Name
				if seen[key] {
					continue
				}
				if p.Where == "body" && !sec.WritesBody(class) {
					// A class that sends its payload in the query string cannot
					// test a field the endpoint reads from the body.
					continue
				}
				seen[key] = true
				ok, err := benchProve(ctx, eng, class, page.URL, p.Name, p.Where, set, timeout)
				if err != nil {
					return proved, confirmed, err
				}
				proved++
				if ok {
					confirmed++
					fmt.Fprintf(out, "  %-22s %-12s %s -> confirmed\n", class, p.Name, page.URL)
				} else {
					fmt.Fprintf(out, "  %-22s %-12s %s -> nothing\n", class, p.Name, page.URL)
				}
			}
		}
	}
	return proved, confirmed, nil
}

// benchProve runs one class against one parameter, with the same records the
// sec_proof tool writes: the run line before the requests, the result line
// after, and the finding only when the effect was real.
func benchProve(ctx context.Context, eng *sec.Eng, class, rawURL, param, where string, set sec.BenchSet, timeout int) (bool, error) {
	t, err := eng.Guard.CheckURL(rawURL)
	if err != nil {
		_ = eng.RecordRefusal("sec_proof", class, sec.Target{Raw: rawURL}, sec.TechWeb, err.Error())
		return false, nil
	}
	if _, err := eng.Check(sec.TechWeb, t.Host); err != nil {
		return false, nil
	}
	if err := eng.Guard.AllowsProof(class); err != nil {
		_ = eng.RecordRefusedRun("sec_proof", class, t, err.Error())
		return false, nil
	}
	dayLeft, berr := eng.BudgetLeft()
	if berr != nil {
		return false, berr
	}
	if dayLeft == 0 {
		return false, fmt.Errorf("the day's request cap is spent; the bench stops rather than reporting a number it could not reach")
	}
	payload := set.TraversalPayload
	if where == "body" && sec.WritesBody(class) {
		// A write class needs a second page to read the value back from. The
		// page it wrote to is the honest default, and a set can name another.
		payload = strings.TrimSpace(set.WriteReadURL)
		if payload == "" {
			payload = rawURL
		}
	}
	// The value the row's own URL carries is the control for the classes that
	// need one: the differential class uses it as its base, and the enumeration
	// class uses it as the identity known to exist.
	_, stored, perr := eng.RunProof(ctx, class, t, sec.ProofTarget{URL: rawURL, Param: param,
		Value: paramValue(rawURL, param), Payload: payload, Canary: set.TraversalCanary},
		sec.OriginScripted, time.Duration(timeout)*time.Second)
	if perr != nil {
		return false, nil
	}
	return stored != nil, nil
}

// paramValue is the value a URL carries for one parameter, which is the row's
// own baseline: the identity it says exists, or the value a comparison starts
// from.
func paramValue(rawURL, param string) string {
	if param == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Query().Get(param)
}

func proofExit(outcome string) int {
	if outcome == sec.OutcomeConfirmed || outcome == sec.OutcomeLikely {
		return 0
	}
	return 1
}

func benchTitle(class, rawURL, param string) string {
	if param == "" {
		return fmt.Sprintf("%s on %s", class, rawURL)
	}
	return fmt.Sprintf("%s proved on %s (%s)", class, rawURL, param)
}

func benchSeverity(class string) string {
	switch class {
	case sec.ProofDifferential, sec.ProofTraversal, sec.ProofCMDI:
		return "high"
	case sec.ProofEcho, sec.ProofStoredXSS:
		return "medium"
	case sec.ProofHeaders:
		return "low"
	}
	return "medium"
}

// benchScore is the measuring half: it asks each truth page once whether it
// answers, then joins the store and the log to the ground truth.
func benchScore(ctx context.Context, eng *sec.Eng, set sec.BenchSet, truth []sec.TruthRow, f benchFlags, started time.Time) (sec.BenchScore, error) {
	live := map[string]bool{}
	get := sec.HTTPGet{Timeout: time.Duration(f.timeout) * time.Second}
	for _, row := range truth {
		key := sec.BenchURLKey(row.URL)
		if _, done := live[key]; done {
			continue
		}
		r, err := get.Get(ctx, row.URL)
		ok := err == nil && r.Status > 0
		live[key] = ok
		status, bytes := 0, 0
		if ok {
			status, bytes = r.Status, r.Length
		}
		// The line is written so the reachability check is in the log too, and
		// under its own tool name so the request count cannot mistake it for
		// scan work.
		_, _ = eng.RecordRequest("sec_bench_reach", "GET", row.URL, status, bytes, 0, err)
	}
	records, err := sec.ReadRecords(sec.AuditPathFor(eng.Dir))
	if err != nil {
		return sec.BenchScore{}, err
	}
	findings, err := eng.Store.All()
	if err != nil {
		return sec.BenchScore{}, err
	}
	cov := sec.BuildCoverage(eng.Guard, records, findings)
	var cells []sec.CoverageCell
	for _, tgt := range cov.Targets {
		cells = append(cells, tgt.Cells...)
	}
	seconds := 0.0
	if !started.IsZero() {
		seconds = time.Since(started).Seconds()
	}
	score := sec.ScoreBench(sec.ScoreInput{
		Set: set, Truth: truth, Findings: findings, Records: records, Cells: cells,
		Live: live, Started: started.Format(time.RFC3339), Planner: f.planner, Model: f.model, Seconds: seconds,
	})
	// A sweep state file is the record of what was actually run. Pages still
	// pending make this score partial, and the score names them.
	if f.state != "" {
		pending, err := pendingPages(f.state)
		if err != nil {
			return score, err
		}
		if len(pending) > 0 {
			score.Partial = true
			score.Missing = pending
		}
		if covered, cerr := coveredPages(f.state); cerr == nil {
			score.Covered = covered
		}
	}
	return score, nil
}

// coveredPages is the other half of a sweep state: the pages actually run. A
// score has to carry both, or "1 of 1 never run" reads as a one-page set.
func coveredPages(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st struct {
		Pages []struct {
			URL    string `json:"url"`
			Status string `json:"status"`
		} `json:"pages"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("sweep state %s: %w", path, err)
	}
	var out []string
	for _, p := range st.Pages {
		if p.Status != "pending" {
			out = append(out, p.URL)
		}
	}
	return out, nil
}

// pendingPages reads a sweep state file and returns the pages that were never
// run, so a partial score can name them.
func pendingPages(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st struct {
		Pages []struct {
			URL    string `json:"url"`
			Status string `json:"status"`
		} `json:"pages"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("sweep state %s: %w", path, err)
	}
	var out []string
	for _, p := range st.Pages {
		if p.Status == "pending" {
			out = append(out, p.URL)
		}
	}
	return out, nil
}

// benchOnly narrows the ground truth to the rows a run was given. A subset is
// scored as a subset, not as the whole set with the rest counted as misses: the
// score prints which rows it was computed over.
func benchOnly(truth []sec.TruthRow, only string) ([]sec.TruthRow, error) {
	only = strings.TrimSpace(only)
	if only == "" {
		return truth, nil
	}
	want := map[string]bool{}
	for _, id := range strings.Split(only, ",") {
		if id = strings.TrimSpace(id); id != "" {
			want[id] = true
		}
	}
	var out []sec.TruthRow
	for _, r := range truth {
		if want[r.ID] {
			out = append(out, r)
			delete(want, r.ID)
		}
	}
	if len(want) > 0 {
		var missing []string
		for id := range want {
			missing = append(missing, id)
		}
		sort.Strings(missing)
		return nil, fmt.Errorf("no truth row with id %s", strings.Join(missing, ", "))
	}
	return out, nil
}

func pagesWithInput(res sec.CrawlResult) int {
	n := 0
	for _, p := range res.Pages {
		if len(p.Params) > 0 {
			n++
		}
	}
	return n
}

// secBenchState writes the state file a sweep runs against: one row per page the
// truth file names, all pending. The state is the record of what was actually
// run, so a sweep that stops halfway leaves a file that says so.
func secBenchState(args []string) {
	fs := flag.NewFlagSet("sec bench state", flag.ExitOnError)
	setPath := fs.String("set", "", "set file")
	out := fs.String("out", "", "state file to write")
	arm := fs.String("arm", "", "label for this arm, e.g. \"model + layer\"")
	dir := fs.String("dir", "", "engagement directory this state belongs to")
	_ = fs.Parse(args)
	if *setPath == "" || *out == "" {
		die(2, "eino sec bench state: --set and --out are required")
	}
	set, truth, err := sec.LoadBenchSet(*setPath)
	if err != nil {
		die(1, "eino sec bench state: "+err.Error())
	}
	seen := map[string]bool{}
	var pages []sweepPage
	for _, row := range truth {
		if row.URL == "" || seen[row.URL] {
			continue
		}
		seen[row.URL] = true
		pages = append(pages, sweepPage{URL: row.URL, Status: "pending"})
	}
	st := sweepState{Arm: *arm, Engagement: *dir, Pages: pages}
	if st.Arm == "" {
		st.Arm = set.Set
	}
	// A state names the engagement it belongs to, so make sure that engagement
	// exists: a sweep that starts by failing every page for a missing scope is
	// a setup bug, not a measurement.
	if *dir != "" {
		if _, serr := os.Stat(filepath.Join(*dir, "scope.json")); serr != nil {
			self, eerr := os.Executable()
			if eerr != nil {
				die(1, "eino sec bench state: cannot find my own binary: "+eerr.Error())
			}
			u, perr := url.Parse(set.Root)
			if perr != nil {
				die(1, "eino sec bench state: set root: "+perr.Error())
			}
			argv := []string{"sec", "init", "--dir", *dir, "--engagement", st.Arm,
				"--targets", u.Hostname(), "--techniques", "web",
				"--classes", strings.Join(set.Classes, ",")}
			cmd := exec.Command(self, argv...)
			outb, rerr := cmd.CombinedOutput()
			if rerr != nil {
				die(1, "eino sec bench state: creating the engagement failed: "+rerr.Error()+"\n"+string(outb))
			}
			fmt.Printf("created the engagement at %s for %s, scope is a DRAFT\n", *dir, u.Hostname())
			// A draft allows nothing, and this command does not sign it. A tool
			// that can sign its own scope because a caller named an authorizer is
			// the one thing this tool must never do; the signature is its own
			// command, run by a person-shaped step.
			fmt.Printf("nothing will run until someone signs the scope:\n  eino sec bench authorize --set %s --state %s --by \"<who authorized this>\"\n", *setPath, *out)
		}
	}
	if err := writeSweepState(*out, st); err != nil {
		die(1, "eino sec bench state: "+err.Error())
	}
	fmt.Printf("wrote %s: %s, %d page(s), all pending\n", *out, st.Arm, len(pages))
}

// secBenchResume is the sweep: take the next page that has not been run, run it
// through the headless path the tool already has, record the outcome in the
// state, and stop after --max pages. A page that stalls is recorded as a stall
// and the sweep moves on; it is never recorded as a miss.
func secBenchResume(args []string) {
	fs := flag.NewFlagSet("sec bench resume", flag.ExitOnError)
	statePath := fs.String("state", "", "sweep state file")
	dir := fs.String("dir", "", "engagement directory")
	cfgPath := fs.String("config", "", "config file for the run")
	planPath := fs.String("plan", "", "approved plan file for the headless run")
	maxPages := fs.Int("max", 1, "how many pending pages to run in this call")
	pageTimeout := fs.Int("page-timeout", 240, "seconds before a page is cut off")
	prompt := fs.String("prompt", "Call sec_params on {page}, then call sec_proof on one parameter it lists with the class that fits that page.", "prompt for each page; {page} is replaced with its URL")
	_ = fs.Parse(args)
	if *statePath == "" || *dir == "" {
		die(2, "eino sec bench resume: --state and --dir are required")
	}
	st, err := readSweepState(*statePath)
	if err != nil {
		die(1, "eino sec bench resume: "+err.Error())
	}
	signed, serr := sweepIsSigned(*dir)
	if serr != nil {
		die(1, "eino sec bench resume: "+serr.Error())
	}
	if !signed {
		die(1, fmt.Sprintf("eino sec bench resume: the scope at %s is a draft, and a draft allows nothing. "+
			"Someone has to sign it first:\n  eino sec bench authorize --set <set file> --state %s --by \"<who authorized this>\"", *dir, *statePath))
	}
	self, err := os.Executable()
	if err != nil {
		die(1, "eino sec bench resume: cannot find my own binary: "+err.Error())
	}
	ran := 0
	for ran < *maxPages {
		idx := -1
		for i, p := range st.Pages {
			if p.Status == "pending" {
				idx = i
				break
			}
		}
		if idx < 0 {
			fmt.Printf("set complete: %d of %d page(s) run, nothing pending\n", len(st.Pages), len(st.Pages))
			return
		}
		page := st.Pages[idx]
		// Each page gets its own copy of the plan: a plan is consumed as it is
		// walked, and the sweep must not hand the next page a spent one.
		runPlan := ""
		if *planPath != "" {
			b, rerr := os.ReadFile(*planPath)
			if rerr != nil {
				die(1, "eino sec bench resume: plan: "+rerr.Error())
			}
			runPlan = filepath.Join(os.TempDir(), fmt.Sprintf("eino-sweep-plan-%d.json", idx))
			if werr := os.WriteFile(runPlan, b, 0o644); werr != nil {
				die(1, "eino sec bench resume: plan copy: "+werr.Error())
			}
		}
		argv := []string{"run", "--profile", "security", "--scope", *dir, "--mode", "auto"}
		if *cfgPath != "" {
			argv = append(argv, "--config", *cfgPath)
		}
		if runPlan != "" {
			argv = append(argv, "--plan", runPlan)
		}
		argv = append(argv, strings.ReplaceAll(*prompt, "{page}", page.URL))

		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*pageTimeout)*time.Second)
		cmd := exec.CommandContext(ctx, self, argv...)
		out, rerr := cmd.CombinedOutput()
		cancel()
		code := 0
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		} else if rerr != nil {
			code = -1
		}
		// The child's own output is the evidence for what the page did, so it is
		// kept beside the state rather than thrown away.
		logPath := *statePath + ".log"
		if lf, lerr := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); lerr == nil {
			fmt.Fprintf(lf, "=== %s %s\n%s\n--- exit %d ---\n", time.Now().Format("15:04:05"), page.URL, string(out), code)
			_ = lf.Close()
		}
		stalled := strings.Contains(string(out), "model stall") || ctx.Err() == context.DeadlineExceeded
		page.Exit = code
		page.Stall = stalled
		page.At = time.Now().Format("15:04:05")
		if stalled {
			page.Status = "stalled"
		} else {
			page.Status = "done"
		}
		if code == 2 {
			// Exit 2 is a usage or setup error: the page never ran, and every
			// later page would fail the same way. Stop rather than burn the set.
			page.Status = "error"
			st.Pages[idx] = page
			_ = writeSweepState(*statePath, st)
			die(1, fmt.Sprintf("eino sec bench resume: the run could not start on %s (exit 2), so the sweep stopped:\n%s",
				page.URL, tail(string(out), 6)))
		}
		st.Pages[idx] = page
		if err := writeSweepState(*statePath, st); err != nil {
			die(1, "eino sec bench resume: recording the page failed: "+err.Error())
		}
		remaining := 0
		for _, p := range st.Pages {
			if p.Status == "pending" {
				remaining++
			}
		}
		fmt.Printf("page %d/%d exit=%d stall=%t remaining=%d %s\n", idx+1, len(st.Pages), code, stalled, remaining, page.URL)
		ran++
	}
}

// sweepState is the file that makes a sweep resumable and a score honest about
// what it covered.
type sweepState struct {
	Arm        string      `json:"arm,omitempty"`
	Engagement string      `json:"engagement,omitempty"`
	Pages      []sweepPage `json:"pages"`
}

type sweepPage struct {
	URL    string `json:"url"`
	Status string `json:"status"`
	Exit   int    `json:"exit,omitempty"`
	Stall  bool   `json:"stall,omitempty"`
	At     string `json:"at,omitempty"`
}

func readSweepState(path string) (sweepState, error) {
	var st sweepState
	b, err := os.ReadFile(path)
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("sweep state %s: %w", path, err)
	}
	if len(st.Pages) == 0 {
		return st, fmt.Errorf("sweep state %s names no pages", path)
	}
	return st, nil
}

// writeSweepState writes through a temp file and a rename: a sweep that is
// interrupted must leave either the old state or the new one, never half.
func writeSweepState(path string, st sweepState) error {
	b, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// tail is the last n lines of a child's output, for a report that has to show
// why a page stopped without pasting a whole transcript.
func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// secBenchAuthorize signs the scope a sweep runs against. It is deliberately a
// separate command from `state` and `resume`: a tool that signs its own scope
// because a caller passed a name is a tool that can authorize itself, and that
// is the one thing this one must never do. Whoever runs this is the person the
// signature names.
func secBenchAuthorize(args []string) {
	fs := flag.NewFlagSet("sec bench authorize", flag.ExitOnError)
	setPath := fs.String("set", "", "set file, for the classes the signature opens")
	statePath := fs.String("state", "", "sweep state file, which names the engagement")
	by := fs.String("by", "", "who authorized this test (required)")
	doc := fs.String("doc", "", "path to the signed document, if there is one")
	_ = fs.Parse(args)
	if *statePath == "" || *by == "" {
		die(2, "eino sec bench authorize: --state and --by are required")
	}
	st, err := readSweepState(*statePath)
	if err != nil {
		die(1, "eino sec bench authorize: "+err.Error())
	}
	dir := st.Engagement
	if dir == "" {
		die(1, "eino sec bench authorize: the state does not name an engagement; rerun `sec bench state` with --dir")
	}
	argv := []string{"sec", "confirm", "--dir", dir, "--by", *by}
	if *setPath != "" {
		set, _, serr := sec.LoadBenchSet(*setPath)
		if serr != nil {
			die(1, "eino sec bench authorize: "+serr.Error())
		}
		argv = append(argv, "--classes", strings.Join(set.Classes, ","))
	}
	if *doc != "" {
		argv = append(argv, "--doc", *doc, "--method", "signed-document")
	}
	self, err := os.Executable()
	if err != nil {
		die(1, "eino sec bench authorize: cannot find my own binary: "+err.Error())
	}
	cmd := exec.Command(self, argv...)
	// confirm asks a person to type yes. This command exists to be that person's
	// action, and the name in --by is who it records.
	cmd.Stdin = strings.NewReader("yes\n")
	out, rerr := cmd.CombinedOutput()
	if rerr != nil {
		die(1, "eino sec bench authorize: the signature failed: "+rerr.Error()+"\n"+string(out))
	}
	fmt.Print(string(out))
	fmt.Printf("scope signed for %s at %s\n", *by, dir)
}

// sweepIsSigned says whether the engagement's scope has been signed, so resume
// can refuse a draft instead of running pages against nothing.
func sweepIsSigned(dir string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, "scope.json"))
	if err != nil {
		return false, err
	}
	var sc struct {
		Confirmed bool `json:"confirmed"`
	}
	if err := json.Unmarshal(b, &sc); err != nil {
		return false, err
	}
	return sc.Confirmed, nil
}

// secBenchJob is the headless job: one command takes a target, a set, a scope,
// a wall clock and a request budget, runs with no interaction, and leaves a
// report and a score behind. It exists because a comparison that needs a person
// at the keyboard between steps is not the same run for every arm.
//
// It shells out to the same subcommands a person would type, in the same order,
// so the job cannot drift from the commands it wraps: confirm, run, report.
func secBenchJob(args []string) {
	fs := flag.NewFlagSet("eino sec bench job", flag.ExitOnError)
	setPath := fs.String("set", "", "the set file: root, classes and truth")
	dir := fs.String("dir", "", "the engagement directory to create or reuse (required)")
	target := fs.String("target", "", "the root URL to test; overrides the set's root")
	scopePath := fs.String("scope", "", "a scope JSON to sign: targets, techniques, classes, max_requests_per_day")
	by := fs.String("by", "", "who authorized this run (required)")
	wall := fs.Duration("wall", 60*time.Minute, "wall clock for the run; the job stops the arm at this deadline")
	requests := fs.Int("requests", 0, "the per-day request cap written into the signature (0 keeps the scope's own)")
	canaryWrite := fs.Bool("canary-write", false, "grant the canary write for this run")
	out := fs.String("out", "", "where to write the score JSON (default: <dir>/score.json)")
	_ = fs.Parse(args)
	if *setPath == "" || *dir == "" || *by == "" {
		die(2, "usage: eino sec bench job --set FILE --dir PATH --by NAME [--scope FILE] [--wall 45m] [--requests N] [--out FILE]")
	}
	d, err := filepath.Abs(*dir)
	if err != nil {
		die(1, "eino sec bench job: "+err.Error())
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		die(1, "eino sec bench job: "+err.Error())
	}
	self, err := os.Executable()
	if err != nil {
		die(1, "eino sec bench job: cannot find my own binary: "+err.Error())
	}
	set, _, serr := sec.LoadBenchSet(*setPath)
	if serr != nil {
		die(1, "eino sec bench job: "+serr.Error())
	}

	// 1. The scope. A file given here is the authorization a person already
	// wrote; without one the set's own root and classes are the draft.
	if *scopePath != "" {
		b, rerr := os.ReadFile(*scopePath)
		if rerr != nil {
			die(1, "eino sec bench job: "+rerr.Error())
		}
		var sc sec.Scope
		if err := json.Unmarshal(b, &sc); err != nil {
			die(1, "eino sec bench job: "+*scopePath+": "+err.Error())
		}
		if *target != "" {
			sc.Targets = []string{hostOf(*target)}
		}
		sc.Confirmed, sc.ConfirmedBy = false, ""
		sc.Authorization = nil
		out2, merr := json.MarshalIndent(sc, "", "  ")
		if merr != nil {
			die(1, "eino sec bench job: "+merr.Error())
		}
		if err := os.WriteFile(sec.ScopePathFor(d), out2, 0o600); err != nil {
			die(1, "eino sec bench job: "+err.Error())
		}
	} else if _, statErr := os.Stat(sec.ScopePathFor(d)); statErr != nil {
		root := set.Root
		if *target != "" {
			root = *target
		}
		sc := sec.TemplateScope(filepath.Base(d), time.Now())
		sc.Targets = []string{hostOf(root)}
		sc.Techniques = []string{sec.TechWeb}
		sc.PayloadClasses = set.Classes
		b, merr := json.MarshalIndent(sc, "", "  ")
		if merr != nil {
			die(1, "eino sec bench job: "+merr.Error())
		}
		if err := os.WriteFile(sec.ScopePathFor(d), b, 0o600); err != nil {
			die(1, "eino sec bench job: "+err.Error())
		}
	}
	confirmArgs := []string{"sec", "confirm", "--dir", d, "--by", *by, "--yes", "--classes", strings.Join(set.Classes, ",")}
	if *requests > 0 {
		confirmArgs = append(confirmArgs, "--max-requests-per-day", fmt.Sprint(*requests))
	}
	if *canaryWrite {
		confirmArgs = append(confirmArgs, "--canary-write")
	}
	runStep(self, "confirm", confirmArgs, 2*time.Minute)

	// 2. The run, under the wall clock. The child is killed at the deadline and
	// the job says so: a run that stops at its budget is a result, and one that
	// is still going when the operator leaves is not.
	deadline := time.Now().Add(*wall)
	// A target override is a different set file with the same classes and truth:
	// the run reads the root from the set, so the override has to go there.
	effectiveSet := *setPath
	{
		// The set's truth path is written relative to the set file, and the run
		// resolves it against the engagement directory. The job rewrites it (and
		// the root, when it was overridden) to absolute paths, so the two steps
		// cannot disagree about which truth file is being scored.
		b, rerr := os.ReadFile(*setPath)
		if rerr != nil {
			die(1, "eino sec bench job: "+rerr.Error())
		}
		var raw map[string]any
		if err := json.Unmarshal(b, &raw); err != nil {
			die(1, "eino sec bench job: "+*setPath+": "+err.Error())
		}
		if t, ok := raw["truth"].(string); ok && t != "" && !filepath.IsAbs(t) {
			absSet, aerr := filepath.Abs(*setPath)
			if aerr != nil {
				die(1, "eino sec bench job: "+aerr.Error())
			}
			raw["truth"] = filepath.Clean(filepath.Join(filepath.Dir(absSet), t))
		}
		if *target != "" {
			raw["root"] = *target
		}
		out2, merr := json.MarshalIndent(raw, "", "  ")
		if merr != nil {
			die(1, "eino sec bench job: "+merr.Error())
		}
		effectiveSet = filepath.Join(d, "set.override.json")
		if err := os.WriteFile(effectiveSet, out2, 0o600); err != nil {
			die(1, "eino sec bench job: "+err.Error())
		}
	}
	runArgs := []string{"sec", "bench", "run", "--set", effectiveSet, "--dir", d}
	if *out != "" {
		runArgs = append(runArgs, "--out", *out)
	}
	if !runStepUntil(self, "run", runArgs, deadline) {
		fmt.Fprintf(os.Stderr, "the wall clock (%s) stopped the run; the score below is what it reached\n", *wall)
	}

	// 3. The report, from the same log the score came from.
	reportArgs := []string{"sec", "report", "--dir", d, "--format", "all"}
	runStep(self, "report", reportArgs, 2*time.Minute)

	scorePath := *out
	if scorePath == "" {
		scorePath = filepath.Join(d, "score.json")
	}
	fmt.Printf("job done\n  engagement %s\n  score      %s\n  report     %s\n", d, scorePath, filepath.Join(d, "reports"))
}

// hostOf is the host a scope names for a URL: a scope holds hosts, not pages.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return raw
	}
	return u.Hostname()
}

// runStep runs one step of the job and stops the job if it fails: a job that
// carries on after a step failed is a job whose report describes a different
// run than the one that happened.
func runStep(self, name string, argv []string, limit time.Duration) {
	if !runStepUntil(self, name, argv, time.Now().Add(limit)) {
		die(1, "eino sec bench job: the "+name+" step did not finish")
	}
}

func runStepUntil(self, name string, argv []string, deadline time.Time) bool {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, argv...)
	cmd.Stdin = strings.NewReader("yes\n")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return false
	}
	if err != nil {
		die(1, "eino sec bench job: the "+name+" step failed: "+err.Error())
	}
	return true
}
