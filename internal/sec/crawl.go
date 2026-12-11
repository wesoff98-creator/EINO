package sec

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

// A crawl is how a page becomes a map instead of one data point. Reading one
// page finds the inputs on that page; following the links it carries finds the
// pages the site actually has, which is where the interesting parameters are.
//
// Three rules make the difference between a crawl and a spider that gets the
// engagement shut down: it stays on one host and port, it has a page and depth
// budget it cannot exceed, and every URL is put in front of the scope check
// before it is fetched. A refused link is recorded, not skipped silently: a
// crawl that quietly drops half a site reads exactly like a site with half the
// pages.

// CrawlOpts bounds one crawl.
type CrawlOpts struct {
	// MaxPages is the page budget, default 25 and capped at 200.
	MaxPages int
	// MaxDepth is how many links away from the seed, default 2.
	MaxDepth int
	// Allow is the scope check. It is called for every URL before it is
	// fetched, including the seed, and a refusal is recorded rather than
	// followed. A crawl with no Allow fetches nothing.
	Allow func(rawURL string) error
}

const (
	DefaultCrawlPages = 25
	MaxCrawlPages     = 200
	DefaultCrawlDepth = 2
	MaxCrawlDepth     = 5
)

func (o CrawlOpts) pages() int {
	switch {
	case o.MaxPages <= 0:
		return DefaultCrawlPages
	case o.MaxPages > MaxCrawlPages:
		return MaxCrawlPages
	}
	return o.MaxPages
}

func (o CrawlOpts) depth() int {
	switch {
	case o.MaxDepth < 0:
		return 0
	case o.MaxDepth == 0:
		return DefaultCrawlDepth
	case o.MaxDepth > MaxCrawlDepth:
		return MaxCrawlDepth
	}
	return o.MaxDepth
}

// CrawledPage is one page the crawl read, with what it offered.
type CrawledPage struct {
	URL    string  `json:"url"`
	Status int     `json:"status"`
	Bytes  int     `json:"bytes"`
	Depth  int     `json:"depth"`
	Params []Param `json:"params,omitempty"`
	// Links is how many in-host links the page carried, including the ones the
	// budget did not reach.
	Links int `json:"links"`
	// Err is why the page was not read, when it was not.
	Err string `json:"err,omitempty"`
}

// CrawlRefusal is a URL the scope check refused during the crawl.
type CrawlRefusal struct {
	URL    string `json:"url"`
	Depth  int    `json:"depth"`
	Reason string `json:"reason"`
}

// CrawlResult is the whole crawl.
type CrawlResult struct {
	Seed   string        `json:"seed"`
	Pages  []CrawledPage `json:"pages"`
	Params []Param       `json:"params,omitempty"`
	// Refused are the links the guard would not allow. They are kept so the
	// report can say what the crawl did not touch and why.
	Refused []CrawlRefusal `json:"refused,omitempty"`
	// Skipped is how many in-host links were never fetched because the page
	// budget ran out. A crawl that stops is a fact worth reporting.
	Skipped  int `json:"skipped"`
	Requests int `json:"requests"`
}

// Pages returns how many pages were actually read.
func (r CrawlResult) PagesRead() int {
	n := 0
	for _, p := range r.Pages {
		if p.Err == "" {
			n++
		}
	}
	return n
}

type crawlItem struct {
	url   string
	depth int
}

// Crawl reads the seed page, then the in-host pages it links to, up to the
// budget. It never leaves the seed's host and port, and it never fetches a URL
// the Allow check refuses.
func Crawl(ctx context.Context, get Getter, seed string, opts CrawlOpts) (CrawlResult, error) {
	if get == nil {
		return CrawlResult{}, fmt.Errorf("crawl: no client")
	}
	seedURL, err := url.Parse(strings.TrimSpace(seed))
	if err != nil || seedURL.Host == "" {
		return CrawlResult{}, fmt.Errorf("crawl: %q is not an http url", seed)
	}
	if seedURL.Scheme != "http" && seedURL.Scheme != "https" {
		return CrawlResult{}, fmt.Errorf("crawl: %q is not an http url", seed)
	}
	res := CrawlResult{Seed: seedURL.String()}
	seen := map[string]bool{}
	queue := []crawlItem{{url: seedURL.String(), depth: 0}}
	seen[seenKey(seedURL)] = true
	budget := opts.pages()
	paramSeen := map[string]bool{}

	for len(queue) > 0 {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		item := queue[0]
		queue = queue[1:]
		if len(res.Pages) >= budget {
			res.Skipped += 1 + len(queue)
			break
		}
		if opts.Allow != nil {
			if aerr := opts.Allow(item.url); aerr != nil {
				res.Refused = append(res.Refused, CrawlRefusal{URL: item.url, Depth: item.depth, Reason: aerr.Error()})
				continue
			}
		}
		res.Requests++
		page := CrawledPage{URL: item.url, Depth: item.depth}
		d, derr := Discover(ctx, get, item.url)
		if derr != nil {
			// A page that did not answer is recorded with its reason. Dropping
			// it would make the crawl look complete.
			page.Err = derr.Error()
			res.Pages = append(res.Pages, page)
			continue
		}
		page.Status = d.Status
		page.Bytes = d.Bytes
		page.Params = d.Params
		for _, p := range d.Params {
			if !paramSeen[p.Key()] {
				paramSeen[p.Key()] = true
				res.Params = append(res.Params, p)
			}
		}
		links := ExtractLinks(item.url, d.Body)
		page.Links = len(links)
		res.Pages = append(res.Pages, page)
		if item.depth >= opts.depth() {
			continue
		}
		for _, link := range links {
			u, perr := url.Parse(link)
			if perr != nil || u.Host == "" {
				continue
			}
			if !strings.EqualFold(u.Hostname(), seedURL.Hostname()) || portOf(u) != portOf(seedURL) {
				continue
			}
			key := seenKey(u)
			if seen[key] {
				continue
			}
			seen[key] = true
			queue = append(queue, crawlItem{url: u.String(), depth: item.depth + 1})
		}
	}
	sort.Slice(res.Params, func(i, j int) bool {
		if res.Params[i].Name != res.Params[j].Name {
			return res.Params[i].Name < res.Params[j].Name
		}
		return res.Params[i].Where < res.Params[j].Where
	})
	return res, nil
}

// RecordCrawl writes everything one crawl owes the log: a discovery line per
// page it read, a request line per page it fetched, and a refusal line for every
// link the scope would not allow. It is one function so the tool, the command
// line and the tests cannot drift into recording different things.
func (e *Eng) RecordCrawl(t Target, res CrawlResult) error {
	if e == nil || e.Audit == nil {
		return nil
	}
	var firstErr error
	for _, p := range res.Pages {
		if p.Err != "" || p.Status == 0 {
			continue
		}
		if _, err := e.RecordDiscover(t, p.URL, ParamNames(p.Params)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if _, err := e.RecordCrawlRequests(res); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// RecordCrawlRequests writes one request line per page the crawl fetched, so
// the coverage ledger counts the requests that really went out. Without this the
// ledger said "1 run, 0 requests" next to three pages that had been read, which
// is exactly the kind of number a reader cannot reproduce.
func (e *Eng) RecordCrawlRequests(res CrawlResult) (int, error) {
	if e == nil || e.Audit == nil {
		return 0, nil
	}
	n := 0
	var firstErr error
	for _, p := range res.Pages {
		var err error
		if p.Err != "" {
			err = fmt.Errorf("%s", p.Err)
		}
		if _, rerr := e.RecordRequest("sec_crawl", "GET", p.URL, p.Status, p.Bytes, 0, err); rerr != nil {
			if firstErr == nil {
				firstErr = rerr
			}
			continue
		}
		n++
	}
	for _, r := range res.Refused {
		// A refused link never went out, so it is a refusal record, not a
		// request. Counting it as a request would inflate the number.
		_ = e.RecordRefusal("sec_crawl", "", Target{Raw: r.URL}, TechWeb, r.Reason)
	}
	return n, firstErr
}

// seenKey is a URL without its fragment: two links that differ only after the
// "#" are the same page, and fetching both is spending budget on nothing.
func seenKey(u *url.URL) string {
	c := *u
	c.Fragment = ""
	return c.String()
}

func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// ExtractLinks reads the links a page carries, resolved against the page's own
// URL, with fragments removed and duplicates dropped. It reads the document
// rather than the text, so a link inside a script string or a comment is not
// treated as a page the site has.
func ExtractLinks(pageURL, body string) []string {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "a", "area", "form":
				key := "href"
				if n.Data == "form" {
					key = "action"
				}
				for _, a := range n.Attr {
					if !strings.EqualFold(a.Key, key) {
						continue
					}
					val := strings.TrimSpace(a.Val)
					if val == "" || strings.HasPrefix(val, "#") ||
						strings.HasPrefix(strings.ToLower(val), "mailto:") ||
						strings.HasPrefix(strings.ToLower(val), "javascript:") ||
						strings.HasPrefix(strings.ToLower(val), "tel:") {
						continue
					}
					ref, rerr := url.Parse(val)
					if rerr != nil {
						continue
					}
					resolved := base.ResolveReference(ref)
					if resolved.Scheme != "http" && resolved.Scheme != "https" {
						continue
					}
					k := seenKey(resolved)
					if seen[k] {
						continue
					}
					seen[k] = true
					out = append(out, k)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}
