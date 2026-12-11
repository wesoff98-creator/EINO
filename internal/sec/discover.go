package sec

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

// Discovery is how the coverage ledger can tell "the class ran against four
// parameters and confirmed nothing" apart from "the class found no parameter to
// test". Without a record of what a page offered, the second sentence is a
// guess, and a guess is exactly what a coverage line must not be.
//
// A parameter is one input a page hands a tester: a query parameter of the URL
// itself, a field of a form, or a query parameter on a link the page carries.
// The name is what a proof injects into; the where is what lets a person check
// it by hand.

// Where a parameter was found.
const (
	ParamQuery = "query"
	ParamForm  = "form"
	ParamLink  = "link"
)

// Param is one injectable input.
type Param struct {
	Name  string `json:"name"`
	Where string `json:"where"`
}

// Key is the identity used to keep one input from being counted twice.
func (p Param) Key() string { return p.Name + "|" + p.Where }

// MaxDiscoveredParams caps one discovery pass. A page with more inputs than this
// is not a page a single engagement step can cover, and a list nobody reads is
// worse than a list that says where it stopped.
const MaxDiscoveredParams = 200

// ExtractParams reads one page and returns the inputs it offers. It reads the
// page as a document rather than as text: a form field inside a comment or a
// script string is not an input a request can reach.
func ExtractParams(pageURL, body string) []Param {
	seen := map[string]bool{}
	var out []Param
	add := func(name, where string) {
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, " \t\r\n\"'<>") {
			return
		}
		// A field named by the page's own framework (csrf token, submit button)
		// is still an input; it is the model's job to pick, not this reader's to
		// hide. Only duplicates are dropped.
		p := Param{Name: name, Where: where}
		if seen[p.Key()] {
			return
		}
		seen[p.Key()] = true
		out = append(out, p)
	}

	if u, err := url.Parse(pageURL); err == nil {
		for name := range u.Query() {
			add(name, ParamQuery)
		}
	}

	base, _ := url.Parse(pageURL)
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return sortParams(out)
	}
	host := ""
	if base != nil {
		host = strings.ToLower(base.Hostname())
	}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "input", "select", "textarea":
				for _, a := range n.Attr {
					if strings.EqualFold(a.Key, "name") {
						add(a.Val, ParamForm)
					}
				}
			case "a", "area", "link":
				for _, a := range n.Attr {
					if !strings.EqualFold(a.Key, "href") {
						continue
					}
					ref, rerr := url.Parse(strings.TrimSpace(a.Val))
					if rerr != nil || base == nil {
						continue
					}
					resolved := base.ResolveReference(ref)
					// A link to another host is not this engagement's input: its
					// parameters are somebody else's page.
					if host != "" && !strings.EqualFold(resolved.Hostname(), host) {
						continue
					}
					for name := range resolved.Query() {
						add(name, ParamLink)
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return sortParams(out)
}

func sortParams(in []Param) []Param {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Name != in[j].Name {
			return in[i].Name < in[j].Name
		}
		return in[i].Where < in[j].Where
	})
	if len(in) > MaxDiscoveredParams {
		in = in[:MaxDiscoveredParams]
	}
	return in
}

// ParamNames is the distinct names, which is what a coverage count is about: two
// forms that both have a field called q offer one parameter to inject into, not
// two.
func ParamNames(in []Param) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range in {
		if seen[p.Name] {
			continue
		}
		seen[p.Name] = true
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}

// Discovery is what one pass over one page found, kept with the URL so the
// record says which page was read.
type Discovery struct {
	URL    string  `json:"url"`
	Params []Param `json:"params,omitempty"`
	Bytes  int     `json:"bytes"`
	Status int     `json:"status"`
	// Body is the page as it came back, kept so a crawl can follow the links
	// it carries without fetching the same page twice. It is never stored with
	// a record: a page body is evidence, not a finding.
	Body string `json:"-"`
}

// Discover fetches one in-scope page and reads it for inputs. The caller has
// already asked the guard about the URL; this function only reads.
func Discover(ctx context.Context, get Getter, rawURL string) (Discovery, error) {
	if get == nil {
		return Discovery{}, fmt.Errorf("discovery: no client")
	}
	res, err := get.Get(ctx, rawURL)
	if err != nil {
		return Discovery{URL: rawURL}, err
	}
	if res.Status == 0 {
		return Discovery{URL: rawURL}, fmt.Errorf("discovery: %s did not answer", rawURL)
	}
	d := Discovery{URL: rawURL, Bytes: res.Length, Status: res.Status, Body: res.Body}
	// A 4xx or 5xx page is still read: a login wall with a form on it is the
	// most common case in an engagement, and refusing to read it would hide the
	// parameters the client actually has.
	d.Params = ExtractParams(rawURL, res.Body)
	return d, nil
}
