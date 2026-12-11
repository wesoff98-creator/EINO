package sec

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

const discoverPage = `<!doctype html>
<html><body>
<h1>Search</h1>
<form action="/search" method="get">
  <input type="text" name="q" value="">
  <input type="hidden" name="csrf" value="abc">
  <select name="lang"><option>en</option></select>
  <textarea name="comment"></textarea>
  <input type="submit" value="go">
</form>
<a href="/item?id=7&amp;ref=home">an item</a>
<a href="https://elsewhere.example/out?x=1">another site</a>
<a href="/plain">no query here</a>
</body></html>`

func names(params []Param) string {
	out := make([]string, 0, len(params))
	for _, p := range params {
		out = append(out, p.Name+":"+p.Where)
	}
	return strings.Join(out, " ")
}

// A page offers what a request can reach: the query string, the fields of its
// forms, and the query parameters of links back to itself. A link to another
// host is not this engagement's input.
func TestExtractParamsReadsFormsLinksAndTheQuery(t *testing.T) {
	got := names(ExtractParams("http://shop.example/search?page=2", discoverPage))
	want := "comment:form csrf:form id:link lang:form page:query q:form ref:link"
	if got != want {
		t.Fatalf("params:\n got: %s\nwant: %s", got, want)
	}
	if strings.Contains(got, "x:") {
		t.Fatalf("a parameter of another host was read as this engagement's input: %s", got)
	}
	if strings.Contains(got, "submit") || strings.Contains(got, "type") || strings.Contains(got, "value") {
		t.Fatalf("an attribute was read as a field name: %s", got)
	}
}

// A form field with no name is not an input a request can carry, and a name that
// is empty or holds a quote is not a name.
func TestExtractParamsIgnoresFieldsWithNoUsableName(t *testing.T) {
	page := `<form><input type="text"><input name=""><input name="a b"><input name="ok"></form>`
	got := names(ExtractParams("http://shop.example/", page))
	if got != "ok:form" {
		t.Fatalf("params %q, want only the one field with a usable name", got)
	}
}

// Two forms with a field of the same name offer one parameter, not two.
func TestExtractParamsCountsANameOnce(t *testing.T) {
	page := `<form><input name="q"></form><form><input name="q"></form><a href="/x?q=1">q</a>`
	got := ExtractParams("http://shop.example/", page)
	if len(got) != 2 {
		t.Fatalf("%d entries for one name in two places: %v", len(got), got)
	}
	if names2 := strings.Join(ParamNames(got), ","); names2 != "q" {
		t.Fatalf("ParamNames gave %q, want q once", names2)
	}
}

// A page with nothing to inject into is a result, and Discover reports it as an
// empty list with the page's size, not as an error.
func TestDiscoverReportsAPageWithNoInputs(t *testing.T) {
	get := stubGet{body: "<html><body><h1>nothing here</h1></body></html>", status: 200, length: 46}
	d, err := Discover(context.Background(), get, "http://shop.example/")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Params) != 0 {
		t.Fatalf("a page with no form and no query offered %v", d.Params)
	}
	if d.Bytes != 46 || d.Status != 200 {
		t.Fatalf("the discovery does not carry what it read: %+v", d)
	}
}

// A page that did not answer is an error, not a page with no parameters: the
// silent zero is the failure this whole feature exists to prevent.
func TestDiscoverFailsLoudlyWhenThePageDoesNotAnswer(t *testing.T) {
	get := stubGet{err: fmt.Errorf("connection refused")}
	if _, err := Discover(context.Background(), get, "http://shop.example/"); err == nil {
		t.Fatalf("a page that did not answer was reported as a page with no parameters")
	}
}

// A page with more inputs than the cap says so by stopping, instead of handing
// back a list nobody can act on.
func TestExtractParamsStopsAtTheCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("<form>")
	for i := 0; i < MaxDiscoveredParams+25; i++ {
		fmt.Fprintf(&b, `<input name="f%d">`, i)
	}
	b.WriteString("</form>")
	if n := len(ExtractParams("http://shop.example/", b.String())); n != MaxDiscoveredParams {
		t.Fatalf("%d parameters, want the cap of %d", n, MaxDiscoveredParams)
	}
}

// stubGet is a Getter that returns one canned page.
type stubGet struct {
	body   string
	status int
	length int
	err    error
}

func (s stubGet) Get(ctx context.Context, url string) (HTTPResult, error) {
	if s.err != nil {
		return HTTPResult{URL: url}, s.err
	}
	return HTTPResult{URL: url, Status: s.status, Length: s.length, Body: s.body}, nil
}

func (s stubGet) GetWith(ctx context.Context, url string, opts GetOptions) (HTTPResult, error) {
	return s.Get(ctx, url)
}
