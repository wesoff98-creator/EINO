package sec

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// A service that publishes an OpenAPI or Swagger document has already told the
// world its endpoints and their parameters. Reading that document is what a
// professional tool does first: it is the difference between inferring inputs
// from whatever HTML a page happens to render and knowing them. It also removes
// the blindness a crawler has on a single-page application, where the links only
// exist in JavaScript.
//
// What a spec cannot do is say which endpoint is vulnerable, and nothing here
// treats it as a finding. It is discovery, and every row it produces is marked
// as spec-discovered so a reader can tell "the tool knew where to look" from
// "the tool found it".

// SpecEndpoint is one path and method from a document, with the parameter names
// the document itself gives for it.
type SpecEndpoint struct {
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Query  []string `json:"query,omitempty"`
	Body   []string `json:"body,omitempty"`
}

// SpecDoc is what was read, and where it was read from.
type SpecDoc struct {
	URL       string         `json:"url"`
	Title     string         `json:"title,omitempty"`
	Version   string         `json:"version,omitempty"`
	BasePath  string         `json:"base_path,omitempty"`
	Endpoints []SpecEndpoint `json:"endpoints"`
	// BodyParams is how many body parameters the document names. They are
	// recorded because the document named them, and reported as not tested
	// until body testing exists: a count nobody reads is worse than a number
	// that says what it left out.
	BodyParams int `json:"body_params"`
}

// SpecCandidates are the places a service usually publishes its own description.
// They are tried in order and the first one that parses wins.
var SpecCandidates = []string{
	"/openapi.json", "/openapi.yaml", "/openapi.yml",
	"/swagger.json", "/swagger.yaml", "/swagger.yml",
	"/api-docs/swagger.json", "/api-docs/swagger.yaml",
	"/v2/api-docs", "/v3/api-docs",
	"/docs/openapi.json", "/docs/openapi.yaml",
	"/.well-known/openapi.json",
}

// MaxSpecEndpoints caps how many endpoints one document may contribute, so a
// thousand-path document cannot turn one bench run into a thousand proofs.
const MaxSpecEndpoints = 200

type specParam struct {
	Name string `yaml:"name" json:"name"`
	In   string `yaml:"in" json:"in"`
}

type specOperation struct {
	Parameters  []specParam `yaml:"parameters" json:"parameters"`
	RequestBody *struct {
		Content map[string]struct {
			Schema map[string]any `yaml:"schema" json:"schema"`
		} `yaml:"content" json:"content"`
	} `yaml:"requestBody" json:"requestBody"`
	Consumes []string `yaml:"consumes" json:"consumes"`
}

type specFile struct {
	OpenAPI string `yaml:"openapi" json:"openapi"`
	Swagger string `yaml:"swagger" json:"swagger"`
	Info    struct {
		Title   string `yaml:"title" json:"title"`
		Version string `yaml:"version" json:"version"`
	} `yaml:"info" json:"info"`
	BasePath string `yaml:"basePath" json:"basePath"`
	Servers  []struct {
		URL string `yaml:"url" json:"url"`
	} `yaml:"servers" json:"servers"`
	Paths      map[string]map[string]specOperation `yaml:"paths" json:"paths"`
	Components struct {
		Schemas map[string]map[string]any `yaml:"schemas" json:"schemas"`
	} `yaml:"components" json:"components"`
	Definitions map[string]map[string]any `yaml:"definitions" json:"definitions"`
}

// ParseSpec reads an OpenAPI 3 or Swagger 2 document, in JSON or YAML, and
// returns its endpoints. YAML is a superset of JSON, so one unmarshal reads
// both. A document with no paths, or one that is not a document at all (an SPA
// answering every path with its HTML shell is the common case), is an error
// rather than an empty success: "no spec here" and "a spec with nothing in it"
// are different facts.
func ParseSpec(raw []byte, specURL string) (SpecDoc, error) {
	var f specFile
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return SpecDoc{}, fmt.Errorf("not an OpenAPI or Swagger document: %v", err)
	}
	if f.OpenAPI == "" && f.Swagger == "" {
		return SpecDoc{}, fmt.Errorf("no openapi or swagger version field, so this is not a spec")
	}
	if len(f.Paths) == 0 {
		return SpecDoc{}, fmt.Errorf("the document names no paths")
	}
	base := f.BasePath
	if base == "" && len(f.Servers) > 0 {
		if u, err := url.Parse(f.Servers[0].URL); err == nil {
			base = strings.TrimSuffix(u.Path, "/")
		}
	}
	doc := SpecDoc{URL: specURL, Title: f.Info.Title, Version: f.Info.Version, BasePath: base}
	for path, ops := range f.Paths {
		methods := make([]string, 0, len(ops))
		for m := range ops {
			methods = append(methods, m)
		}
		sort.Strings(methods)
		for _, m := range methods {
			op := ops[m]
			method := strings.ToUpper(m)
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE":
			default:
				continue
			}
			ep := SpecEndpoint{Method: method, Path: base + path}
			for _, p := range op.Parameters {
				if strings.EqualFold(p.In, "query") && p.Name != "" {
					ep.Query = append(ep.Query, p.Name)
				}
			}
			if op.RequestBody != nil {
				for _, media := range op.RequestBody.Content {
					props := specProperties(media.Schema, f)
					ep.Body = append(ep.Body, props...)
				}
			} else if len(op.Consumes) > 0 {
				// Swagger 2 names a body parameter instead of a request body.
				for _, p := range op.Parameters {
					if strings.EqualFold(p.In, "body") {
						ep.Body = append(ep.Body, p.Name)
					}
				}
			}
			doc.BodyParams += len(ep.Body)
			doc.Endpoints = append(doc.Endpoints, ep)
			if len(doc.Endpoints) >= MaxSpecEndpoints {
				return doc, nil
			}
		}
	}
	sort.Slice(doc.Endpoints, func(i, j int) bool {
		if doc.Endpoints[i].Path != doc.Endpoints[j].Path {
			return doc.Endpoints[i].Path < doc.Endpoints[j].Path
		}
		return doc.Endpoints[i].Method < doc.Endpoints[j].Method
	})
	return doc, nil
}

// specProperties lists the top-level property names of a schema, following a
// local $ref one level, which is what a real document uses most of the time.
func specProperties(schema map[string]any, f specFile) []string {
	if ref, ok := schema["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/components/schemas/")
		name = strings.TrimPrefix(name, "#/definitions/")
		switch {
		case f.Components.Schemas[name] != nil:
			schema = f.Components.Schemas[name]
		case f.Definitions[name] != nil:
			schema = f.Definitions[name]
		default:
			return nil
		}
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return nil
	}
	names := make([]string, 0, len(props))
	for n := range props {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// FetchSpec tries the candidate paths on the target's own origin and returns the
// first document that parses. Every attempt goes through the scope check and is
// recorded, because a spec is a set of URLs a person did not type, and a URL a
// tool was told about is still a URL the scope has to allow.
func FetchSpec(ctx context.Context, get HTTPGet, root string, allow func(string) error,
	record func(method, rawURL string, status, bytes int, millis int64, err error)) (SpecDoc, error) {
	base, err := url.Parse(root)
	if err != nil {
		return SpecDoc{}, err
	}
	var tried []string
	for _, path := range SpecCandidates {
		cand := base.Scheme + "://" + base.Host + path
		if allow != nil {
			if err := allow(cand); err != nil {
				tried = append(tried, path+" (refused: "+err.Error()+")")
				continue
			}
		}
		started := time.Now()
		res, gerr := get.Get(ctx, cand)
		millis := time.Since(started).Milliseconds()
		status, size := 0, 0
		if gerr == nil {
			status, size = res.Status, res.Length
		}
		if record != nil {
			record("GET", cand, status, size, millis, gerr)
		}
		if gerr != nil || res.Status < 200 || res.Status >= 300 {
			tried = append(tried, fmt.Sprintf("%s (%d)", path, status))
			continue
		}
		body := []byte(res.Body)
		// An SPA answers every path with its HTML shell and a 200, so the body
		// has to look like a document before it is treated as one.
		trimmed := strings.TrimLeft(res.Body, " \t\r\n")
		if strings.HasPrefix(trimmed, "<") {
			tried = append(tried, path+" (HTML, not a document)")
			continue
		}
		doc, perr := ParseSpec(body, cand)
		if perr != nil {
			tried = append(tried, path+" ("+perr.Error()+")")
			continue
		}
		return doc, nil
	}
	return SpecDoc{}, fmt.Errorf("no OpenAPI or Swagger document at the usual paths: %s", strings.Join(tried, ", "))
}

// SpecPageURL is the URL a discovered endpoint is tested at: the path with each
// query parameter present, so the page carries the inputs the document named.
func SpecPageURL(origin, endpointPath string, query []string) string {
	if len(query) == 0 {
		return origin + endpointPath
	}
	parts := make([]string, 0, len(query))
	for _, q := range query {
		parts = append(parts, url.QueryEscape(q)+"=1")
	}
	return origin + endpointPath + "?" + strings.Join(parts, "&")
}
