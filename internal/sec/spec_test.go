package sec

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const specJSON = `{
  "openapi": "3.0.0",
  "info": {"title": "Atlas", "version": "1.0"},
  "servers": [{"url": "http://127.0.0.1:8097/api"}],
  "paths": {
    "/fetch": {"get": {"parameters": [{"name": "url", "in": "query"}]}},
    "/comments": {"post": {"requestBody": {"content": {"application/json": {"schema": {
        "type": "object", "properties": {"comment": {"type": "string"}, "author": {"type": "string"}}}}}}}},
    "/profile": {"get": {"parameters": [{"name": "role", "in": "query"}]}}
  }
}`

const specYAML = `openapi: 3.0.1
info:
  title: Atlas YAML
  version: "2.0"
paths:
  /timing:
    get:
      parameters:
        - name: id
          in: query
  /upload:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                file: {type: string}
`

func TestASpecNamesItsEndpointsAndParameters(t *testing.T) {
	doc, err := ParseSpec([]byte(specJSON), "http://127.0.0.1:8097/openapi.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if doc.Title != "Atlas" || doc.BasePath != "/api" {
		t.Fatalf("title %q base %q", doc.Title, doc.BasePath)
	}
	if len(doc.Endpoints) != 3 {
		t.Fatalf("endpoints = %d, want 3: %+v", len(doc.Endpoints), doc.Endpoints)
	}
	byPath := map[string]SpecEndpoint{}
	for _, ep := range doc.Endpoints {
		byPath[ep.Path] = ep
	}
	if got := byPath["/api/fetch"]; got.Method != "GET" || len(got.Query) != 1 || got.Query[0] != "url" {
		t.Fatalf("fetch endpoint = %+v", got)
	}
	if got := byPath["/api/comments"]; len(got.Body) != 2 {
		t.Fatalf("the body properties must come from the schema, got %+v", got.Body)
	}
	if doc.BodyParams != 2 {
		t.Fatalf("body parameters = %d, want 2", doc.BodyParams)
	}
}

func TestAYAMLSpecIsReadToo(t *testing.T) {
	doc, err := ParseSpec([]byte(specYAML), "http://h/openapi.yaml")
	if err != nil {
		t.Fatalf("parse yaml: %v", err)
	}
	if len(doc.Endpoints) != 2 || doc.BodyParams != 1 {
		t.Fatalf("endpoints %+v body %d", doc.Endpoints, doc.BodyParams)
	}
}

func TestAnSPAShellIsNotASpec(t *testing.T) {
	// Juice Shop answers every path with its HTML shell and a 200. Treating that
	// as a spec would invent endpoints that do not exist.
	if _, err := ParseSpec([]byte("<!DOCTYPE html><html><body>app</body></html>"), "http://h/openapi.json"); err == nil {
		t.Fatal("an HTML page must not parse as a spec")
	}
}

func TestFetchSpecFindsTheDocumentAndCountsTheRequest(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// The SPA behaviour: 200 and HTML for everything it does not know.
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!DOCTYPE html><html><body>shell</body></html>")
	})
	mux.HandleFunc("/api-docs/swagger.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, specJSON)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var requests []string
	doc, err := FetchSpec(context.Background(), HTTPGet{Timeout: 5e9, AllowPrivate: true}, srv.URL,
		func(string) error { return nil },
		func(method, u string, status, bytes int, millis int64, err error) {
			requests = append(requests, fmt.Sprintf("%s %s %d", method, u, status))
		})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if doc.URL != srv.URL+"/api-docs/swagger.json" {
		t.Fatalf("found at %s", doc.URL)
	}
	if len(doc.Endpoints) != 3 {
		t.Fatalf("endpoints = %d", len(doc.Endpoints))
	}
	if len(requests) == 0 {
		t.Fatal("every attempt must be recorded as a request")
	}
	if !strings.Contains(requests[len(requests)-1], "/api-docs/swagger.json 200") {
		t.Fatalf("the winning request must be in the log, got %v", requests)
	}
}

func TestFetchSpecRefusesAPathTheScopeDoesNotAllow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("no request may reach %s: the scope refused it", r.URL.Path)
	}))
	defer srv.Close()
	_, err := FetchSpec(context.Background(), HTTPGet{Timeout: 5e9, AllowPrivate: true}, srv.URL,
		func(string) error { return fmt.Errorf("not in scope") },
		func(method, u string, status, bytes int, millis int64, err error) {})
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a refused candidate must be reported, got %v", err)
	}
}

func TestSpecPageURLCarriesTheNamedParameters(t *testing.T) {
	got := SpecPageURL("http://h:1", "/api/fetch", []string{"url", "id"})
	if got != "http://h:1/api/fetch?url=1&id=1" {
		t.Fatalf("url = %s", got)
	}
}

func TestOnlyAClassThatWritesABodyRunsOnABodyParameter(t *testing.T) {
	// A body field can only be tested by a class that sends a body. A GET-only
	// class pointed at one would put the field name in a query string the
	// endpoint does not read, and the run would look like a test that found
	// nothing, which is the worst of both.
	writes := map[string]bool{
		ProofStoredXSS: true, ProofMassAssign: true, ProofCMDI: true, ProofXXE: true,
		ProofEcho: false, ProofSSTI: false, ProofDifferential: false, ProofRedirect: false,
		ProofSSRF: false, ProofTime: false, ProofOOB: false, ProofCORS: false,
	}
	for class, want := range writes {
		if got := WritesBody(class); got != want {
			t.Fatalf("WritesBody(%s) = %v, want %v", class, got, want)
		}
	}
}

func TestAPostEndpointWithBodyFieldsBecomesAPageWithBodyParams(t *testing.T) {
	doc, err := ParseSpec([]byte(specJSON), "http://h/openapi.json")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var found bool
	for _, ep := range doc.Endpoints {
		if ep.Path == "/api/comments" {
			found = true
			if ep.Method != "POST" || len(ep.Body) != 2 {
				t.Fatalf("the POST endpoint must carry its body fields: %+v", ep)
			}
		}
	}
	if !found {
		t.Fatal("the document's POST endpoint is missing")
	}
}
