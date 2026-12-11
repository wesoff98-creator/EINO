package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

// Strict providers (Groq) validate our tool schemas before running a model and
// reject shapes a lenient provider accepts. These are the shapes that broke a
// real run, so they are pinned here.
func TestToolSchemasAreValidJSONSchema(t *testing.T) {
	for _, d := range New().Defs() {
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatalf("%s: does not marshal: %v", d.Function.Name, err)
		}
		if s := string(raw); strings.Contains(s, `"required":null`) {
			t.Errorf("%s: sends \"required\":null; omit it when nothing is required", d.Function.Name)
		}
		var params map[string]any
		b, _ := json.Marshal(d.Function.Parameters)
		if err := json.Unmarshal(b, &params); err != nil {
			t.Fatalf("%s: parameters is not an object: %v", d.Function.Name, err)
		}
		if params["type"] != "object" {
			t.Errorf("%s: parameters type is %v, want object", d.Function.Name, params["type"])
		}
		if _, ok := params["properties"].(map[string]any); !ok {
			t.Errorf("%s: parameters has no properties object", d.Function.Name)
		}
		if req, ok := params["required"]; ok {
			if _, ok := req.([]any); !ok {
				t.Errorf("%s: required is %T, want an array", d.Function.Name, req)
			}
		}
	}
}
