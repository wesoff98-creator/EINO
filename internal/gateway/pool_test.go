package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/wesoff98-creator/eino/internal/config"
)

// A provider saved with model "auto" used to send the literal word "auto" as
// the model id, which a real provider rejects. Once the probe has seen what the
// provider serves, the reference resolves to a real id instead.
func TestAutoModelResolvesToTheModelTheProbeFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"id": "openai/gpt-oss-120b", "object": "model"}},
			})
		default:
			json.NewEncoder(w).Encode(map[string]any{
				"id": "x", "object": "chat.completion",
				"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": "ok"}, "finish_reason": "stop"}},
				"usage":   map[string]any{"total_tokens": 2},
			})
		}
	}))
	defer srv.Close()

	cfg := &config.Config{
		Providers: []config.Provider{{Name: "p", BaseURL: srv.URL + "/v1", Model: "auto"}},
		Routes:    map[string][]string{},
	}
	pool := NewPool(cfg)
	pool.ProbeAll(context.Background())

	_, model, provider, err := pool.Ref("p/auto")
	if err != nil {
		t.Fatalf("Ref: %v", err)
	}
	if provider != "p" {
		t.Errorf("provider is %q, want p", provider)
	}
	if model != "openai/gpt-oss-120b" {
		t.Errorf("model is %q, want the id the probe found, never \"auto\"", model)
	}
}
