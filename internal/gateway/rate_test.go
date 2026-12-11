package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A gateway that reports its budget in response headers is the only budget
// signal some providers give (Groq among them). If those headers never land in
// Rate(), the provider screen has nothing to show for them.
func TestRateHeadersFromAStreamingResponseAreKept(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Limit-Tokens", "200000")
		w.Header().Set("X-RateLimit-Remaining-Tokens", "184000")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n"))
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "")
	resp, err := c.post(context.Background(), "/chat/completions", map[string]any{"model": "m"}, true)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	resp.Body.Close()

	rate := c.Rate()
	if rate.LimitTokens != 200000 || rate.RemainingTokens != 184000 {
		t.Fatalf("rate headers were dropped: %+v", rate)
	}
}
