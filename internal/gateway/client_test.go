package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// sse writes the chunks as a server-sent event stream and closes it.
func sse(w http.ResponseWriter, chunks ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	for _, c := range chunks {
		fmt.Fprintf(w, "data: %s\n\n", c)
		if fl != nil {
			fl.Flush()
		}
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
	if fl != nil {
		fl.Flush()
	}
}

func newTestClient(url string) *Client {
	c := NewClient(url+"/v1", "test-key")
	c.Attempts = 3
	c.Timeout = 5 * time.Second
	return c
}

func TestChatStreamParsesContentToolCallsAndUsage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("auth header = %q", got)
		}
		sse(w,
			`{"model":"m1","choices":[{"delta":{"content":"Hel"}}]}`,
			`{"model":"m1","choices":[{"delta":{"content":"lo"}}]}`,
			`{"model":"m1","choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read_file","arguments":"{\"path\":"}}]}}]}`,
			`{"model":"m1","choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"a.go\"}"}}]}}]}`,
			`{"model":"m1","choices":[{"delta":{},"finish_reason":"tool_calls"}]}`,
			`{"model":"m1","choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}`,
		)
	}))
	defer srv.Close()

	var content strings.Builder
	var deltas []ToolCallDelta
	var model string
	usage, err := newTestClient(srv.URL).ChatStream(context.Background(), ChatRequest{
		Messages: []Message{{Role: "user", Content: "hi"}},
	}, func(ev StreamEvent) error {
		content.WriteString(ev.Content)
		deltas = append(deltas, ev.ToolCalls...)
		if ev.Model != "" {
			model = ev.Model
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ChatStream: %v", err)
	}
	if content.String() != "Hello" {
		t.Errorf("content = %q, want %q", content.String(), "Hello")
	}
	if model != "m1" {
		t.Errorf("model = %q", model)
	}
	if len(deltas) != 2 {
		t.Fatalf("tool deltas = %d, want 2", len(deltas))
	}
	var args strings.Builder
	for _, d := range deltas {
		args.WriteString(d.Arguments)
	}
	if args.String() != `{"path":"a.go"}` {
		t.Errorf("assembled arguments = %q", args.String())
	}
	if usage.TotalTokens != 18 || usage.PromptTokens != 11 {
		t.Errorf("usage = %+v", usage)
	}
}

func TestChatStreamRetriesTransientFailures(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n < 3 {
			http.Error(w, `{"error":{"message":"upstream unavailable"}}`, http.StatusBadGateway)
			return
		}
		sse(w, `{"model":"m1","choices":[{"delta":{"content":"ok"}}]}`)
	}))
	defer srv.Close()

	var got strings.Builder
	_, err := newTestClient(srv.URL).ChatStream(context.Background(), ChatRequest{}, func(ev StreamEvent) error {
		got.WriteString(ev.Content)
		return nil
	})
	if err != nil {
		t.Fatalf("ChatStream: %v", err)
	}
	if got.String() != "ok" {
		t.Errorf("content = %q", got.String())
	}
	if n := atomic.LoadInt32(&calls); n != 3 {
		t.Errorf("attempts = %d, want 3", n)
	}
}

func TestChatStreamDoesNotRetryAnAuthError(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, `{"error":{"message":"invalid api key"}}`, http.StatusUnauthorized)
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).ChatStream(context.Background(), ChatRequest{}, nil)
	if err == nil {
		t.Fatal("want an error")
	}
	if !IsAuth(err) {
		t.Errorf("IsAuth(%v) = false", err)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("attempts = %d, want 1", n)
	}
}

func TestChatStreamTimesOutAStalledAttempt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		sse(w, `{"model":"m1","choices":[{"delta":{"content":"late"}}]}`)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL)
	c.Attempts = 1
	c.Timeout = 80 * time.Millisecond
	start := time.Now()
	_, err := c.ChatStream(context.Background(), ChatRequest{}, nil)
	if err == nil {
		t.Fatal("want a timeout error")
	}
	if d := time.Since(start); d > 900*time.Millisecond {
		t.Errorf("took %v; the per-attempt timeout did not fire", d)
	}
	if !retryable(err) {
		t.Errorf("a stalled attempt should be retryable, got %v", err)
	}
}

func TestContextLengthIsNotTreatedAsQuota(t *testing.T) {
	body := `{"error":{"message":"This model's maximum context length is 8192 tokens, however you requested 9000 tokens","type":"invalid_request_error"}}`
	err := newAPIError(http.StatusBadRequest, body, http.Header{})
	if !IsContextLength(err) {
		t.Fatal("IsContextLength = false for a context overflow")
	}
	if IsQuota(err) {
		t.Error("a context overflow must not be parked as a quota wall")
	}
	if retryable(err) {
		t.Error("a context overflow must not be retried as-is")
	}
}

func TestQuotaStillDetected(t *testing.T) {
	err := newAPIError(http.StatusTooManyRequests, `{"error":{"message":"rate limit exceeded"}}`, http.Header{})
	if !IsQuota(err) {
		t.Fatal("IsQuota = false for a 429")
	}
	if IsContextLength(err) {
		t.Fatal("a 429 must not be read as a context overflow")
	}
}

func TestBackoffHonoursRetryAfter(t *testing.T) {
	e := newAPIError(http.StatusTooManyRequests, `{"error":{"message":"slow down"}}`, http.Header{"Retry-After": []string{"3"}})
	if d := backoffFor(0, e); d != 3*time.Second {
		t.Errorf("backoff = %v, want 3s", d)
	}
	var raw error = fmt.Errorf("connection reset by peer")
	if d := backoffFor(1, raw); d < 800*time.Millisecond || d > 2*time.Second {
		t.Errorf("exponential backoff = %v", d)
	}
}

func TestRequestCarriesToolsAndMessages(t *testing.T) {
	var seen ChatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&seen); err != nil {
			t.Errorf("decode: %v", err)
		}
		sse(w, `{"model":"m1","choices":[{"delta":{"content":"ok"}}]}`)
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).ChatStream(context.Background(), ChatRequest{
		Model:    "m1",
		Messages: []Message{{Role: "user", Content: "read a.go"}},
		Tools: []ToolDef{{Type: "function", Function: FunctionDef{
			Name: "read_file", Description: "read", Parameters: map[string]any{"type": "object"},
		}}},
	}, nil)
	if err != nil {
		t.Fatalf("ChatStream: %v", err)
	}
	if !seen.Stream {
		t.Error("stream flag not set")
	}
	if len(seen.Tools) != 1 || seen.Tools[0].Function.Name != "read_file" {
		t.Errorf("tools = %+v", seen.Tools)
	}
	if len(seen.Messages) != 1 || seen.Messages[0].Content != "read a.go" {
		t.Errorf("messages = %+v", seen.Messages)
	}
}

func TestModelsParsesOpenRouterStylePricing(t *testing.T) {
	body := `{"data":[{"id":"a:free","pricing":{"prompt":"0","completion":"0"}},{"id":"b","pricing":{"prompt":"0.000001","completion":0.000002}}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL)
	ids, err := c.Models(context.Background())
	if err != nil {
		t.Fatalf("Models: %v", err)
	}
	if len(ids) != 2 || ids[0] != "a:free" || ids[1] != "b" {
		t.Errorf("ids = %v", ids)
	}
	free, total, err := c.FreeModels(context.Background())
	if err != nil {
		t.Fatalf("FreeModels: %v", err)
	}
	if free != 1 || total != 2 {
		t.Errorf("free=%d total=%d, want 1 and 2", free, total)
	}
}

func TestCheckRejectsABadKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":{"message":"User not found.","code":401}}`)
	}))
	defer srv.Close()

	err := newTestClient(srv.URL).Check(context.Background(), "some/model")
	if err == nil {
		t.Fatal("Check accepted a 401")
	}
	if !IsAuth(err) {
		t.Errorf("IsAuth = false for %v", err)
	}
}

func TestCheckPassesOnARealCompletion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ChatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.MaxTokens != 1 || req.Stream {
			t.Errorf("check request = %+v", req)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"p"}}]}`)
	}))
	defer srv.Close()

	if err := newTestClient(srv.URL).Check(context.Background(), "some/model"); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if err := newTestClient(srv.URL).Check(context.Background(), "auto"); err != nil {
		t.Fatalf("Check with auto should be a no-op: %v", err)
	}
}
