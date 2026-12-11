// Package gateway talks to OpenAI-compatible endpoints: streaming chat
// completions, model listing, and quota probing.
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Message is one turn in an OpenAI chat conversation.
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	Name       string     `json:"name,omitempty"`
}

// ToolCall is a model request to run a tool.
type ToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function FunctionCall `json:"function"`
}

// FunctionCall carries the tool name and its JSON arguments.
type FunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ToolDef describes a tool to the model.
type ToolDef struct {
	Type     string      `json:"type"`
	Function FunctionDef `json:"function"`
}

// FunctionDef is the schema half of a tool definition.
type FunctionDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// ChatRequest is the request body for /chat/completions.
type ChatRequest struct {
	Model    string    `json:"model"`
	Messages []Message `json:"messages"`
	Tools    []ToolDef `json:"tools,omitempty"`
	// ToolChoice is "auto" when empty (the model decides), or "required" when
	// the turn has no legal prose answer. It is only set by the weak-model
	// layer, for the turn where a proof is owed: asking a 0.5B in the prompt to
	// call a tool is a suggestion, and this is the parameter that makes it a
	// requirement.
	ToolChoice  string  `json:"tool_choice,omitempty"`
	Temperature float64 `json:"temperature"`
	Stream      bool    `json:"stream"`
	MaxTokens   int     `json:"max_tokens,omitempty"`
	StreamOpts  *struct {
		IncludeUsage bool `json:"include_usage"`
	} `json:"stream_options,omitempty"`
}

// Usage is token accounting as the gateway reports it.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// ToolCallDelta is one partial tool call inside a stream.
type ToolCallDelta struct {
	Index     int
	ID        string
	Name      string
	Arguments string
}

// StreamEvent is a single decoded chunk.
type StreamEvent struct {
	Content   string
	Reasoning string
	ToolCalls []ToolCallDelta
	Finish    string
	Usage     *Usage
	Model     string
}

// RateInfo is what the gateway last said about the current window.
type RateInfo struct {
	RemainingTokens int
	LimitTokens     int
	Reset           time.Duration
	Seen            time.Time
}

// Quota is one row of a gateway's quota report.
type Quota struct {
	Model      string  `json:"model"`
	Limit      int     `json:"limit_tokens"`
	Used       int     `json:"used_tokens"`
	Window     string  `json:"window"`
	ResetInSec int     `json:"resets_in_seconds"`
	UsedPct    float64 `json:"-"`
}

// Client is one provider endpoint.
type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
	// Attempts is how many times one completion is tried before giving up.
	Attempts int
	// Timeout bounds a single attempt, not the whole retry sequence.
	Timeout time.Duration

	mu   sync.Mutex
	rate RateInfo
}

// NewClient builds a client for an endpoint.
func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		APIKey:   apiKey,
		HTTP:     &http.Client{Timeout: 0},
		Attempts: 3,
		Timeout:  150 * time.Second,
	}
}

// Rate returns the last observed rate-limit information.
func (c *Client) Rate() RateInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rate
}

// APIError is a non-2xx response.
type APIError struct {
	Status        int
	Body          string
	Msg           string
	Quota         bool
	Auth          bool
	ContextLength bool
	RetryAfter    time.Duration
	Model         string
}

func (e *APIError) Error() string {
	msg := strings.TrimSpace(e.Msg)
	if msg == "" {
		msg = strings.TrimSpace(e.Body)
	}
	if len(msg) > 220 {
		msg = msg[:220] + "…"
	}
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("%d %s", e.Status, msg)
}

// unknownToolWords are how providers say the model asked for a tool that was
// not offered. Groq reports this as a 200 whose body carries the error, so it
// must be recognised by text rather than status.
var unknownToolWords = []string{
	"which was not in request.tools",
	"no such tool",
	"tool_not_found",
	"unknown tool",
	"tool does not exist",
}

// IsUnknownTool reports whether the model called a tool that was never offered.
func IsUnknownTool(err error) bool {
	if err == nil {
		return false
	}
	texts := []string{strings.ToLower(err.Error())}
	var ae *APIError
	if errors.As(err, &ae) {
		texts = append(texts, strings.ToLower(ae.Body+" "+ae.Msg))
	}
	for _, s := range texts {
		for _, w := range unknownToolWords {
			if strings.Contains(s, w) {
				return true
			}
		}
	}
	return false
}

// badArgsWords are how providers say the model's tool call did not match the
// tool's schema. Groq validates arguments server-side and rejects the call
// before the tool ever runs, again as a 200 carrying an error.
var badArgsWords = []string{
	"did not match schema",
	"missing properties",
	"invalid arguments",
	"arguments is not valid",
	"tool call validation failed",
	"failed to parse tool call arguments",
	"invalid tool call arguments",
	"could not parse tool call",
}

// IsBadToolArgs reports whether the model produced a tool call whose arguments
// the provider refused to validate.
func IsBadToolArgs(err error) bool {
	if err == nil || IsUnknownTool(err) {
		return false
	}
	texts := []string{strings.ToLower(err.Error())}
	var ae *APIError
	if errors.As(err, &ae) {
		texts = append(texts, strings.ToLower(ae.Body+" "+ae.Msg))
	}
	for _, s := range texts {
		for _, w := range badArgsWords {
			if strings.Contains(s, w) {
				return true
			}
		}
	}
	return false
}

// UnknownToolName pulls the tool name out of an unknown-tool error, so the
// correction can name it back to the model.
func UnknownToolName(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	for _, pat := range []string{"tool '", `tool "`} {
		if i := strings.Index(s, pat); i >= 0 {
			rest := s[i+len(pat):]
			if j := strings.IndexAny(rest, "'\""); j > 0 {
				return rest[:j]
			}
		}
	}
	return ""
}

var quotaWords = []string{
	"insufficient_quota", "quota", "rate limit", "rate_limit", "ratelimit",
	"too many requests", "exceeded", "credits", "capacity", "limit reached",
}

func newAPIError(status int, body string, hdr http.Header) *APIError {
	e := &APIError{Status: status, Body: body}
	var je struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		} `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal([]byte(body), &je) == nil {
		if je.Error.Message != "" {
			e.Msg = je.Error.Message
		} else if je.Message != "" {
			e.Msg = je.Message
		}
	}
	low := strings.ToLower(body)
	for _, w := range quotaWords {
		if strings.Contains(low, w) {
			e.Quota = true
			break
		}
	}
	if status == http.StatusTooManyRequests || status == http.StatusPaymentRequired {
		e.Quota = true
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		e.Auth = true
	}
	if contextLength(low) {
		// A context overflow is not a quota wall: the fix is to trim the
		// conversation, not to park the model.
		e.ContextLength = true
		e.Quota = false
	}
	if ra := hdr.Get("Retry-After"); ra != "" {
		if n, err := strconv.Atoi(ra); err == nil {
			e.RetryAfter = time.Duration(n) * time.Second
		}
	}
	return e
}

// IsQuota reports whether err means "this model is out of budget right now".
func IsQuota(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Quota
	}
	return false
}

// IsContextLength reports whether err means the conversation did not fit.
func IsContextLength(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.ContextLength
	}
	if err == nil {
		return false
	}
	return contextLength(strings.ToLower(err.Error()))
}

// contextLength matches the ways providers say "too many tokens".
func contextLength(low string) bool {
	for _, w := range []string{
		"context length", "context_length_exceeded", "maximum context",
		"context window", "too many tokens", "prompt is too long",
		"reduce the length", "context limit",
	} {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// IsAuth reports whether err means the key is missing or wrong.
func IsAuth(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Auth
	}
	return false
}

func (c *Client) post(ctx context.Context, path string, body any, stream bool) (*http.Response, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	c.noteRate(resp.Header)
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
		return nil, newAPIError(resp.StatusCode, string(b), resp.Header)
	}
	return resp, nil
}

func (c *Client) noteRate(h http.Header) {
	get := func(k string) (int, bool) {
		v := h.Get(k)
		if v == "" {
			return 0, false
		}
		n, err := strconv.Atoi(v)
		return n, err == nil
	}
	rem, okRem := get("X-RateLimit-Remaining-Tokens")
	if !okRem {
		rem, okRem = get("X-RateLimit-Remaining")
	}
	lim, okLim := get("X-RateLimit-Limit-Tokens")
	if !okLim {
		lim, okLim = get("X-RateLimit-Limit")
	}
	if !okRem && !okLim {
		return
	}
	var reset time.Duration
	if s, ok := get("X-RateLimit-Reset"); ok {
		reset = time.Until(time.Unix(int64(s), 0))
	}
	c.mu.Lock()
	c.rate = RateInfo{RemainingTokens: rem, LimitTokens: lim, Reset: reset, Seen: time.Now()}
	c.mu.Unlock()
}

type chunkResp struct {
	Model   string `json:"model"`
	Choices []struct {
		Delta struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
			ToolCalls        []struct {
				Index    int    `json:"index"`
				ID       string `json:"id"`
				Type     string `json:"type"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage *Usage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error"`
}

// chatStreamOnce runs one attempt. It reports whether any event reached fn,
// because a retry is only safe when the caller has not been shown anything yet.
func (c *Client) chatStreamOnce(ctx context.Context, req ChatRequest, fn func(StreamEvent) error) (Usage, bool, error) {
	req.Stream = true
	req.StreamOpts = &struct {
		IncludeUsage bool `json:"include_usage"`
	}{IncludeUsage: true}
	// The watchdog is on the body, not on the whole turn: a stream that keeps
	// sending is never cut, and one that goes quiet is cut at the window and
	// reported as a stall rather than as an empty answer.
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	watch := newStallWatch(StallWindow, scancel)
	defer watch.stop()
	resp, err := c.post(sctx, "/chat/completions", req, true)
	if err != nil {
		// A server that accepts the connection and then sends no headers never
		// reaches the body, so the watchdog fires here rather than in the scan
		// loop. It is still a stall, and saying so is the difference between
		// "the model was silent" and "the page was never tested".
		if serr := watch.err(); serr != nil {
			return Usage{}, false, serr
		}
		return Usage{}, false, err
	}
	defer resp.Body.Close()
	resp.Body = &watchedBody{ReadCloser: resp.Body, w: watch}

	var usage Usage
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	saw := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			break
		}
		var ch chunkResp
		if err := json.Unmarshal([]byte(data), &ch); err != nil {
			continue
		}
		if ch.Error != nil {
			return usage, saw, &APIError{Status: 200, Body: ch.Error.Message, Quota: looksQuota(ch.Error.Message + " " + ch.Error.Type)}
		}
		if ch.Usage != nil {
			usage = *ch.Usage
		}
		for _, choice := range ch.Choices {
			ev := StreamEvent{Model: ch.Model, Finish: choice.FinishReason}
			if choice.Delta.Content != "" || choice.Message.Content != "" {
				ev.Content = choice.Delta.Content
				if ev.Content == "" {
					ev.Content = choice.Message.Content
				}
			}
			ev.Reasoning = choice.Delta.ReasoningContent
			for _, tc := range choice.Delta.ToolCalls {
				ev.ToolCalls = append(ev.ToolCalls, ToolCallDelta{
					Index: tc.Index, ID: tc.ID, Name: tc.Function.Name, Arguments: tc.Function.Arguments,
				})
			}
			if ev.Content != "" || ev.Reasoning != "" || len(ev.ToolCalls) > 0 || ev.Finish != "" {
				saw = true
				if fn != nil {
					if err := fn(ev); err != nil {
						return usage, saw, err
					}
				}
			}
		}
	}
	if ctx.Err() != nil {
		// A cancel mid-stream must not look like a finished answer.
		return usage, saw, ctx.Err()
	}
	if serr := watch.err(); serr != nil {
		return usage, saw, serr
	}
	if err := sc.Err(); err != nil {
		return usage, saw, err
	}
	if !saw {
		return usage, saw, errors.New("gateway returned an empty stream")
	}
	return usage, saw, nil
}

// ChatStream runs one completion and calls fn for every chunk. A nil fn is
// allowed for non-streaming callers.
//
// Transient failures (5xx, 408, 429 that is not a quota wall, connection resets,
// a stalled attempt) are retried with backoff. A retry only happens while the
// caller has seen nothing yet, so text is never duplicated on screen.
func (c *Client) ChatStream(ctx context.Context, req ChatRequest, fn func(StreamEvent) error) (Usage, error) {
	attempts := c.Attempts
	if attempts <= 0 {
		attempts = 3
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		actx := ctx
		var cancel context.CancelFunc
		if c.Timeout > 0 {
			actx, cancel = context.WithTimeout(ctx, c.Timeout)
		}
		usage, emitted, err := c.chatStreamOnce(actx, req, fn)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return usage, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return usage, ctx.Err()
		}
		if emitted || !retryable(err) || i == attempts-1 {
			return usage, err
		}
		wait := backoffFor(i, err)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return usage, ctx.Err()
		}
	}
	return Usage{}, lastErr
}

// retryable reports whether another attempt could plausibly succeed.
func retryable(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		if ae.ContextLength || ae.Auth || ae.Quota {
			// A quota wall will not clear in half a second; the agent switches
			// model instead. An auth error never fixes itself.
			return false
		}
		if ae.Status == http.StatusRequestTimeout || ae.Status == http.StatusTooManyRequests {
			return true
		}
		return ae.Status >= 500
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true // a stalled attempt, not a user cancel
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	// Connection resets and truncated streams arrive as plain errors.
	msg := strings.ToLower(err.Error())
	for _, w := range []string{"connection reset", "broken pipe", "unexpected eof", "eof", "connection refused", "no such host", "tls handshake"} {
		if strings.Contains(msg, w) {
			return true
		}
	}
	return false
}

// IsModelMissing reports that the provider does not know this model id. A chain
// should move past that entry instead of ending the turn: a wrong id in one
// route entry must not cost the task.
func IsModelMissing(err error) bool {
	if err == nil {
		return false
	}
	var ae *APIError
	if errors.As(err, &ae) {
		low := strings.ToLower(ae.Msg + " " + ae.Body)
		if ae.Status == 404 && strings.Contains(low, "model") {
			return true
		}
		if strings.Contains(low, "does not exist or you do not have access") || strings.Contains(low, "model_not_found") {
			return true
		}
	}
	return false
}

// QuotaWait is how long a rate-limited turn should wait before trying the same
// model again. Providers state it with Retry-After, sometimes only in words;
// a minute-based token window usually clears inside one.
func QuotaWait(err error) time.Duration {
	var ae *APIError
	if errors.As(err, &ae) {
		if ae.RetryAfter > 0 {
			if ae.RetryAfter > 40*time.Second {
				return 0
			}
			return ae.RetryAfter
		}
		msg := ae.Msg + " " + ae.Body
		if i := strings.Index(msg, "try again in"); i >= 0 {
			rest := strings.TrimSpace(msg[i+len("try again in"):])
			n := 0
			unit := time.Second
			if k := strings.IndexFunc(rest, func(r rune) bool { return r < '0' || r > '9' }); k > 0 {
				n, _ = strconv.Atoi(rest[:k])
				lower := strings.ToLower(rest[k:])
				switch {
				case strings.HasPrefix(lower, "ms"):
					unit = time.Millisecond
				case strings.HasPrefix(lower, "h"):
					// "try again in 2h3m" is a daily window, not a two-second
					// hiccup: read the hours, so the wait is refused rather
					// than spent retrying a model that has nothing left.
					unit = time.Hour
				case strings.HasPrefix(lower, "m"):
					unit = time.Minute
				}
			}
			if n > 0 {
				d := time.Duration(n) * unit
				if d > 40*time.Second {
					return 0
				}
				return d
			}
		}
	}
	return 20 * time.Second
}

// backoffFor is exponential with jitter, honouring Retry-After when the gateway
// sends one. It never waits longer than 30 seconds.
func backoffFor(attempt int, err error) time.Duration {
	var ae *APIError
	if errors.As(err, &ae) && ae.RetryAfter > 0 {
		if ae.RetryAfter > 30*time.Second {
			return 30 * time.Second
		}
		return ae.RetryAfter
	}
	d := 400 * time.Millisecond << attempt
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	jitter := time.Duration(rand.Int63n(int64(d) / 4))
	return d + jitter
}

func looksQuota(s string) bool {
	low := strings.ToLower(s)
	for _, w := range quotaWords {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// flexNumber accepts a JSON number or a numeric string. Providers disagree
// about how they encode prices: OpenRouter sends "0", others send 0.
type flexNumber float64

func (f *flexNumber) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		*f = 0
		return nil // a price is informational; it must never fail the listing
	}
	*f = flexNumber(v)
	return nil
}

// Models lists model ids available at this endpoint.
func (c *Client) Models(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/models", nil)
	if err != nil {
		return nil, err
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, newAPIError(resp.StatusCode, string(b), resp.Header)
	}
	var out struct {
		Data []struct {
			ID    string `json:"id"`
			Free  bool   `json:"free"`
			Price *struct {
				Prompt     flexNumber `json:"prompt"`
				Completion flexNumber `json:"completion"`
			} `json:"pricing"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(out.Data))
	for _, m := range out.Data {
		ids = append(ids, m.ID)
	}
	return ids, nil
}

// FreeModels counts models the gateway marks free, when it says so.
func (c *Client) FreeModels(ctx context.Context) (free int, total int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/models", nil)
	if err != nil {
		return 0, 0, err
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return 0, 0, newAPIError(resp.StatusCode, string(b), resp.Header)
	}
	var out struct {
		Data []struct {
			ID      string `json:"id"`
			Free    bool   `json:"free"`
			Pricing *struct {
				Prompt     flexNumber `json:"prompt"`
				Completion flexNumber `json:"completion"`
			} `json:"pricing"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, 0, err
	}
	for _, m := range out.Data {
		total++
		if m.Free {
			free++
			continue
		}
		if m.Pricing != nil && m.Pricing.Prompt == 0 && m.Pricing.Completion == 0 {
			free++
		}
	}
	return free, total, nil
}

// Quotas reads /quota when a gateway exposes it. A 404 is not an error: it
// means the gateway simply does not report quota.
func (c *Client) Quotas(ctx context.Context) ([]Quota, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/quota", nil)
	if err != nil {
		return nil, err
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, newAPIError(resp.StatusCode, string(b), resp.Header)
	}
	var out struct {
		Quotas []Quota `json:"quotas"`
		Data   []Quota `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	q := out.Quotas
	if len(q) == 0 {
		q = out.Data
	}
	for i := range q {
		if q[i].Limit > 0 {
			q[i].UsedPct = float64(q[i].Used) / float64(q[i].Limit)
		}
	}
	return q, nil
}

// Ping does the cheapest possible round trip: list models.
func (c *Client) Ping(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	_, err := c.Models(ctx)
	return time.Since(start), err
}

// Check proves the key and the model actually work. Listing models is not
// enough: OpenRouter serves /models to anyone, so a revoked key still looks
// healthy there. This sends one real completion with a one-token budget.
func (c *Client) Check(ctx context.Context, model string) error {
	if model == "" || model == "auto" {
		return nil
	}
	body := ChatRequest{
		Model:     model,
		Messages:  []Message{{Role: "user", Content: "ping"}},
		MaxTokens: 1,
	}
	actx := ctx
	var cancel context.CancelFunc
	if c.Timeout > 0 {
		actx, cancel = context.WithTimeout(ctx, c.Timeout)
	}
	if cancel != nil {
		defer cancel()
	}
	resp, err := c.post(actx, "/chat/completions", body, false)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return nil
}

// NewAPIErrorForTest builds the same error the client would build from a
// response, so callers and tests classify failures the same way.
func NewAPIErrorForTest(status int, body string) error {
	return newAPIError(status, body, http.Header{})
}

// ShortReason is a one-line version of a provider error, for quoting back to a
// model or a person without the status code and without newlines.
func ShortReason(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	if i := strings.IndexByte(s, ' '); i > 0 && i < 4 {
		if _, e := strconv.Atoi(s[:i]); e == nil {
			s = s[i+1:]
		}
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
