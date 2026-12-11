// Package mockgw is a local OpenAI-compatible gateway used by `eino demo`.
// It exists so the agent loop, the fallback path and the UI can be exercised
// end to end with no accounts and no network. It is not a model.
package mockgw

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Config configures one fake gateway.
type Config struct {
	Kind      string // omniroute | freellmapi
	Name      string
	FailAfter int // return 429 once this many assistant turns exist (0 = never)
	// ThinkDelay pauses before the first streamed token. It exists so the
	// thinking heat ramp can be exercised without a slow real provider.
	ThinkDelay time.Duration
	// Script replaces the coding demo with a fixed sequence. "sec" drives the
	// security profile: plan, port scan, web probe, findings, summary. It is a
	// scripted stand-in for a model, so a person can exercise the real gate and
	// the real wrappers with no API key. The security code around it is not
	// simulated.
	Script string
	// Target is the host the security script points at. It must be in the
	// engagement's scope, or every step is refused, which is the point.
	Target string
}

// Server is the fake gateway.
type Server struct {
	cfg Config
}

// New builds a fake gateway.
func New(cfg Config) *Server { return &Server{cfg: cfg} }

type modelInfo struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	OwnedBy string `json:"owned_by"`
	Free    bool   `json:"free"`
}

func (s *Server) models() []modelInfo {
	var ids []string
	if s.cfg.Kind == "omniroute" {
		ids = []string{
			"llama-3.3-70b-instruct:free",
			"deepseek-r1-distill-70b:free",
			"qwen2.5-coder-32b-instruct:free",
			"gemini-2.0-flash:free",
			"mistral-small-24b:free",
			"phi-4-14b:free",
			"gemma-3-27b:free",
			"glm-4-9b:free",
			"command-r7b:free",
			"gpt-4o-mini",
			"claude-3.5-haiku",
			"o3-mini",
		}
	} else {
		ids = []string{
			"qwen2.5-coder-32b-instruct:free",
			"llama-3.1-8b-instruct:free",
			"deepseek-v3:free",
			"mistral-nemo:free",
			"gemma-2-9b:free",
			"phi-3.5-mini:free",
			"gpt-4.1-nano",
			"gemini-2.0-flash-lite",
		}
	}
	out := make([]modelInfo, 0, len(ids))
	for _, id := range ids {
		out = append(out, modelInfo{ID: id, Object: "model", OwnedBy: s.cfg.Kind, Free: strings.HasSuffix(id, ":free")})
	}
	return out
}

func (s *Server) primaryModel() string {
	if s.cfg.Kind == "omniroute" {
		return "llama-3.3-70b-instruct:free"
	}
	return "qwen2.5-coder-32b-instruct:free"
}

// Handler serves /v1/models, /v1/quota and /v1/chat/completions.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"object": "list", "data": s.models()})
	})
	mux.HandleFunc("/v1/quota", func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Kind == "omniroute" {
			writeJSON(w, map[string]any{"quotas": []map[string]any{
				{"model": "llama-3.3-70b:free", "limit_tokens": 2000000, "used_tokens": 1542000, "window": "daily", "resets_in_seconds": 2460},
				{"model": "deepseek-r1:free", "limit_tokens": 1000000, "used_tokens": 214000, "window": "daily", "resets_in_seconds": 2460},
			}})
			return
		}
		writeJSON(w, map[string]any{"quotas": []map[string]any{
			{"model": "qwen2.5-coder:free", "limit_tokens": 5600000, "used_tokens": 2120000, "window": "monthly", "resets_in_seconds": 21600},
			{"model": "llama-3.1-8b:free", "limit_tokens": 3000000, "used_tokens": 890000, "window": "monthly", "resets_in_seconds": 21600},
		}})
	})
	mux.HandleFunc("/v1/chat/completions", s.chat)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, map[string]string{"status": "ok"}) })
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

type inMsg struct {
	Role       string          `json:"role"`
	Content    json.RawMessage `json:"content"`
	ToolCalls  []any           `json:"tool_calls"`
	ToolCallID string          `json:"tool_call_id"`
	Name       string          `json:"name"`
}

func textOf(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err == nil {
		var sb strings.Builder
		for _, p := range parts {
			sb.WriteString(p.Text)
		}
		return sb.String()
	}
	return ""
}

type inReq struct {
	Model    string  `json:"model"`
	Messages []inMsg `json:"messages"`
	Stream   bool    `json:"stream"`
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	var req inReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":{"message":"bad json"}}`, 400)
		return
	}

	assistants := 0
	for _, m := range req.Messages {
		if m.Role == "assistant" {
			assistants++
		}
	}

	if s.cfg.FailAfter > 0 && assistants >= s.cfg.FailAfter {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "1800")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprintf(w, `{"error":{"message":"daily free-tier quota for %s exhausted; resets in 41m","type":"insufficient_quota","code":"quota_exceeded"}}`, s.primaryModel())
		return
	}

	last := inMsg{Role: "user"}
	for i := len(req.Messages) - 1; i >= 0; i-- {
		if req.Messages[i].Role != "system" {
			last = req.Messages[i]
			break
		}
	}

	var text string
	var callName, callArgs string

	if s.cfg.Script == "sec" {
		text, callName, callArgs = s.secTurn(assistants)
	} else {
		text, callName, callArgs = s.codingTurn(last)
	}

	if !req.Stream {
		writeJSON(w, map[string]any{
			"id": "chatcmpl-mock", "object": "chat.completion", "model": s.primaryModel(),
			"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}},
			"usage":   map[string]int{"prompt_tokens": 1240, "completion_tokens": 96, "total_tokens": 1336},
		})
		return
	}

	if s.cfg.ThinkDelay > 0 {
		time.Sleep(s.cfg.ThinkDelay)
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-RateLimit-Limit-Tokens", "2000000")
	w.Header().Set("X-RateLimit-Remaining-Tokens", "458000")
	fl, _ := w.(http.Flusher)
	if fl != nil {
		fl.Flush()
	}

	send := func(delta map[string]any, finish any) {
		chunk := map[string]any{
			"id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": time.Now().Unix(),
			"model":   s.primaryModel(),
			"choices": []map[string]any{{"index": 0, "delta": delta, "finish_reason": finish}},
		}
		b, _ := json.Marshal(chunk)
		fmt.Fprintf(w, "data: %s\n\n", b)
		if fl != nil {
			fl.Flush()
		}
	}

	// Stream the prose word by word. A scripted session is a fixture, not a
	// demo of streaming: it types fast so a test run is not spent waiting.
	delay := 34 * time.Millisecond
	if s.cfg.Script != "" {
		delay = 3 * time.Millisecond
	}
	for _, tok := range tokenize(text) {
		send(map[string]any{"content": tok}, nil)
		time.Sleep(delay)
	}

	if callName != "" {
		id := fmt.Sprintf("call_%s_%d", callName, time.Now().UnixNano()%100000)
		send(map[string]any{"tool_calls": []map[string]any{{
			"index": 0, "id": id, "type": "function",
			"function": map[string]any{"name": callName, "arguments": ""},
		}}}, nil)
		time.Sleep(40 * time.Millisecond)
		// Stream the arguments in small pieces, like a real model.
		args := callArgs
		step := 24
		for i := 0; i < len(args); i += step {
			end := i + step
			if end > len(args) {
				end = len(args)
			}
			send(map[string]any{"tool_calls": []map[string]any{{
				"index": 0, "function": map[string]any{"arguments": args[i:end]},
			}}}, nil)
			time.Sleep(12 * time.Millisecond)
		}
	}

	send(map[string]any{}, "stop")
	usage := map[string]any{
		"id": "chatcmpl-mock", "object": "chat.completion.chunk", "model": s.primaryModel(),
		"choices": []any{},
		"usage":   map[string]int{"prompt_tokens": 1240, "completion_tokens": 210, "total_tokens": 1450},
	}
	b, _ := json.Marshal(usage)
	fmt.Fprintf(w, "data: %s\n\n", b)
	fmt.Fprint(w, "data: [DONE]\n\n")
	if fl != nil {
		fl.Flush()
	}
}

func tokenize(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		cur += string(r)
		if r == ' ' || r == '\n' || r == ',' || r == '.' {
			out = append(out, cur)
			cur = ""
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// codingTurn is the original demo: read, edit, test.
func (s *Server) codingTurn(last inMsg) (text, callName, callArgs string) {
	switch {
	case last.Role == "user":
		text = "Let me look at the retry client first.\n\n"
		callName = "read_file"
		callArgs = `{"path":"internal/retry/client.go"}`
	case last.Role == "tool" && last.Name == "read_file":
		text = "The loop sleeps without checking the context, so a cancelled run still waits out the backoff. Fixing that:\n\n"
		callName = "edit_file"
		callArgs = EditArgsJSON()
	case last.Role == "tool" && (last.Name == "edit_file" || last.Name == "write_file"):
		text = "Now the test that was hanging on the sleep:\n\n"
		callName = "run_shell"
		callArgs = `{"command":"go test ./internal/retry -run TestRetry -v","timeout_sec":90}`
	default:
		text = FinalText
	}
	return text, callName, callArgs
}

// secTurn is the scripted security session. One step per assistant turn, so the
// human answers each approval between them, exactly as with a real model.
func (s *Server) secTurn(turn int) (text, callName, callArgs string) {
	target := s.cfg.Target
	if target == "" {
		target = "10.0.0.5"
	}
	switch turn {
	case 0:
		text = "Scope is loaded. One host to look at, so the plan is one port scan and one web probe.\n\n"
		callName = "sec_plan"
		callArgs = fmt.Sprintf(`{"steps":[{"tool":"nmap_scan","target":%q,"technique":"enum","why":"which ports are listening on the host"},{"tool":"httpx_probe","target":%q,"technique":"web","why":"what the web service says it is"}]}`, target, target)
	case 1:
		text = "Plan approved. Port scan first.\n\n"
		callName = "nmap_scan"
		callArgs = fmt.Sprintf(`{"target":%q,"profile":"top","timeout_sec":120}`, target)
	case 2:
		text = "Port scan returned. Now the web probe.\n\n"
		callName = "httpx_probe"
		callArgs = fmt.Sprintf(`{"target":%q,"timeout_sec":60}`, target)
	case 3:
		text = "Reading what was stored.\n\n"
		callName = "sec_findings"
		callArgs = `{}`
	default:
		// A scripted model is a stand-in, so it must not do what the security
		// prompt forbids: it names nothing that is not in the findings it was
		// given. The real product's summary rule is in sec.SystemPrompt.
		text = "Done for this pass.\n\n" +
			"The findings above are what the scanners reported, each with the line that says it. " +
			"Nothing here was exploited, and nothing outside the scope was touched."
	}
	return text, callName, callArgs
}
