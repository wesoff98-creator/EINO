// Package agent runs the model loop: stream, call tools, carry context across
// model switches when a provider runs out of quota.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/wesoff98-creator/eino/internal/checkpoint"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/diff"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/redact"
	"github.com/wesoff98-creator/eino/internal/repomap"
	"github.com/wesoff98-creator/eino/internal/router"
	"github.com/wesoff98-creator/eino/internal/sec"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// Kind tags an event for the UI.
type Kind string

const (
	KindText      Kind = "text"
	KindToolStart Kind = "tool_start"
	KindToolDelta Kind = "tool_delta"
	KindToolEnd   Kind = "tool_end"
	KindApproval  Kind = "approval"
	KindRoute     Kind = "route"
	KindInfo      Kind = "info"
	KindError     Kind = "error"
	KindTodo      Kind = "todo"
	KindDone      Kind = "done"
	KindStep      Kind = "step"
	// KindStatus is a line about the machinery, not the conversation: a
	// backoff, a trim, a retry. The UI draws it as a status line, never as
	// something the assistant said.
	KindStatus Kind = "status"
	// KindRestart tells the UI to throw away whatever was streaming, because
	// the whole reply is about to stream again.
	KindRestart Kind = "restart"
)

// RouteChange explains a routing decision or a switch.
type RouteChange struct {
	Type    string // plan | switch | exhausted
	Task    string
	Reason  string
	From    string
	To      string
	Carried int
	Partial bool
	Model   string
	Chain   []string
}

// ApprovalReq is a change waiting for the user's yes.
type ApprovalReq struct {
	ID    string
	Tool  string
	Title string
	Path  string
	Diff  *diff.Result
	Body  string
	Args  map[string]any
	// Kind names the question in the security profile: a plan, one step, or a
	// deviation from the plan. Empty for an ordinary file change.
	Kind string
	// Choices adds the third answer ("continue the rest") to a step question.
	Choices  bool
	Reply    chan bool
	Choice   chan string
	Answered bool
}

// Approval choices the security profile uses.
const (
	ChoiceStep = "step" // run this step only
	ChoiceAll  = "all"  // run this step and the rest without asking
	ChoiceStop = "stop" // stop the plan
)

// Event is one step of progress.
type Event struct {
	Kind     Kind
	Text     string
	ID       string
	Name     string
	Arg      string
	Status   string
	Output   string
	Elapsed  time.Duration
	Approval *ApprovalReq
	Route    *RouteChange
	Usage    gateway.Usage
	Model    string
	// Todos carries the plan whenever the model rewrites it.
	Todos []tools.Todo
}

// Session is one conversation.
type Session struct {
	Cfg    *config.Config
	Pool   *gateway.Pool
	Tools  *tools.Registry
	Events chan Event
	Root   string
	Auto   bool
	Msgs   []gateway.Message
	// Window is the context budget in tokens for the model being used.
	Window    int
	Total     gateway.Usage
	LastModel string
	Task      string
	// Todos is the plan the model keeps for this session.
	Todos *tools.TodoList
	// Sec is the engagement in the security profile, nil in the coding
	// profile. When it is set, a security step needs an approved plan.
	Sec *sec.Eng
	// Plan is the approved plan for this session.
	Plan *sec.Plan
	// RunPlanFirst is set by the product entries (the chat and the security
	// run): the approved plan is executed by the deterministic engine before the
	// model's first turn. It is not a user flag and there is nothing to type.
	RunPlanFirst bool
	// layerRan records that the engine already ran the plan for this session, so
	// it runs once and not once per user turn.
	layerRan bool
	// reportWritten records that this session already wrote its report.
	reportWritten bool
	// Playbook is the structural layer that decides what may follow a
	// discovery and when the turn ends. Nil when it is off.
	Playbook *sec.Playbook
	// playbookRequired is true when the request that produced this turn asked
	// the provider for a tool call, so a prose answer is a protocol failure and
	// not a model choosing to stop.
	playbookRequired bool
	// secRunTarget is the target of the step in flight, for the result record.
	secRunTarget string
	// MaxSteps is this session's step budget; zero means the config's.
	MaxSteps int
	// depth is 0 for the main agent and 1 inside a helper.
	depth int
	// hidden runs alongside Msgs: true where the message is one the user never
	// wrote - a nudge, a reminder, a verification instruction. It is a
	// parallel slice rather than a set of indexes because fit() drops whole
	// turns, and an index would then point at the wrong message.
	hidden []bool
	// Policy decides what may change without a person saying yes.
	Policy *tools.Policy
	// Checkpoints holds the pre-edit copy of every file an edit touches, so a
	// bad change can be undone with one command.
	Checkpoints *checkpoint.Store
	// Shadow is a whole-tree snapshot in its own git dir, taken before the
	// first change of each turn. It catches what the per-file store cannot:
	// changes made by a shell command the agent did not declare.
	Shadow *checkpoint.Shadow
	// shadowTurn is the last turn the shadow has a snapshot for.
	shadowTurn int
	// tried is what this turn already attempted, for the failure diagnosis.
	tried []string
	// dirty means an edit landed since the last verification, and verifyRounds
	// bounds how many times one turn may re-run the tests.
	dirty        bool
	verifyRounds int
	// toolNudges bounds how many times one turn corrects a model that called a
	// tool that does not exist.
	toolNudges int
	// planChecked is set once the turn has asked the model to reconcile a plan
	// it was about to leave unfinished.
	planChecked bool
	// turn numbers the user turns of this session. Checkpoints carry it, so
	// undo walks back one turn at a time.
	turn int

	mu        sync.Mutex
	approvals map[string]*ApprovalReq
	lastRef   string
}

// New builds a session, loading the project's instructions file if present.
func New(cfg *config.Config, pool *gateway.Pool, reg *tools.Registry, root string) *Session {
	instructions, _ := LoadAgentsFile(root)
	s := &Session{
		Cfg:         cfg,
		Pool:        pool,
		Tools:       reg,
		Events:      make(chan Event, 256),
		Root:        root,
		Window:      cfg.ContextWindow(),
		Todos:       &tools.TodoList{},
		Checkpoints: checkpoint.NewStore(filepath.Join(config.Home(), "checkpoints", "default")),
		Shadow:      checkpoint.NewShadow(filepath.Join(config.Home(), "checkpoints", "default", "shadow.git"), root),
		approvals:   map[string]*ApprovalReq{},
		Msgs: []gateway.Message{{
			Role: "system",
			Content: "You are EINO, a terminal coding agent working inside the project at " + root + ".\n" +
				"Plan first. If the task needs more than one tool call, call todo_write before any other tool. " +
				"Keep exactly one item in_progress. Tick an item in the same call that finishes it. " +
				"Never end a turn with an item you abandoned: tick it, or say in your summary that it is not done.\n" +
				"Work in small steps: inspect the files you need, then make the smallest correct change.\n" +
				"If answering needs more than three files read, call explore once with a precise question instead of reading them all yourself; you get a paragraph back, not the files.\n" +
				"Use read_file before editing. Use apply_patch for anything that touches more than one place or more than one file; " +
				"it is all-or-nothing, so a bad hunk changes nothing. Use edit_file only for a single small change.\n" +
				"Run the tests with run_tests after a change that could break them, and believe the failure it prints.\n" +

				"Answer in the user's language. Be brief: one or two sentences before a tool call, a short summary after the work is done.",
		}},
	}
	// A ranked map of the tree, so the model opens the right file instead of
	// listing directories. Small trees do not need one and the prompt stays
	// short; a large tree without one costs far more in reads than it saves.
	if cfg.RepoMapOn() {
		if m, err := repomap.Build(root); err == nil && m.Total >= 12 {
			if txt := m.Render(cfg.MapBudget(), 5); txt != "" {
				s.Msgs[0].Content += "\n\n" + txt +
					"This map is ranked, not complete: open the top file first, and read a file before changing it."
			}
		}
	}
	if instructions != "" {
		s.Msgs[0].Content += "\n\nProject instructions from " + agentsFile + ":\n" + instructions
	}
	return s
}

// SyncTurn lines the turn counter up with the checkpoints already on disk, so a
// resumed session numbers its turns after the ones it already made. Without
// this, every resume starts at turn 1 and undo cannot tell two turns apart.
func (s *Session) SyncTurn() {
	if s.Checkpoints == nil {
		return
	}
	if n, err := s.Checkpoints.LastTurn(); err == nil && n > s.turn {
		s.turn = n
	}
}

func (s *Session) emit(e Event) {
	select {
	case s.Events <- e:
	case <-time.After(2 * time.Second):
	}
}

// Respond answers a pending approval.
func (s *Session) Respond(id string, ok bool) {
	s.mu.Lock()
	req := s.approvals[id]
	s.mu.Unlock()
	if req == nil || req.Answered {
		return
	}
	req.Answered = true
	select {
	case req.Reply <- ok:
	default:
	}
}

// RespondChoice answers a step question with step, all or stop.
func (s *Session) RespondChoice(id, choice string) {
	s.mu.Lock()
	req := s.approvals[id]
	s.mu.Unlock()
	if req == nil || req.Answered {
		return
	}
	req.Answered = true
	if req.Choice != nil {
		select {
		case req.Choice <- choice:
		default:
		}
		return
	}
	// A two-way question answered with a third option: "stop" is a no.
	select {
	case req.Reply <- choice != ChoiceStop:
	default:
	}
}

// AttachSecurity puts the session in the security profile: the system prompt
// becomes the engagement, and nothing in the coding prompt survives to tell the
// model to edit files.
func (s *Session) AttachSecurity(e *sec.Eng) {
	s.Sec = e
	if e == nil {
		return
	}
	if len(s.Msgs) > 0 && s.Msgs[0].Role == "system" {
		s.Msgs[0].Content = sec.SystemPrompt(e.Guard)
	}
	// The playbook is on unless somebody turned it off. EINO_PLAYBOOK=off is
	// how the bench measures the same binary with the layer on and off.
	if s.Playbook == nil {
		s.Playbook = sec.NewPlaybook()
	}
	if strings.EqualFold(os.Getenv("EINO_PLAYBOOK"), "off") {
		s.Playbook.Disable()
		// A disabled layer that looks like a model failure is the worst outcome
		// for a measurement, so it says so on stderr where a run log keeps it.
		fmt.Fprintln(os.Stderr, "PLAYBOOK OFF: EINO_PLAYBOOK=off, the weak-model layer is disabled in this run")
	} else {
		fmt.Fprintln(os.Stderr, "PLAYBOOK ON: discovery gates, turn budget and end states are enforced")
	}
	// A security run with no approved plan is dead on arrival: every step is
	// refused, the model is told to wait for a human, and the turn ends saying
	// the model produced nothing. Build the plan from the signed scope before
	// the first turn, so the engagement can actually run.
	if !s.ensurePlan() {
		s.emit(Event{Kind: KindInfo, Text: planHint()})
	}
}

// SetGuard swaps the guard after an approved scope change.
func (s *Session) SetGuard(g *sec.Guard) {
	if s == nil || s.Sec == nil || g == nil {
		return
	}
	s.Sec.Guard = g
}

// SetPlan installs an approved plan.
func (s *Session) SetPlan(p *sec.Plan) error {
	if p == nil {
		return fmt.Errorf("no plan")
	}
	s.Plan = p
	return nil
}

// securityHooks is what the security tools get on every call.
func (s *Session) securityHooks() *tools.SecHooks {
	if s.Sec == nil {
		return nil
	}
	return &tools.SecHooks{
		Eng:      s.Sec,
		Store:    s.Sec.Store,
		Runner:   s.Sec.Runner,
		SetPlan:  s.SetPlan,
		Reload:   s.SetGuard,
		Plan:     func() *sec.Plan { return s.Plan },
		Playbook: s.Playbook,
	}
}

// PendingApproval returns the open approval, if any.
func (s *Session) PendingApproval() *ApprovalReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.approvals {
		if !r.Answered {
			return r
		}
	}
	return nil
}

// Reset clears the conversation but keeps the session alive.
func (s *Session) Reset() {
	s.Msgs = s.Msgs[:1]
	s.hidden = s.hidden[:min(1, len(s.hidden))]
	s.Total = gateway.Usage{}
}

// Run executes one user prompt to completion.
// replyReserve is the room left for the model's answer.
const replyReserve = 2048

// estimateTokens is a deliberate approximation: four characters per token plus
// a small per-message cost. It is only used to decide when to trim, and a wrong
// estimate is corrected by the provider's own context error.
func estimateTokens(msgs []gateway.Message) int {
	n := 0
	for _, m := range msgs {
		n += 8 + len(m.Content)/4
		for _, tc := range m.ToolCalls {
			n += 8 + (len(tc.Function.Name)+len(tc.Function.Arguments))/4
		}
	}
	return n
}

// turnSpans splits the conversation into turns. Index 0 (the system prompt) is
// never part of a span, so it can never be dropped.
func turnSpans(msgs []gateway.Message) [][2]int {
	var spans [][2]int
	start := -1
	for i := 1; i < len(msgs); i++ {
		if msgs[i].Role == "user" {
			if start >= 0 {
				spans = append(spans, [2]int{start, i})
			}
			start = i
		}
	}
	if start >= 0 {
		spans = append(spans, [2]int{start, len(msgs)})
	}
	return spans
}

const (
	digestPrefix = "Compacted history of this session, oldest first:"
	digestCap    = 1400
)

func oneLine(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r", ""))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(s)
}

// digestOf turns dropped messages into a few dense lines. Deterministic on
// purpose: it must work when no model is reachable.
func digestOf(msgs []gateway.Message, prev string) string {
	var lines []string
	for _, m := range msgs {
		switch m.Role {
		case "user":
			if t := oneLine(m.Content, 200); t != "" {
				lines = append(lines, "asked: "+t)
			}
		case "assistant":
			for _, tc := range m.ToolCalls {
				lines = append(lines, fmt.Sprintf("ran %s %s", tc.Function.Name, oneLine(tc.Function.Arguments, 120)))
			}
			if len(m.ToolCalls) == 0 {
				if t := oneLine(m.Content, 200); t != "" {
					lines = append(lines, "said: "+t)
				}
			}
		case "tool":
			lines = append(lines, fmt.Sprintf("%s -> %s (%d bytes)", m.Name, oneLine(m.Content, 120), len(m.Content)))
		}
	}
	body := prev
	if body != "" {
		body += "\n"
	}
	for _, l := range lines {
		body += "- " + l + "\n"
	}
	if len(body) > digestCap {
		r := []rune(body)
		body = "…\n" + string(r[len(r)-digestCap:])
	}
	return body
}

// currentDigest returns the digest already in the conversation, if any.
func (s *Session) currentDigest() string {
	for _, m := range s.Msgs {
		if m.Role == "system" && strings.HasPrefix(m.Content, digestPrefix) {
			return strings.TrimPrefix(m.Content, digestPrefix+"\n")
		}
	}
	return ""
}

// insertDigest puts the digest right after the system prompt, replacing an
// older one so repeated compaction cannot grow without bound.
func (s *Session) insertDigest(body string) {
	if strings.TrimSpace(body) == "" {
		return
	}
	msg := gateway.Message{Role: "system", Content: digestPrefix + "\n" + body}
	for i, m := range s.Msgs {
		if m.Role == "system" && strings.HasPrefix(m.Content, digestPrefix) {
			s.Msgs[i] = msg
			return
		}
	}
	out := make([]gateway.Message, 0, len(s.Msgs)+1)
	out = append(out, s.Msgs[0])
	out = append(out, msg)
	out = append(out, s.Msgs[1:]...)
	s.hidden = append([]bool{false, false}, s.paddedHidden()[1:]...)
	s.Msgs = out
}

// fit shrinks the conversation until it should fit the window. Old tool output
// is elided first, because tool output is what actually fills a coding session
// and its shape (an assistant tool_call plus its result) must stay intact.
// Whole turns are dropped oldest first only after that.
func (s *Session) fit() (dropped, elided int) {
	budget := s.Window - replyReserve
	if budget < 2000 {
		budget = 28000
	}
	if estimateTokens(s.Msgs) <= budget {
		return 0, 0
	}
	for i := 1; i < len(s.Msgs) && estimateTokens(s.Msgs) > budget; i++ {
		m := &s.Msgs[i]
		if m.Role != "tool" || len(m.Content) < 600 {
			continue
		}
		m.Content = fmt.Sprintf("[tool output elided to fit the context window: %d bytes, %d lines. Call the tool again if you still need it.]",
			len(m.Content), strings.Count(m.Content, "\n")+1)
		elided++
	}
	// Dropping turns silently loses what the agent already learned, so each
	// drop also refreshes a digest that stays at the top of the conversation.
	// The digest counts against the budget, which is why it is refreshed inside
	// the loop rather than after it.
	prev := s.currentDigest()
	var droppedMsgs []gateway.Message
	for estimateTokens(s.Msgs) > budget {
		spans := turnSpans(s.Msgs)
		if len(spans) <= 1 {
			break
		}
		d := spans[0]
		droppedMsgs = append(droppedMsgs, s.Msgs[d[0]:d[1]]...)
		next := make([]gateway.Message, 0, len(s.Msgs)-(d[1]-d[0]))
		next = append(next, s.Msgs[:d[0]]...)
		next = append(next, s.Msgs[d[1]:]...)
		h := s.paddedHidden()
		s.hidden = append(append([]bool{}, h[:d[0]]...), h[d[1]:]...)
		s.Msgs = next
		dropped += d[1] - d[0]
		s.insertDigest(digestOf(droppedMsgs, prev))
	}
	for estimateTokens(s.Msgs) > budget {
		idx, size := -1, 0
		for i := range s.Msgs {
			if len(s.Msgs[i].Content) > size {
				idx, size = i, len(s.Msgs[i].Content)
			}
		}
		if idx < 0 || size < 2000 {
			break
		}
		r := []rune(s.Msgs[idx].Content)
		keep := len(r) * 2 / 3
		head, tail := r[:keep/2], r[len(r)-keep/2:]
		s.Msgs[idx].Content = string(head) + fmt.Sprintf("\n… [%d characters trimmed to fit the context window] …\n", len(r)-keep) + string(tail)
	}
	return dropped, elided
}

func (s *Session) Run(ctx context.Context, prompt string) {
	defer func() {
		if r := recover(); r != nil {
			s.emit(Event{Kind: KindError, Text: fmt.Sprintf("internal error: %v", r)})
			s.emit(Event{Kind: KindDone})
		}
	}()

	// Verification is bounded per turn, not per session.
	s.verifyRounds = 0
	s.dirty = false
	s.tried = nil
	s.toolNudges = 0
	s.planChecked = false
	// A new user turn: its edits checkpoint under a new turn number, so undo
	// can walk back one turn at a time.
	s.turn++

	if os.Getenv("EINO_DEBUG_POLICY") != "" {
		fmt.Fprintf(os.Stderr, "DEBUG policy=%p interactive=%v auto=%v\n", s.Policy, s.Policy != nil && s.Policy.Interactive, s.Auto)
	}
	dec := router.Classify(prompt)
	s.Task = dec.Task
	chain := s.Cfg.Chain(dec.Task)
	s.emit(Event{Kind: KindRoute, Route: &RouteChange{
		Type: "plan", Task: dec.Task, Reason: dec.Reason, Chain: chain,
	}})

	s.add(gateway.Message{Role: "user", Content: prompt})

	// The signature already approved the plan, so the deterministic engine runs
	// it before the model gets a turn: crawl the page, read its inputs, prove in
	// the declared class order. The model then reads results instead of being the
	// only thing between the person and a finding. Without this, a slow model
	// leaves the chat on "thinking" with an approved plan and nothing run, which
	// is the same dead end in a nicer frame.
	if s.RunPlanFirst && s.Sec != nil && s.Plan != nil && s.Plan.Approved && !s.layerRan {
		s.layerRan = true
		s.runLayerFallback(ctx)
		// The engine has already done the work the person asked for, so the
		// report and its path go on screen now, before the model gets its turn.
		// A slow model then adds its summary when it lands instead of holding
		// the answer hostage behind "waiting on the model".
		s.writeRunReport()
	}

	step := 0
	for step = 0; step < s.stepBudget(); step++ {
		if ctx.Err() != nil {
			s.playbookState("cancelled")
			s.emit(Event{Kind: KindInfo, Text: "cancelled"})
			s.playbookState("stream-error")
			s.emit(Event{Kind: KindDone})
			return
		}

		if dropped, elided := s.fit(); dropped > 0 || elided > 0 {
			s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("context trimmed: %d tool outputs elided, %d messages dropped", elided, dropped)})
		}

		content, calls, ref, err := s.streamWithFallback(ctx, chain, step)
		if err != nil && errors.Is(err, gateway.ErrStall) {
			// A stall is its own outcome: the model was asked and said nothing.
			// It is not a slow page and it is not a page that was never tested,
			// and the layer treats it as a failed attempt like any other.
			s.playbookState("model-stall")
			s.emit(Event{Kind: KindError, Text: "model stall: the stream sent nothing for the whole window. This is not a page that was never tested; the model was asked and produced nothing."})
			if s.Playbook != nil && s.Playbook.Enabled() && (s.Playbook.Pending() || !s.Playbook.HasDiscovery()) {
				s.Playbook.ObserveDecline()
				if s.Playbook.FallbackDue() || !s.Playbook.HasDiscovery() || s.Playbook.Pending() {
					s.runLayerFallback(ctx)
					if !s.Playbook.HasDiscovery() {
						s.Playbook.Finish("the model stalled and the layer could not read a page either")
					} else {
						s.Playbook.Finish("the model stalled, so the layer read the page and made the call")
					}
					s.emitEndState(ctx)
				}
			}
			s.emit(Event{Kind: KindDone, Model: ref})
			return
		}
		if err != nil {
			// Every error exit says where it ended. A client timeout on the
			// first turn used to leave no line at all, and eleven pages of a
			// sweep looked like pages nobody had tested.
			s.playbookState("stream-error")
			if ctx.Err() != nil {
				s.emit(Event{Kind: KindInfo, Text: "cancelled"})
			} else if (gateway.IsUnknownTool(err) || gateway.IsBadToolArgs(err)) && s.toolNudges < 2 {
				// The model asked for a tool nobody offered. That is a wrong
				// guess, not a dead end: tell it the real list and let it try
				// again instead of throwing the turn away.
				s.toolNudges++
				avail := strings.Join(s.Tools.Names(), ", ")
				if gateway.IsUnknownTool(err) {
					bad := gateway.UnknownToolName(err)
					if bad == "" {
						bad = "a tool that does not exist"
					}
					s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("model called %s, which does not exist; gave it the real tool list and continuing", bad)})
					// Free models invent namespaced names like
					// "repo_browser.list_dir". Say plainly that the names are
					// flat, and name the tool it probably meant.
					hint := ""
					if i := strings.LastIndex(bad, "."); i >= 0 {
						if tail := bad[i+1:]; s.Tools != nil {
							if _, ok := s.Tools.Get(tail); ok {
								hint = fmt.Sprintf(" Tool names have no namespace: %q is just %q.", bad, tail)
							}
						}
					}
					s.appendInternal(gateway.Message{
						Role:    "user",
						Content: fmt.Sprintf("There is no tool called %q.%s The only tools available are: %s. Use one of those, or answer without a tool.", bad, hint, avail),
					})
					continue
				}
				// The call was to a real tool, but its arguments did not fit
				// the schema, so the provider refused it before it ran.
				s.emit(Event{Kind: KindInfo, Text: "the model's tool arguments were rejected by the provider; told it what was missing and continuing"})
				s.appendInternal(gateway.Message{
					Role: "user",
					Content: fmt.Sprintf("Your last tool call never ran: the provider rejected its arguments (%s). "+
						"Call the tool again with arguments that match its schema, including every required field. "+
						"The tools are: %s.", gateway.ShortReason(err), avail),
				})
				continue
			} else if gateway.IsUnknownTool(err) || gateway.IsBadToolArgs(err) {
				// The model cannot get its tool calls straight. Say so, then
				// take the tools away and ask for what it knows, so the turn
				// ends with an answer instead of a provider error.
				s.emit(Event{Kind: KindInfo, Text: Diagnose(err, ref, s.tried)})
				s.playbookState("step-limit")
				if txt := s.closingSummary(ctx, ""); strings.TrimSpace(txt) != "" {
					s.emit(Event{Kind: KindText, Text: "\n" + strings.TrimSpace(txt) + "\n"})
				}
			} else {
				s.emit(Event{Kind: KindError, Text: Diagnose(err, ref, s.tried)})
			}
			// A provider error on the first turn is the same dead end as a
			// stall: no discovery, so nothing to prove. The layer reads the page
			// itself rather than the turn ending empty.
			// A provider error ends the turn wherever it lands: before the page
			// was read, or after it was read and before anything was proved. Both
			// are dead ends the layer has to take over, and the second one used to
			// end the page with a parameter nobody ever tested.
			// A plan that says it is finished is checked for classes it never
			// tried before the turn closes.
			if s.Playbook != nil && s.Playbook.Done() {
				s.completeCoverage(ctx)
			}
			if s.Playbook != nil && s.Playbook.Enabled() && s.Sec != nil &&
				(!s.Playbook.HasDiscovery() || s.Playbook.Pending()) {
				readBefore := s.Playbook.HasDiscovery()
				s.runLayerFallback(ctx)
				switch {
				case !readBefore && s.Playbook.HasDiscovery():
					s.Playbook.Finish("the model failed before any discovery, so the layer read the page and made the call")
				case !s.Playbook.HasDiscovery():
					s.Playbook.Finish("the model failed before any discovery and the layer could not read a page either")
				case s.Playbook.Pending():
					s.Playbook.Finish("the model read the page and then failed, so the layer proved the parameters it left")
				}
				s.emitEndState(ctx)
			}
			s.emit(Event{Kind: KindDone})
			return
		}

		assistant := gateway.Message{Role: "assistant", Content: content}
		if len(calls) > 0 {
			assistant.ToolCalls = calls
		}
		s.add(assistant)

		if len(calls) == 0 {
			if s.Playbook != nil && s.Playbook.Pending() {
				// A paragraph is not the next step. The model gets one more ask
				// with the parameter list in front of it; on the second decline
				// the layer makes the call itself, and says so on every finding.
				if s.playbookRequired {
					// The provider was asked for a tool call and answered with
					// prose. That is a protocol failure, not a decision, and the
					// log keeps the two apart.
					s.Playbook.ProtocolFailure()
					s.emit(Event{Kind: KindInfo, Text: "protocol failure: tool_choice=required was sent with sec_proof as the only tool, and the answer came back as prose"})
				}
				s.Playbook.ObserveDecline()
				if s.Playbook.FallbackDue() {
					s.runLayerFallback(ctx)
					s.Playbook.Finish("the model declined twice, so the layer made the call")
					s.emitEndState(ctx)
					s.emit(Event{Kind: KindDone, Model: ref})
					return
				}
				if s.Playbook.Retry() {
					s.emit(Event{Kind: KindInfo, Text: "the model answered without a tool call; asking once for the proof the discovery needs"})
					s.appendInternal(gateway.Message{Role: "user", Content: s.Playbook.NextStep()})
					continue
				}
				s.Playbook.Finish("the model stopped after the discovery without proving anything")
				s.playbookState("stopped-without-proof")
				s.emit(Event{Kind: KindInfo, Text: "that answer is not a record: no proof ran, so nothing was found. " + s.Playbook.Summary()})
				s.emit(Event{Kind: KindDone, Model: ref})
				return
			}
			if s.shouldVerify() {
				s.verifyRounds++
				s.dirty = false
				verdict, msg, passed, ran := s.runVerification(ctx)
				if ran {
					s.emit(Event{Kind: KindInfo, Text: verdict})
					if passed {
						// The tests pass and the model has already said what
						// it changed. Asking it again only earns a second copy
						// of the same paragraph on screen and another round
						// trip, so the turn ends on the verdict.
						s.emit(Event{Kind: KindDone, Model: ref})
						return
					}
					s.appendInternal(gateway.Message{Role: "user", Content: msg})
					continue
				}
			}
			// A plan the agent never checks is decoration. One nudge, then an
			// honest line if the model still walks away from it. The nudge is
			// its own call, not another step: a model that answers it with a
			// broken tool call must not turn a finished job into an error.
			if pend, prog := s.Todos.Open(); pend+prog > 0 && !s.planChecked {
				s.planChecked = true
				s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("plan has %d unfinished item(s); asking the model to reconcile before finishing", pend+prog)})
				s.reconcilePlan(ctx, ref, pend+prog)
			}
			if pend, prog := s.Todos.Open(); pend+prog > 0 {
				s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("plan not completed: %d item(s) left unticked", pend+prog)})
			}
			// A refused tool call, or a paragraph with no call, used to end the
			// turn here with nothing done and no line saying so: the page was
			// read, the parameter was never proved, and the score called it
			// not-tested. The layer takes the call the model walked away from.
			if s.Playbook != nil && s.Playbook.Enabled() && s.Sec != nil &&
				(!s.Playbook.HasDiscovery() || s.Playbook.Pending()) {
				readBefore := s.Playbook.HasDiscovery()
				s.runLayerFallback(ctx)
				switch {
				case !readBefore && s.Playbook.HasDiscovery():
					s.Playbook.Finish("the model produced no discovery and no proof, so the layer read the page and made the call")
				case !s.Playbook.HasDiscovery():
					s.Playbook.Finish("the model produced no discovery and the layer could not read a page either")
				case s.Playbook.Pending():
					s.Playbook.Finish("the model read the page and then stopped without a proof, so the layer proved the parameters it left")
				}
				s.emitEndState(ctx)
			}
			s.playbookState("model-finished")
			s.emit(Event{Kind: KindDone, Model: ref})
			return
		}

		for _, call := range calls {
			if ctx.Err() != nil {
				s.playbookState("cancelled")
				s.emit(Event{Kind: KindInfo, Text: "cancelled"})
				s.emit(Event{Kind: KindDone})
				return
			}
			s.runTool(ctx, call)
		}
		// The playbook owns the end of a security turn: when it says the work
		// is over, the loop stops here instead of asking the model for another
		// paragraph it would fill with things that did not happen.
		if s.Playbook != nil && s.Playbook.Done() {
			s.completeCoverage(ctx)
			s.playbookState("playbook-done")
			s.emitEndState(ctx)
			s.emit(Event{Kind: KindDone, Model: ref})
			return
		}
	}

	// Out of steps. The work may well be finished; what is missing is the
	// answer, so ask for it once with tools taken away instead of ending on an
	// error that tells the user nothing about the state of their project.
	// Out of steps while a proof is still owed: the model has had its turns and
	// spent them without a usable call, so this counts as its second failure and
	// the layer takes the call rather than ending the turn empty.
	if s.Playbook != nil && s.Playbook.Enabled() && (s.Playbook.Pending() || !s.Playbook.HasDiscovery()) {
		s.Playbook.ObserveDecline()
		if s.Playbook.FallbackDue() || !s.Playbook.HasDiscovery() {
			s.runLayerFallback(ctx)
			if s.Playbook.HasDiscovery() {
				s.Playbook.Finish("the step budget ran out, so the layer read the page and made the call")
			} else {
				s.Playbook.Finish("the step budget ran out and the layer could not read a page either")
			}
			s.playbookState("step-limit-fallback")
			s.emitEndState(ctx)
			s.emit(Event{Kind: KindDone, Model: s.lastRef})
			return
		}
		s.playbookState("step-limit-pending")
	}
	s.playbookState("step-limit")
	s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("step limit reached (%d); asking for a closing summary", s.stepBudget())})
	if pend, prog := s.Todos.Open(); pend+prog > 0 {
		s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("plan not completed: %d item(s) left unticked", pend+prog)})
	}
	if txt := s.closingSummary(ctx, ""); strings.TrimSpace(txt) != "" {
		s.emit(Event{Kind: KindText, Text: "\n" + strings.TrimSpace(txt) + "\n"})
	}
	s.emit(Event{Kind: KindDone, Model: s.lastRef})
}

// approvalRefusalReason is what the model and the person are told when a step
// needs a human answer and the run has nobody to ask. In the security profile
// the coding advice was wrong: it said to start with --yes, and --yes is
// refused there because a flag cannot authorize a security step. Pointing at a
// flag that the guard rejects is worse than saying nothing.
func (s *Session) approvalRefusalReason(name string) string {
	if s.Sec != nil {
		return "this step needs a human answer, and a headless run has nobody to ask. " +
			"Run it interactively (eino chat --profile security --scope DIR), or pre-approve the steps with --plan FILE. " +
			"--yes cannot answer a security question."
	}
	return s.Policy.NeedsApprovalReason(name)
}

// refuse tells the model, and whoever is watching, why an action was not taken.
func (s *Session) refuse(call gateway.ToolCall, why string) {
	s.appendToolResult(call, "refused: "+why)
	s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: call.Function.Name, Status: "blocked", Output: why})
}

// previewOnly records what a change would have done and writes nothing.
func (s *Session) previewOnly(call gateway.ToolCall, tool *tools.Tool, args map[string]any, name string) {
	title, diff := name, ""
	if tool.Preview != nil {
		if appr, err := tool.Preview(args, s.Root); err == nil && appr != nil {
			title = appr.Title
			if appr.Diff != nil {
				diff = appr.Diff.Text()
			}
			if title == "" {
				title = appr.Path
			}
		}
	}
	path := ""
	if paths := mutationPaths(name, args, s.Root); len(paths) > 0 {
		path = paths[0]
	}
	s.Policy.Record(tools.Change{Tool: name, Title: title, Path: path, Diff: diff})
	s.appendToolResult(call, "dry-run: this change was not applied. It would have been:\n"+title+"\n"+diff)
	s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "dry-run", Output: "would " + title})
}

// stepBudget is this session's step limit.
func (s *Session) stepBudget() int {
	if s.MaxSteps > 0 {
		return s.MaxSteps
	}
	return s.Cfg.MaxSteps
}

// mutationPaths lists the files a tool call will write, so they can be
// captured before the call runs.
func mutationPaths(tool string, args map[string]any, root string) []string {
	abs := func(p string) string {
		if p == "" {
			return ""
		}
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(root, p)
	}
	var out []string
	switch tool {
	case "write_file", "edit_file":
		if p, ok := args["path"].(string); ok {
			out = append(out, abs(p))
		}
	case "apply_patch":
		if edits, ok := args["edits"].([]any); ok {
			for _, e := range edits {
				if m, ok := e.(map[string]any); ok {
					if p, ok := m["path"].(string); ok {
						out = append(out, abs(p))
					}
				}
			}
		}
	}
	return out
}

// reconcilePlan asks the model, once, to tick what it finished or say what it
// left undone. Failures here are reported and swallowed: the work is already
// done and the plan is bookkeeping.
func (s *Session) reconcilePlan(ctx context.Context, ref string, open int) {
	s.appendInternal(gateway.Message{
		Role: "user",
		Content: fmt.Sprintf("Your plan still has %d unfinished item(s): %s. "+
			"If that work is done, call todo_write now with those items marked done. "+
			"If it is not done, say plainly what is left and why you are stopping.", open, openItems(s.Todos.Items())),
	})
	content, calls, _, _, err := s.streamOnce(ctx, ref)
	if err != nil {
		s.emit(Event{Kind: KindInfo, Text: "could not reconcile the plan: " + gateway.ShortReason(err)})
		return
	}
	if len(calls) > 0 {
		for _, call := range calls {
			s.runTool(ctx, call)
		}
	}
	if txt := strings.TrimSpace(content); txt != "" {
		s.emit(Event{Kind: KindText, Text: "\n" + txt + "\n"})
	}
}

// openItems names the plan items that were never finished.
func openItems(items []tools.Todo) string {
	var out []string
	for _, t := range items {
		if t.Status != "done" {
			out = append(out, fmt.Sprintf("%q (%s)", t.Content, t.Status))
		}
	}
	return strings.Join(out, ", ")
}

// closingSummary asks the model to say what it did, with no tools offered, so
// the turn ends with an answer even when the step budget ran out.
func (s *Session) closingSummary(ctx context.Context, ref string) string {
	if ref == "" {
		ref = s.lastRef
	}
	if ref == "" {
		// Nothing ever answered on this turn, so use the route the turn was
		// sent down; an answer is still owed.
		if chain := s.Cfg.Chain(s.Task); len(chain) > 0 {
			ref = chain[0]
		}
	}
	if ref == "" {
		return ""
	}
	s.appendInternal(gateway.Message{
		Role: "user",
		Content: "You have reached the step limit and no more tool calls are allowed. " +
			"In two sentences: what did you change, and what is the current state of the tests? " +
			"If the work is unfinished, say exactly what is left.",
	})
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	content, _, _, _, err := s.streamOnceWith(cctx, ref, false)
	if err != nil {
		s.emit(Event{Kind: KindInfo, Text: "could not get a closing summary: " + gateway.ShortReason(err)})
		return ""
	}
	return content
}

// displayRef names the model a route actually reaches, so a failure says
// "openrouter/scaledown/toolcall:free" instead of the route alias.
func (s *Session) displayRef(ref string) string {
	_, m := config.SplitRef(ref)
	if m != "auto" && m != "" {
		return ref
	}
	_, model, provider, err := s.Pool.Ref(ref)
	if err != nil || model == "" || model == "auto" {
		return ref
	}
	return provider + "/" + model
}

// streamWithFallback tries the chain in order, carrying the whole conversation
// to whichever model answers. This is the part that makes a quota wall a
// detour instead of a dead end.
func (s *Session) streamWithFallback(ctx context.Context, chain []string, step int) (string, []gateway.ToolCall, string, error) {
	start := 0
	for i, ref := range chain {
		if ref == s.lastRef {
			start = i
			break
		}
	}
	var lastErr error
	for i := start; i < len(chain); i++ {
		ref := chain[i]
		label := s.displayRef(ref)
		if s.Pool.Exhausted(ref) {
			continue
		}
		var content string
		var calls []gateway.ToolCall
		var usage gateway.Usage
		var model string
		var err error
		clTries, quotaTries := 0, 0
		for {
			content, calls, usage, model, err = s.streamOnce(ctx, ref)
			if err == nil {
				break
			}
			if gateway.IsContextLength(err) && clTries < 2 {
				// The provider disagreed with our estimate. Shrink and try the
				// same model again before spending a switch.
				clTries++
				s.Window = s.Window * 3 / 4
				dropped, elided := s.fit()
				s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("context did not fit; trimmed %d tool outputs and %d messages, retrying %s", elided, dropped, label)})
				s.emit(Event{Kind: KindRestart})
				continue
			}
			// A rate limit with a stated wait is a pause, not a dead end -
			// above all when there is no other provider to fall back to.
			if gateway.IsQuota(err) && quotaTries < 2 && i == len(chain)-1 {
				if wait := gateway.QuotaWait(err); wait > 0 {
					quotaTries++
					s.emit(Event{Kind: KindStatus, Text: fmt.Sprintf("rate limited by %s; waiting %s, then retrying the same model", label, wait.Round(time.Second))})
					select {
					case <-ctx.Done():
						return "", nil, label, ctx.Err()
					case <-time.After(wait):
					}
					// The wait is over and the reply streams from the top:
					// drop the half-answer so it cannot appear twice.
					s.emit(Event{Kind: KindRestart})
					continue
				}
			}
			break
		}
		if err == nil {
			s.lastRef = ref
			s.Total.TotalTokens += usage.TotalTokens
			s.Total.PromptTokens += usage.PromptTokens
			s.Total.CompletionTokens += usage.CompletionTokens
			if model != "" {
				s.LastModel = model
			}
			return content, calls, ref, nil
		}
		lastErr = err
		s.tried = append(s.tried, fmt.Sprintf("%s (%s)", label, shortErr(err)))
		if gateway.IsModelMissing(err) {
			// A wrong model id in one entry is a routing problem, not a task
			// problem: skip it for the rest of the day and try the next one.
			s.Pool.MarkExhausted(ref, 24*time.Hour)
			if i+1 < len(chain) {
				s.emit(Event{Kind: KindRoute, Route: &RouteChange{
					Type:    "switch",
					From:    label,
					To:      chain[i+1],
					Reason:  "model not available",
					Carried: len(s.Msgs),
				}})
			}
			continue
		}
		// A rejected key is one provider's problem, not the task's. Park it and
		// let the next entry in the chain try: a live provider sitting behind a
		// dead one must still finish the turn.
		if gateway.IsAuth(err) && i+1 < len(chain) {
			s.Pool.MarkExhausted(ref, authCooldown)
			s.emit(Event{Kind: KindRoute, Route: &RouteChange{
				Type:    "switch",
				From:    label,
				To:      chain[i+1],
				Reason:  shortErr(err),
				Carried: len(s.Msgs),
			}})
			continue
		}
		// The same for a provider that will not connect at all, as long as
		// nothing has been shown yet: switching cannot duplicate output.
		if !gateway.IsQuota(err) && content == "" && len(calls) == 0 && i+1 < len(chain) && !errors.Is(err, context.Canceled) {
			s.emit(Event{Kind: KindRoute, Route: &RouteChange{
				Type:    "switch",
				From:    label,
				To:      chain[i+1],
				Reason:  shortErr(err),
				Carried: len(s.Msgs),
			}})
			continue
		}
		if gateway.IsQuota(err) {
			s.Pool.MarkExhausted(ref, cooldownFor(err))
			next := ""
			if i+1 < len(chain) {
				next = chain[i+1]
			}
			if next != "" {
				s.emit(Event{Kind: KindRoute, Route: &RouteChange{
					Type:    "switch",
					From:    label,
					To:      next,
					Reason:  shortErr(err),
					Carried: len(s.Msgs),
					Partial: content != "",
					Model:   model,
				}})
			}
			continue
		}
		return "", nil, label, err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("every model in the chain is out of quota")
	}
	return "", nil, "", lastErr
}

func shortErr(err error) string {
	msg := err.Error()
	// A budget error's useful part is at the end ("Limit 200000, Used
	// 199850"), so cutting the head would keep the boilerplate and lose the
	// number a person actually wants.
	if i := strings.Index(msg, "Limit"); i > 40 {
		msg = msg[i:]
		if j := strings.Index(msg, "Please"); j > 0 {
			msg = msg[:j]
		}
	}
	if len(msg) > 90 {
		msg = msg[:90] + "…"
	}
	return strings.TrimSpace(msg)
}

type pendingCall struct {
	call gateway.ToolCall
	args strings.Builder
}

// firstPromptURL is the page the person asked about: the first http(s) URL in
// the message they wrote, skipping the notes the loop adds for itself.
func (s *Session) firstPromptURL() string {
	hidden := s.paddedHidden()
	for i := len(s.Msgs) - 1; i >= 0; i-- {
		if i < len(hidden) && hidden[i] {
			continue
		}
		if s.Msgs[i].Role != "user" {
			continue
		}
		for _, field := range strings.Fields(s.Msgs[i].Content) {
			field = strings.Trim(field, "\"'()[]{}<>,.;")
			if strings.HasPrefix(field, "http://") || strings.HasPrefix(field, "https://") {
				return field
			}
			// A person types a target the way they say it: host and port, no
			// scheme. Not seeing that left the layer with nothing to read on a
			// request as ordinary as "test 127.0.0.1:8097".
			if hostPortOnly(field) {
				scheme := "http://"
				if strings.HasSuffix(field, ":443") {
					scheme = "https://"
				}
				return scheme + field
			}
		}
	}
	return ""
}

// hostPortOnly reports whether a word is a host with an optional port and
// nothing else, so a target typed the way a person says it can become a URL.
func hostPortOnly(word string) bool {
	if word == "" || strings.ContainsAny(word, " /@") {
		return false
	}
	host := word
	if i := strings.LastIndex(word, ":"); i > 0 {
		host = word[:i]
		port := word[i+1:]
		if port == "" {
			return false
		}
		for _, r := range port {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	if host == "" || strings.HasPrefix(host, ".") {
		return false
	}
	for _, l := range strings.Split(host, ".") {
		if l == "" {
			return false
		}
	}
	return strings.Contains(host, ".") || host == "localhost"
}

// layerDiscover reads the page the person asked about, because the model read
// nothing. It records the read under its own tool name, so the log says the
// layer did it.
func (s *Session) layerDiscover(ctx context.Context) {
	p := s.Playbook
	raw := s.firstPromptURL()
	if raw == "" {
		s.emit(Event{Kind: KindInfo, Text: "the model produced no discovery and no page to read was named in the request"})
		return
	}
	t, err := s.Sec.Guard.CheckURL(raw)
	if err != nil {
		s.emit(Event{Kind: KindInfo, Text: "the layer could not read the page: " + err.Error()})
		return
	}
	if _, err := s.Sec.Check(sec.TechWeb, t.Host); err != nil {
		s.emit(Event{Kind: KindInfo, Text: "the layer could not read the page: " + err.Error()})
		return
	}
	// The deterministic first action is a crawl, not one page: a site is a set of
	// pages, and the page a person names is rarely the one with the input worth
	// testing. The crawl stays on the host and port it started from, and every
	// request it sends is counted and logged under the layer's own tool name.
	res, cerr := sec.Crawl(ctx, sec.HTTPGet{}, raw, sec.CrawlOpts{
		MaxPages: 25, MaxDepth: 1,
		Allow: func(u string) error { _, err := s.Sec.Guard.CheckURL(u); return err },
	})
	if cerr != nil {
		s.emit(Event{Kind: KindInfo, Text: "the layer could not read the page: " + cerr.Error()})
		return
	}
	_ = s.Sec.RecordCrawl(t, res)
	_, _ = s.Sec.RecordCrawlRequests(res)
	if res.PagesRead() == 0 {
		s.emit(Event{Kind: KindInfo, Text: "the layer read nothing: the target did not answer"})
		return
	}
	d := res.Pages[0]
	names := sec.ParamNames(d.Params)
	for _, pg := range res.Pages {
		if pg.Err == "" && len(pg.Params) > 0 {
			d, names = pg, sec.ParamNames(pg.Params)
			break
		}
	}
	_, _ = s.Sec.RecordLayerDiscover(t, d.URL, names)
	p.ObserveDiscovery(d.URL, names)
	s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf(
		"the model produced no discovery: the layer crawled %s, read %d page(s) and found %s on %s",
		raw, res.PagesRead(), sec.Plural(len(names), "parameter", "parameters"), d.URL)})
}

// playbookState prints one line about where the playbook stands. It exists
// because three runs were spent guessing which exit a security turn took: a turn
// that ends with no proof and no line is the failure mode this instrument kills.
// EINO_DEBUG_PLAYBOOK=1 turns it on.
func (s *Session) playbookState(where string) {
	// Always printed. A debug flag meant the line was missing exactly when
	// somebody needed it, and an exit that ends a security turn without saying
	// why is what cost three runs and then a whole sweep. One line per exit, on
	// stderr, where a run log keeps it.
	p := s.Playbook
	if p == nil {
		fmt.Fprintf(os.Stderr, "PLAYBOOK exit=%s none\n", where)
		return
	}
	fmt.Fprintf(os.Stderr, "PLAYBOOK exit=%s pending=%v declines=%d turns=%d done=%v why=%q params=%v page=%s\n",
		where, p.Pending(), p.Declines(), p.Turns(), p.Done(), p.Why(), p.Params(), p.Page())
}

// runLayerFallback is the weak-model layer taking the call the model would not
// take. It runs in one declared order, skips any class the log already shows
// failing on that parameter, stops at the first confirmation, and stamps every
// finding it produces with its origin so a reader can tell it from the model's
// own work. If nothing confirms, nothing is stored: the layer cannot manufacture
// a result.
func (s *Session) runLayerFallback(ctx context.Context) {
	p := s.Playbook
	if p == nil || s.Sec == nil {
		return
	}
	// A model that produced no discovery at all leaves nothing to prove, so the
	// layer reads the page itself first. Discovery is a read: no new write, no
	// new grant, and its own audit line so a reader can tell who read the page.
	if !p.HasDiscovery() {
		s.layerDiscover(ctx)
		if !p.HasDiscovery() {
			return
		}
	}
	page := p.Page()
	t, err := s.Sec.Guard.CheckURL(page)
	if err != nil {
		s.emit(Event{Kind: KindInfo, Text: "the layer could not run: " + err.Error()})
		return
	}
	// Every parameter the page offered gets the declared order, one at a time:
	// a page with two inputs and one bug is the ordinary case, and stopping
	// after the first parameter would miss it.
	params := p.Params()
	if len(params) == 0 {
		return
	}
	s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("the layer is proving %v on %s in its declared class order", params, page)})
	ran, confirmed := 0, 0
	for _, param := range params {
		for _, class := range sec.FallbackClassOrder {
			if p.TriedClass(param, class) {
				continue
			}
			if err := s.Sec.Guard.AllowsProof(class); err != nil {
				continue
			}
			// A class that asks the page a question rather than injecting into a
			// parameter must not carry the parameter name into the finding: a cors
			// finding tagged "param: x" then matches the truth row that says x is
			// not injectable, and the tool is charged with a false positive it did
			// not make.
			pt := sec.ProofTarget{URL: page, Param: param}
			if !sec.NeedsParam(class) {
				pt.Param = ""
			}
			rec, stored, perr := s.Sec.RunProof(ctx, class, t, pt, sec.OriginLayer, 0)
			ran++
			p.ObserveProof(param, class, rec.Outcome)
			if perr != nil {
				s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("the layer's %s on %s did not run: %v", class, param, perr)})
				continue
			}
			if stored != nil {
				confirmed++
				s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("the layer confirmed %s on %s and stored %s (marked as the layer's call, not the model's)", class, param, stored.ID)})
				break
			}
		}
	}
	if confirmed == 0 {
		s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("the layer ran %d class(es) on %v and confirmed nothing: that is nothing found, and nothing was stored", ran, params)})
	}
}

// emitEndState is the last thing a security turn says: what happened, then the
// report file and how many findings it holds. A person who typed one sentence
// should not have to know that `sec report` exists to get the report; the run
// writes it and prints the path where they can see it.
func (s *Session) emitEndState(ctx context.Context) {
	s.emit(Event{Kind: KindText, Text: "\n" + s.Playbook.Summary() + "\n"})
	s.writeRunReport()
	s.speakFindings(ctx)
}

// withoutQuery drops every query string from the URLs in a line, so a parameter
// value cannot ride into a prompt on the back of a link.
func withoutQuery(line string) string {
	return reURLQuery.ReplaceAllString(line, "$1")
}

var reURLQuery = regexp.MustCompile(`(?i)\?[^\s)]*`)

// speakFindings is the model's own account of what the run found, and it comes
// after the engine's line and after the report path is on screen. The person
// asked for an agent; the last thing they read should be the agent talking about
// what it found, with the finding ids and the numbers, in the language they
// used. It is one bounded call: a slow or silent model ends the turn without it
// rather than holding the answer behind a spinner.
func (s *Session) speakFindings(ctx context.Context) {
	if s.Sec == nil || s.Sec.Store == nil || s.Pool == nil {
		return
	}
	fs, err := s.Sec.Store.All()
	if err != nil || len(fs) == 0 {
		return
	}
	ref := s.lastRef
	if ref == "" {
		if chain := s.Cfg.Chain(s.Task); len(chain) > 0 {
			ref = chain[0]
		}
	}
	if ref == "" {
		return
	}
	var b strings.Builder
	b.WriteString("The engagement is finished and the report is written. Findings recorded:\n")
	for i, f := range fs {
		if i == 12 {
			break
		}
		fmt.Fprintf(&b, "- %s [%s/%s] %s on %s", f.ID, f.Severity, f.Confidence, f.Title, f.Target)
		// The URL goes in without its query: a parameter value is exactly the
		// kind of thing that must not leave the engagement in a prompt, and the
		// paragraph only needs to know which page was tested.
		if u := withoutQuery(f.TargetURL); u != "" && u != f.Target {
			fmt.Fprintf(&b, " at %s", u)
		}
		b.WriteString("\n")
	}
	if p := s.Playbook; p != nil {
		b.WriteString("\nWhat the run did: " + withoutQuery(strings.TrimPrefix(p.Summary(), "playbook end state: ")) + "\n")
	}
	// The digest is egress like any other, so it goes through the same redaction
	// the audit records do.
	digest := sec.Redact(b.String())
	b.Reset()
	b.WriteString(digest)
	b.WriteString("\nWrite the closing paragraph a person reads at the end of this run: three to six sentences, " +
		"plain language, no headings and no lists. Name the finding ids and the numbers that matter: parameters " +
		"tested, proofs attempted, how many confirmed. Say in one line what it means for the target. Write it in " +
		"the language the person used in their request. If nothing was confirmed, say that plainly and say that " +
		"nothing found is not the same as the target being safe.")
	s.appendInternal(gateway.Message{Role: "user", Content: b.String()})
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	content, _, _, _, serr := s.streamOnceWith(cctx, ref, false)
	if serr != nil || strings.TrimSpace(content) == "" {
		return
	}
	s.emit(Event{Kind: KindText, Text: "\n" + strings.TrimSpace(content) + "\n"})
}

// relTo is path relative to dir when it is inside it, and the path itself
// otherwise, so a line can stay short on a narrow terminal.
func relTo(dir, path string) string {
	if rel, err := filepath.Rel(dir, path); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return path
}

// writeRunReport writes the engagement report once per session, when the run
// produced findings. It is built from runs.jsonl and findings.jsonl, never from
// memory, and a failure to write it is said out loud rather than swallowed.
func (s *Session) writeRunReport() {
	if s.reportWritten || s.Sec == nil || s.Sec.Guard == nil || s.Sec.Store == nil {
		return
	}
	fs, err := s.Sec.Store.All()
	if err != nil || len(fs) == 0 {
		return
	}
	recs, err := sec.ReadRecords(sec.AuditPathFor(s.Sec.Dir))
	if err != nil {
		return
	}
	now := time.Now()
	d := sec.BuildReport(s.Sec.Guard, fs, recs, sec.ReportOptions{Version: sec.ReportVersion, BuildDate: sec.ReportBuildDate, Now: now})
	md, js, werr := sec.WriteReport(s.Sec.Dir, d, now)
	if werr != nil {
		s.emit(Event{Kind: KindInfo, Text: "the report could not be written: " + werr.Error()})
		return
	}
	s.reportWritten = true
	// The path is printed relative to the engagement. A phone is forty columns
	// wide and an absolute path there is an ellipsis with nothing usable behind
	// it; "reports/report-<ts>.md" is a path he can open from the engagement.
	s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("report: %s · %d finding(s) (also %s)",
		relTo(s.Sec.Dir, md), len(fs), filepath.Base(js))})
}

// completeCoverage runs the declared classes a finished plan never tried on a
// parameter it left unconfirmed. This is coverage completion, not a second
// opinion: a class the log already answered on that parameter is never re-run,
// a parameter that already confirmed is left alone, nothing is stored when
// nothing confirms, and every call is the layer's own with its origin on it.
//
// The case it exists for is a model that decides the job is done after one
// class. The small model declines and hands over; the big one picks a class,
// confirms nothing, and stops, and the row is scored not-tested although the
// page was read.
func (s *Session) completeCoverage(ctx context.Context) {
	p := s.Playbook
	if p == nil || s.Sec == nil || !p.Enabled() || !p.HasDiscovery() {
		return
	}
	page := p.Page()
	t, err := s.Sec.Guard.CheckURL(page)
	if err != nil {
		return
	}
	for _, param := range p.Params() {
		if p.ConfirmedOn(param) {
			continue
		}
		var classes []string
		for _, class := range p.UntriedClasses(param, sec.FallbackClassOrder) {
			if err := s.Sec.Guard.AllowsProof(class); err != nil {
				continue
			}
			classes = append(classes, class)
		}
		if len(classes) == 0 {
			continue
		}
		s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf(
			"the plan finished without trying %s on %s; the layer is running the declared classes it left, as the layer's own calls",
			strings.Join(classes, ", "), param)})
		for _, class := range classes {
			if ctx.Err() != nil {
				return
			}
			pt := sec.ProofTarget{URL: page, Param: param}
			if !sec.NeedsParam(class) {
				pt.Param = ""
			}
			rec, stored, perr := s.Sec.RunProof(ctx, class, t, pt, sec.OriginLayer, 0)
			p.ObserveProof(param, class, rec.Outcome)
			if perr != nil {
				s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("the layer's %s on %s did not run: %v", class, param, perr)})
				continue
			}
			if stored != nil {
				s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("the layer confirmed %s on %s and stored %s (the plan had left this class untried)", class, param, stored.ID)})
			}
		}
	}
}

// toolNames lists the names in a request, for the one line that says what was
// offered on a required turn.
func toolNames(defs []gateway.ToolDef) string {
	var out []string
	for _, d := range defs {
		out = append(out, d.Function.Name)
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

func (s *Session) streamOnce(ctx context.Context, ref string) (string, []gateway.ToolCall, gateway.Usage, string, error) {
	return s.streamOnceWith(ctx, ref, true)
}

// streamOnceWith runs one model call. withTools=false is used for the closing
// summary, where the answer is the point and another tool call is not allowed.
func (s *Session) streamOnceWith(ctx context.Context, ref string, withTools bool) (string, []gateway.ToolCall, gateway.Usage, string, error) {
	req := gateway.ChatRequest{
		Messages:    s.Msgs,
		Temperature: 0.2,
	}
	if withTools {
		req.Tools = s.Tools.Defs()
		// The first turn of a security run has one job: read a page. A model
		// that answers it with four minutes of prose produces no discovery and
		// leaves the layer nothing to prove, so the turn is bounded like the
		// required one. Nothing is lost: a tool call is a few dozen tokens.
		if s.Sec != nil && s.Playbook != nil && !s.Playbook.HasDiscovery() && req.MaxTokens == 0 {
			req.MaxTokens = 256
		}
		// While a proof is owed the only legal move is sec_proof, so that is
		// the only tool offered and the provider is told a call is required.
		// Prose stops being an available answer instead of being discouraged.
		if s.Playbook != nil && s.Playbook.Pending() {
			req.Tools = s.Tools.DefsFor([]string{"sec_proof"})
			req.ToolChoice = "required"
			// The only legal answer is a tool call, so there is nothing for a
			// long completion to say. A small cap turns a model that would
			// ramble for two minutes into one that declines in seconds, which
			// is what lets the layer's fallback run inside a bounded turn.
			if req.MaxTokens == 0 || req.MaxTokens > 96 {
				req.MaxTokens = 96
			}
			s.playbookRequired = true
			// Say it on the wire side of the turn: a run that ends in prose has
			// to be readable as "the request required a call and the answer was
			// prose" rather than guessed at afterwards.
			s.emit(Event{Kind: KindInfo, Text: fmt.Sprintf("a proof is owed: sending tool_choice=required with %d tool(s) offered (%s)", len(req.Tools), toolNames(req.Tools))})
		} else {
			s.playbookRequired = false
		}
	}
	if os.Getenv("EINO_DEBUG_WIRE") != "" {
		fmt.Fprintf(os.Stderr, "WIRE with_tools=%v tools=%d tool_choice=%q pending=%v\n",
			withTools, len(req.Tools), req.ToolChoice, s.Playbook != nil && s.Playbook.Pending())
	}
	var full strings.Builder
	var flush strings.Builder
	lastFlush := time.Now()
	var model string

	calls := map[int]*pendingCall{}
	order := []int{}

	flushNow := func() {
		if flush.Len() == 0 {
			return
		}
		s.emit(Event{Kind: KindText, Text: flush.String()})
		flush.Reset()
		lastFlush = time.Now()
	}

	usage, err := s.Pool.Chat(ctx, ref, req, func(ev gateway.StreamEvent) error {
		if ev.Model != "" && model == "" {
			model = ev.Model
			s.emit(Event{Kind: KindInfo, Text: "", Model: model, Arg: ref})
		}
		if ev.Content != "" {
			full.WriteString(ev.Content)
			flush.WriteString(ev.Content)
			if time.Since(lastFlush) > 24*time.Millisecond {
				flushNow()
			}
		}
		for _, tc := range ev.ToolCalls {
			p, ok := calls[tc.Index]
			if !ok {
				p = &pendingCall{}
				calls[tc.Index] = p
				order = append(order, tc.Index)
			}
			if tc.ID != "" {
				p.call.ID = tc.ID
			}
			if tc.Name != "" {
				p.call.Function.Name += tc.Name
			}
			if tc.Arguments != "" {
				p.args.WriteString(tc.Arguments)
			}
		}
		return nil
	})
	flushNow()
	if err != nil {
		return full.String(), nil, usage, model, err
	}

	var out []gateway.ToolCall
	for _, idx := range order {
		p := calls[idx]
		if p == nil {
			continue
		}
		c := p.call
		c.Type = "function"
		c.Function.Arguments = p.args.String()
		if c.Function.Arguments == "" {
			c.Function.Arguments = "{}"
		}
		if c.ID == "" {
			c.ID = fmt.Sprintf("call_%d_%d", time.Now().UnixNano(), idx)
		}
		out = append(out, c)
	}
	return full.String(), out, usage, model, nil
}

func (s *Session) runTool(ctx context.Context, call gateway.ToolCall) {
	name := call.Function.Name
	tool, ok := s.Tools.Get(name)
	if !ok {
		s.appendToolResult(call, "error: unknown tool "+name)
		s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "error", Output: "unknown tool " + name})
		return
	}

	var args map[string]any
	if err := json.Unmarshal([]byte(call.Function.Arguments), &args); err != nil {
		s.appendToolResult(call, "error: bad arguments: "+err.Error())
		s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "error", Output: "bad arguments"})
		return
	}

	start := time.Now()

	// The playbook comes first: after a discovery the only call that may run
	// is a proof on a parameter that was actually found, so a model that
	// invents a parameter is refused here instead of being recorded as a
	// finding. The refusal costs a turn, not a request.
	if s.Playbook != nil && tool.PlanStep {
		if ok, why := s.Playbook.Check(name, args); !ok {
			s.refuse(call, why)
			// A malformed proof attempt is a failed attempt: the model tried to
			// take the step it owes and could not. Two of those, or one of them
			// and a paragraph, and the layer takes the call.
			if name == "sec_proof" {
				s.Playbook.ObserveDecline()
			}
			s.Playbook.ObserveTurn()
			return
		}
	}

	// A security step needs an approved plan before the permission layer is
	// even reached: the plan is the authorization for this specific action.
	stepID := 0
	if s.Sec != nil && tool.PlanStep {
		id, ok := s.gateStep(ctx, call, tool, args)
		if !ok {
			return
		}
		stepID = id
	}

	// Permission first: a change nobody approved never reaches the disk, and a
	// refusal is fed back to the model in words it can act on.
	if s.Policy != nil {
		if paths := mutationPaths(name, args, s.Root); len(paths) > 0 {
			if ok, why := s.Policy.AllowFileChange(name, paths); !ok {
				s.refuse(call, why)
				return
			}
			if s.Policy.DryRun {
				s.previewOnly(call, tool, args, name)
				return
			}
		}
		if name == "run_shell" {
			cmd, _ := args["command"].(string)
			if ok, why := s.Policy.AllowShell(cmd); !ok {
				s.refuse(call, why)
				return
			}
			if s.Policy.DryRun {
				s.Policy.Record(tools.Change{Tool: name, Title: "run " + cmd, Note: "shell command"})
				s.appendToolResult(call, "dry-run: would run `"+cmd+"`. Nothing was executed.")
				s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "dry-run", Output: "would run " + cmd})
				return
			}
		}
	}

	// One whole-tree snapshot per turn, before the first thing that can change
	// anything. The per-file store below covers the declared edits; this covers
	// everything else, including a shell command that writes.
	if s.Shadow != nil && s.Shadow.Available() && s.shadowTurn != s.turn {
		s.shadowTurn = s.turn
		if err := s.Shadow.Commit(s.turn, name); err != nil {
			s.emit(Event{Kind: KindInfo, Text: "could not snapshot the tree before this change: " + err.Error()})
		}
	}

	// Capture the files this call is about to change before it changes them.
	if s.Checkpoints != nil {
		if paths := mutationPaths(name, args, s.Root); len(paths) > 0 {
			if _, err := s.Checkpoints.Snap(name, s.turn, paths); err != nil {
				s.emit(Event{Kind: KindInfo, Text: "could not checkpoint " + strings.Join(paths, ", ") + ": " + err.Error()})
			}
		}
	}
	s.emit(Event{Kind: KindToolStart, ID: call.ID, Name: name, Arg: summarize(name, args, s.Root)})

	auto := s.Auto || contains(s.Cfg.AutoApprove, name)
	// A tool marked NeverAuto is never answered by a flag: the authorization
	// itself is what is being asked about.
	if tool.NeverAuto {
		auto = false
		if s.Policy != nil && !s.Policy.Interactive {
			s.refuseSec(call, humanOnlyRefusal(s.Sec, call.Function.Name+" changes the authorization itself and a flag cannot approve that"))
			return
		}
	}
	// In a non-interactive run, reading is not a change and does not need an
	// answer: a read-only shell command or the test runner may proceed.
	readsOnly := false
	if s.Policy != nil && !s.Policy.Interactive {
		switch name {
		case "run_shell":
			if cmd, _ := args["command"].(string); s.Policy.IsReadOnlyShell(cmd) {
				readsOnly = true
			}
		case "run_tests":
			readsOnly = true
		}
	}
	if tool.NeedsApproval && !auto && !readsOnly && s.Policy != nil && !s.Policy.Interactive {
		// Nothing here can ask a person, so an approval is a refusal with a
		// reason rather than a silent yes.
		why := s.approvalRefusalReason(name)
		s.Policy.Block(name, summarize(name, args, s.Root), why)
		s.refuse(call, why)
		return
	}
	if tool.NeedsApproval && !auto && !readsOnly {
		var appr *tools.Approval
		var err error
		switch {
		case tool.PreviewSec != nil && s.Sec != nil:
			appr, err = tool.PreviewSec(args, s.Root, s.securityHooks())
		case tool.Preview != nil:
			appr, err = tool.Preview(args, s.Root)
		}
		if err != nil {
			s.appendToolResult(call, "error: "+err.Error())
			s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "error", Output: err.Error(), Elapsed: time.Since(start)})
			return
		}
		req := &ApprovalReq{
			ID:    call.ID,
			Tool:  name,
			Reply: make(chan bool, 1),
			Args:  args,
		}
		if appr != nil {
			req.Title = appr.Title
			req.Path = appr.Path
			req.Diff = appr.Diff
			req.Body = appr.Body
			req.Kind = appr.Kind
		}
		if req.Kind == tools.KindApprovalStep {
			req.Choices = true
			req.Choice = make(chan string, 1)
		}
		s.mu.Lock()
		s.approvals[req.ID] = req
		s.mu.Unlock()

		s.emit(Event{Kind: KindApproval, ID: call.ID, Name: name, Approval: req})

		select {
		case okv := <-req.Reply:
			if !okv {
				s.stopPlanOnRefusal()
				s.appendToolResult(call, "user rejected this change; do not retry it without asking")
				s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "rejected", Output: "rejected by user", Elapsed: time.Since(start)})
				return
			}
		case choice := <-req.Choice:
			switch choice {
			case ChoiceAll:
				if s.Plan != nil {
					s.Plan.Auto = true
				}
				_ = s.Sec.RecordApproval(tools.KindApprovalStep, "continue the rest from "+name, true)
			case ChoiceStep:
				_ = s.Sec.RecordApproval(tools.KindApprovalStep, name, true)
			default:
				s.stopPlanOnRefusal()
				s.appendToolResult(call, "user stopped the plan here; do not continue the remaining steps without a new plan")
				s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "rejected", Output: "plan stopped", Elapsed: time.Since(start)})
				return
			}
		case <-ctx.Done():
			s.appendToolResult(call, "cancelled by user")
			s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "error", Output: "cancelled", Elapsed: time.Since(start)})
			return
		case <-time.After(15 * time.Minute):
			s.appendToolResult(call, "no answer from user; change not applied")
			s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "error", Output: "approval timed out", Elapsed: time.Since(start)})
			return
		}
	}

	tc := &tools.Ctx{
		Root:     s.Root,
		Todos:    s.Todos,
		Spawn:    s.spawn,
		SecHooks: s.securityHooks(),
		Cap:      s.Cfg.CapBytes(),
		Emit: func(chunk string) {
			s.emit(Event{Kind: KindToolDelta, ID: call.ID, Name: name, Text: chunk})
		},
	}
	res, err := tool.Run(ctx, args, tc)
	elapsed := time.Since(start)
	if err != nil {
		out := res.Output
		if out == "" {
			out = err.Error()
		}
		// A tool that fails because the turn was cancelled says so. "context
		// canceled" on its own reads like the tool's own fault, and it cost a
		// real debugging session: the tool had done nothing wrong.
		if ctx.Err() != nil {
			out += fmt.Sprintf("\n(the turn ended while this tool was running: %v. Something outside the tool stopped it: a cancel on the turn, not the tool's own timeout.)", ctx.Err())
			s.dumpCancelStacks(name)
		}
		s.appendToolResult(call, "error: "+out)
		s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "error", Output: out, Elapsed: elapsed})
		return
	}
	s.appendToolResult(call, res.Output)
	s.emit(Event{Kind: KindToolEnd, ID: call.ID, Name: name, Status: "ok", Output: res.Output, Elapsed: elapsed})
	if stepID > 0 && s.Plan != nil {
		_ = s.Sec.RecordResult(0, name, sec.Target{Raw: s.secRunTarget, Host: s.secRunTarget}, 0, "ok")
		if left := s.Plan.MarkDone(stepID); left == 0 {
			s.Plan.Stop()
			s.emit(Event{Kind: KindInfo, Text: "plan complete"})
		}
	}
	if s.Playbook != nil {
		s.Playbook.ObserveTurn()
	}
	if name == "write_file" || name == "edit_file" || name == "apply_patch" {
		s.dirty = true
	}
	if name == "todo_write" {
		s.emit(Event{Kind: KindTodo, Todos: s.Todos.Items()})
	}
}

// dumpCancelStacks writes every goroutine's stack to stderr when a tool is
// stopped by a cancelled turn. It is off unless EINO_DEBUG_CTX is set, because a
// stack dump in the middle of a run is noise; but when a cancel comes from
// somewhere unexpected, the stack is the only thing that says where.
func (s *Session) dumpCancelStacks(tool string) {
	if os.Getenv("EINO_DEBUG_CTX") == "" {
		return
	}
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	fmt.Fprintf(os.Stderr, "\n[eino] the turn was cancelled while %s was running; goroutines at that moment:\n%s\n", tool, buf[:n])
}

// shouldVerify is true when the model is about to finish a turn that changed
// files and has not yet been checked against the project's own tests.
func (s *Session) shouldVerify() bool {
	return s.Cfg.VerifyEnabled() && s.dirty && s.verifyRounds < 2
}

// runVerification runs the project's tests and turns the result into the next
// thing the model reads. A coding agent that does not check its own work is
// not a coding agent.
func (s *Session) runVerification(ctx context.Context) (verdict, message string, passed, ran bool) {
	cmd := s.Cfg.VerifyCommand
	source := "configured"
	if cmd == "" {
		cmd, source = tools.DetectTestCommand(s.Root)
	}
	if cmd == "" {
		s.emit(Event{Kind: KindInfo, Text: "no test command found; changes were not verified"})
		return "", "", false, false
	}
	s.emit(Event{Kind: KindInfo, Text: "verifying: " + cmd + " (" + source + ")"})
	out, code, err := tools.RunVerification(ctx, s.Root, cmd)
	if err != nil && out == "" {
		out = err.Error()
	}
	if strings.TrimSpace(out) == "" {
		out = "(no output)"
	}
	if len(out) > 8000 {
		out = out[len(out)-8000:]
	}
	status := "passed"
	if code != 0 {
		status = fmt.Sprintf("failed with exit %d", code)
	}
	verdict = fmt.Sprintf("verification %s: %s", status, cmd)
	message = fmt.Sprintf("Automatic verification after your edits: `%s` %s.\n\n%s\n\n"+
		"If it failed, fix the cause and run the tests again. If it passed, say what you changed and stop.", cmd, status, out)
	return verdict, message, code == 0, true
}

func (s *Session) appendToolResult(call gateway.ToolCall, output string) {
	// The prompt door. Every tool result the model ever sees comes through here,
	// so this is where a secret stops: a cookie, a bearer token, a key in a
	// query string. See internal/redact and the egress test that walks the doors.
	s.add(gateway.Message{
		Role:       "tool",
		ToolCallID: call.ID,
		Name:       call.Function.Name,
		Content:    clamp(redact.Redact(output), 24000),
	})
}

func clamp(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n… truncated"
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// summarize makes a one-line argument preview for the tool block header.
func summarize(name string, args map[string]any, root string) string {
	get := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	switch name {
	case "run_shell":
		return get("command")
	case "read_file", "write_file", "edit_file", "list_dir":
		p := get("path")
		if p == "" {
			p = "."
		}
		return tools.Rel(root, p)
	case "search":
		q := get("pattern")
		if g := get("glob"); g != "" {
			q += "  in " + g
		}
		return q
	}
	b, _ := json.Marshal(args)
	return string(b)
}

// authCooldown is how long a provider with a rejected key is skipped. Long
// enough not to burn a round trip per turn, short enough that a fixed key works
// again without a restart.
const authCooldown = 15 * time.Minute

// cooldownFor is how long a quota-limited model is skipped inside the chain.
func cooldownFor(err error) time.Duration {
	var ae *gateway.APIError
	if errors.As(err, &ae) && ae.RetryAfter > 0 {
		if ae.RetryAfter > 5*time.Minute {
			return 5 * time.Minute
		}
		return ae.RetryAfter
	}
	return 2 * time.Minute
}
