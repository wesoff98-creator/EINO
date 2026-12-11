package gateway

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/wesoff98-creator/eino/internal/config"
)

// Probe is the live state of one provider, as shown on the connect screen.
type Probe struct {
	// AuthErr is set when the endpoint answers but rejects the key. Listing
	// models can succeed without a valid key, so this is checked separately.
	AuthErr   string
	Name      string
	Kind      string
	BaseURL   string
	OK        bool
	Err       string
	Latency   time.Duration
	Models    []string
	FreeCount int
	Quotas    []Quota
	Rate      RateInfo
	Checked   time.Time
}

// Pool owns one client per provider and remembers what ran out of quota.
type Pool struct {
	mu        sync.Mutex
	providers []config.Provider
	clients   map[string]*Client
	exhausted map[string]time.Time
	used      map[string]Usage
	probes    map[string]Probe
}

// NewPool builds a pool from config.
func NewPool(cfg *config.Config) *Pool {
	p := &Pool{
		providers: append([]config.Provider(nil), cfg.Providers...),
		clients:   map[string]*Client{},
		exhausted: map[string]time.Time{},
		used:      map[string]Usage{},
		probes:    map[string]Probe{},
	}
	for _, pr := range cfg.Providers {
		p.clients[pr.Name] = NewClient(pr.BaseURL, pr.APIKey)
	}
	return p
}

// Providers lists configured providers.
func (p *Pool) Providers() []config.Provider { return p.providers }

// Client returns the client for a provider name.
func (p *Pool) Client(name string) (*Client, bool) {
	c, ok := p.clients[name]
	return c, ok
}

// Ref resolves a "provider/model" reference into a live client and model id.
func (p *Pool) Ref(ref string) (client *Client, model string, provider string, err error) {
	name, m := config.SplitRef(ref)
	c, ok := p.clients[name]
	if !ok {
		return nil, "", name, errors.New("unknown provider " + name)
	}
	if m == "auto" || m == "" {
		for _, pr := range p.providers {
			if pr.Name == name {
				m = pr.Model
			}
		}
		// A provider saved before it had a real id still says "auto". The
		// probe already learned what it serves, so use that instead of
		// sending the literal word as a model id.
		if m == "" || m == "auto" {
			p.mu.Lock()
			if pr, ok := p.probes[name]; ok && len(pr.Models) > 0 {
				m = pr.Models[0]
			}
			p.mu.Unlock()
		}
		if m == "" {
			m = "auto"
		}
	}
	return c, m, name, nil
}

// Exhausted reports whether a model is inside a known quota cooldown.
func (p *Pool) Exhausted(ref string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, ok := p.exhausted[ref]
	return ok && time.Now().Before(until)
}

// MarkExhausted parks a model until it may have quota again.
func (p *Pool) MarkExhausted(ref string, d time.Duration) {
	if d <= 0 {
		d = 10 * time.Minute
	}
	p.mu.Lock()
	p.exhausted[ref] = time.Now().Add(d)
	p.mu.Unlock()
}

// Cooldown returns how long a model stays parked.
func (p *Pool) Cooldown(ref string) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, ok := p.exhausted[ref]
	if !ok {
		return 0
	}
	d := time.Until(until)
	if d < 0 {
		return 0
	}
	return d
}

// AddUsage accumulates tokens per model reference.
func (p *Pool) AddUsage(ref string, u Usage) {
	p.mu.Lock()
	cur := p.used[ref]
	cur.PromptTokens += u.PromptTokens
	cur.CompletionTokens += u.CompletionTokens
	cur.TotalTokens += u.TotalTokens
	p.used[ref] = cur
	p.mu.Unlock()
}

// Usage returns tokens spent per model reference.
func (p *Pool) Usage() map[string]Usage {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]Usage{}
	for k, v := range p.used {
		out[k] = v
	}
	return out
}

// Chat sends one completion to a specific "provider/model" reference.
func (p *Pool) Chat(ctx context.Context, ref string, req ChatRequest, fn func(StreamEvent) error) (Usage, error) {
	c, model, provider, err := p.Ref(ref)
	if err != nil {
		return Usage{}, err
	}
	req.Model = model
	u, err := c.ChatStream(ctx, req, fn)
	if err == nil {
		p.AddUsage(provider+"/"+model, u)
	}
	return u, err
}

// ProbeAll checks every provider in parallel. This is what the connect screen
// and `eino doctor` both read.
func (p *Pool) ProbeAll(ctx context.Context) []Probe {
	p.mu.Lock()
	provs := append([]config.Provider(nil), p.providers...)
	clients := make(map[string]*Client, len(p.clients))
	for k, v := range p.clients {
		clients[k] = v
	}
	p.mu.Unlock()

	out := make([]Probe, len(provs))
	var wg sync.WaitGroup
	for i, pr := range provs {
		wg.Add(1)
		go func(i int, pr config.Provider) {
			defer wg.Done()
			c := clients[pr.Name]
			pr2 := Probe{Name: pr.Name, Kind: pr.Kind, BaseURL: pr.BaseURL, Checked: time.Now()}
			if c == nil {
				pr2.Err = "no client"
				out[i] = pr2
				return
			}
			cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			lat, err := c.Ping(cctx)
			pr2.Latency = lat
			if err != nil {
				pr2.Err = err.Error()
				out[i] = pr2
				return
			}
			pr2.OK = true
			pr2.Models, _ = c.Models(cctx)
			pr2.FreeCount, _, _ = c.FreeModels(cctx)
			pr2.Quotas, _ = c.Quotas(cctx)
			pr2.Rate = c.Rate()
			model := pr.Model
			if model == "" || model == "auto" {
				if len(pr2.Models) > 0 {
					model = pr2.Models[0]
				}
			}
			if err := c.Check(cctx, model); err != nil {
				pr2.AuthErr = err.Error()
			}
			out[i] = pr2
		}(i, pr)
	}
	wg.Wait()

	p.mu.Lock()
	for _, pr := range out {
		p.probes[pr.Name] = pr
	}
	p.mu.Unlock()
	return out
}

// Probes returns the last probe results, sorted by config order.
func (p *Pool) Probes() []Probe {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Probe, 0, len(p.probes))
	for _, pr := range p.providers {
		if x, ok := p.probes[pr.Name]; ok {
			out = append(out, x)
		}
	}
	return out
}
