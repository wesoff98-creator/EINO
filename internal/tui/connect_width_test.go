package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/wesoff98-creator/eino/internal/agent"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
	"github.com/wesoff98-creator/eino/internal/tools"
)

// newConnectModel is a chat model parked on the provider screen.
func newConnectModel(t *testing.T, w, h int) *Model {
	t.Helper()
	cfg := config.Default()
	cfg.Providers = []config.Provider{
		{Name: "groq", BaseURL: "https://api.groq.com/openai/v1", Model: "openai/gpt-oss-120b"},
		{Name: "localgood", BaseURL: "http://127.0.0.1:20200/v1", Model: "good-model"},
	}
	for _, task := range []string{config.TaskChat, config.TaskSmallEdit, config.TaskLongReasoning, config.TaskToolHeavy} {
		cfg.Routes[task] = []string{"groq/openai/gpt-oss-120b", "localgood/good-model"}
	}
	pool := gateway.NewPool(cfg)
	sess := agent.New(cfg, pool, tools.New(), ".")
	m := New(cfg, pool, sess, ".", "0.1.0")
	m.width, m.height = w, h
	m.mode = modeConnect
	m.connect.resize(w, h)
	m.connect.loading = false
	m.connect.probes = []gateway.Probe{
		{
			Name: "groq", BaseURL: "https://api.groq.com/openai/v1", OK: true,
			Latency: 26 * time.Millisecond, Models: []string{"a", "b", "c"},
			// The shape that got cut: a header-reported budget, no quota report.
			Rate: gateway.RateInfo{LimitTokens: 200000, RemainingTokens: 7900000},
		},
		{
			Name: "localgood", BaseURL: "http://127.0.0.1:20200/v1", OK: true,
			Latency: time.Millisecond, Models: []string{"good-model"},
			Quotas: []gateway.Quota{{Model: "good-model", Limit: 200000, Used: 45000, ResetInSec: 3600, UsedPct: 0.22}},
		},
		{Name: "deadkey", BaseURL: "http://127.0.0.1:20201/v1", OK: false,
			Err: "401 Invalid API key provided for this endpoint"},
	}
	return m
}

// Every frame the provider screen can draw has to fit his terminal. The chat
// view already held this budget; the connect screen did not, and it cut the one
// number the screen exists to show.
func TestConnectScreenFits52ColumnsInEveryState(t *testing.T) {
	cases := []struct {
		name  string
		setup func(m *Model)
		want  []string
	}{
		{
			name:  "listing",
			setup: func(m *Model) {},
			want:  []string{"used", "left"},
		},
		{
			name: "add form open",
			setup: func(m *Model) {
				m.connect.adding = true
				m.connect.aName, m.connect.aURL, m.connect.aKey = "localgood", "http://127.0.0.1:20200/v1", "sk-123"
			},
			want: []string{"esc"},
		},
		{
			name: "add form after a rejected key",
			setup: func(m *Model) {
				m.connect.adding = true
				m.connect.aName, m.connect.aURL, m.connect.aKey = "deadkey", "http://127.0.0.1:20201/v1", "sk-bad"
				m.connect.testNote = "dropped, test failed: 401 Invalid API key provided for this endpoint"
			},
			want: []string{"401", "esc"},
		},
		{
			name: "testing",
			setup: func(m *Model) {
				m.connect.adding = true
				m.connect.testing = true
			},
			want: []string{"testing"},
		},
		{
			name: "still loading",
			setup: func(m *Model) {
				m.connect.loading = true
				m.connect.probes = nil
			},
			want: []string{"checking"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newConnectModel(t, 52, 30)
			tc.setup(m)
			plain := ansiRE.ReplaceAllString(m.View(), "")
			for _, line := range strings.Split(plain, "\n") {
				if w := lipgloss.Width(line); w > 51 {
					t.Errorf("line is %d columns at a 52-column terminal: %q", w, line)
				}
			}
			for _, want := range tc.want {
				if !strings.Contains(plain, want) {
					t.Errorf("the frame never says %q:\n%s", want, plain)
				}
			}
		})
	}
}

// The figure a provider's own headers give must survive on a phone: the unit is
// part of the number, and the bar is what gets dropped instead.
func TestNarrowRateLineKeepsItsUnit(t *testing.T) {
	m := newConnectModel(t, 52, 30)
	plain := ansiRE.ReplaceAllString(m.View(), "")
	if !strings.Contains(plain, "of 200.0k left") && !strings.Contains(plain, "of 200k left") {
		t.Errorf("the rate line lost its unit at 52 columns:\n%s", plain)
	}
	if strings.Contains(plain, "░░░░") {
		t.Errorf("the bar survived on a phone-sized frame and pushed the number out:\n%s", plain)
	}
}

// One chain for every task is the common config. Printed four times it pushed
// the last route off a 30-row phone screen; printed once it fits with room.
func TestOneChainForEveryTaskIsPrintedOnce(t *testing.T) {
	m := newConnectModel(t, 52, 30)
	plain := ansiRE.ReplaceAllString(m.View(), "")
	if n := strings.Count(plain, "all tasks"); n != 1 {
		t.Errorf("the shared chain is printed %d times, want once:\n%s", n, plain)
	}
	for _, ref := range []string{"groq/openai/gpt-oss-120b", "localgood/good-model"} {
		if !strings.Contains(plain, ref) {
			t.Errorf("the chain lost %q:\n%s", ref, plain)
		}
	}
	lines := strings.Split(strings.TrimRight(plain, "\n"), "\n")
	if len(lines) > 30 {
		t.Errorf("the frame is %d rows at a 30-row terminal", len(lines))
	}
}
