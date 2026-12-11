package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/wesoff98-creator/eino/internal/config"
	"github.com/wesoff98-creator/eino/internal/gateway"
)

type connectModel struct {
	cfg     *config.Config
	pool    *gateway.Pool
	probes  []gateway.Probe
	loading bool
	spin    spinner.Model
	width   int
	height  int
	note    string

	adding   bool
	aName    string
	aURL     string
	aKey     string
	focus    int
	testing  bool
	testNote string
}

// addTestMsg carries the result of testing a provider before it is kept.
type addTestMsg struct {
	prov  config.Provider
	probe gateway.Probe
}

// addProviderCmd tests a candidate provider on its own, so a bad one is
// dropped instead of written to the config.
func (m *Model) addProviderCmd(p config.Provider) tea.Cmd {
	return func() tea.Msg {
		tmp := &config.Config{Providers: []config.Provider{p}, Routes: map[string][]string{}}
		pool := gateway.NewPool(tmp)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		probes := pool.ProbeAll(ctx)
		if len(probes) == 0 {
			return addTestMsg{prov: p, probe: gateway.Probe{Name: p.Name, Err: "no probe result"}}
		}
		return addTestMsg{prov: p, probe: probes[0]}
	}
}

func newConnect(cfg *config.Config, pool *gateway.Pool) *connectModel {
	sp := spinner.New()
	sp.Spinner = spinner.Spinner{Frames: []string{"◐", "◓", "◑", "◒"}, FPS: time.Second / 8}
	sp.Style = lipgloss.NewStyle().Foreground(cViolet)
	return &connectModel{cfg: cfg, pool: pool, spin: sp, width: 100, height: 30}
}

func (c *connectModel) resize(w, h int) { c.width, c.height = w, h }

func (m *Model) updateConnect(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.connect.adding {
		return m.updateAdd(msg)
	}
	switch msg.String() {
	case "q", "esc", "ctrl+c":
		m.mode = modeChat
		m.invalidate()
		return m, nil
	case "r":
		m.connect.loading = true
		m.connect.note = ""
		return m, m.probeCmd()
	case "a":
		m.connect.adding = true
		m.connect.aName, m.connect.aURL, m.connect.aKey = "", "", ""
		m.connect.focus = 0
		m.connect.testNote = ""
		m.connect.testing = false
		return m, nil
	case "d":
		m.mode = modeChat
		m.blocks = append(m.blocks, &block{kind: bInfo, text: m.doctorLine()})
		return m, nil
	}
	return m, nil
}

// updateAdd handles the inline add-provider form.
func (m *Model) updateAdd(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	c := m.connect
	switch msg.String() {
	case "esc":
		c.adding, c.testing, c.testNote = false, false, ""
		return m, nil
	case "tab":
		c.focus = (c.focus + 1) % 3
		return m, nil
	case "shift+tab":
		c.focus = (c.focus + 2) % 3
		return m, nil
	case "enter":
		if c.testing {
			return m, nil
		}
		name := strings.TrimSpace(c.aName)
		url := strings.TrimSpace(c.aURL)
		if name == "" || url == "" {
			c.testNote = "name and base URL are both required"
			return m, nil
		}
		p := config.Provider{Name: name, Kind: "custom", BaseURL: url,
			APIKey: strings.TrimSpace(c.aKey), Model: "auto"}
		c.testing = true
		c.testNote = "testing " + url
		return m, m.addProviderCmd(p)
	case "backspace":
		switch c.focus {
		case 0:
			c.aName = dropLast(c.aName)
		case 1:
			c.aURL = dropLast(c.aURL)
		case 2:
			c.aKey = dropLast(c.aKey)
		}
		return m, nil
	}
	if len(msg.Runes) > 0 {
		var sb strings.Builder
		for _, r := range msg.Runes {
			if r >= 32 && r != 127 {
				sb.WriteRune(r)
			}
		}
		switch c.focus {
		case 0:
			c.aName += sb.String()
		case 1:
			c.aURL += sb.String()
		case 2:
			c.aKey += sb.String()
		}
	}
	return m, nil
}

func dropLast(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	return string(r[:len(r)-1])
}

func (m *Model) doctorLine() string {
	ok, bad := 0, 0
	for _, p := range m.connect.probes {
		if p.OK {
			ok++
		} else {
			bad++
		}
	}
	return fmt.Sprintf("doctor: %d reachable, %d unreachable", ok, bad)
}

func section(label string, w int) []string {
	return []string{
		" " + sFaint.Render(strings.ToUpper(label)),
		sFaint.Render(" " + strings.Repeat("─", w-2)),
	}
}

// View renders the provider screen.
func (c *connectModel) View() string {
	w, h := c.width, c.height
	if w < 40 {
		w = 40
	}
	if h < 14 {
		h = 14
	}

	head := " " + sTitle.Render(gSpark+" EINO") + sFaint.Render("  ·  connect providers")
	okCount, badCount := 0, 0
	for _, p := range c.probes {
		if p.OK {
			okCount++
		} else {
			badCount++
		}
	}
	stat := ""
	if c.loading {
		stat = sAmber.Render(c.spin.View())
	} else if w < 72 {
		stat = sGreen.Render(fmt.Sprintf("%d/%d up", okCount, okCount+badCount))
	} else {
		stat = sGreen.Render(fmt.Sprintf("%d detected", okCount)) + sFaint.Render(fmt.Sprintf("  ·  %d unreachable", badCount))
	}
	gap := w - lipgloss.Width(head) - lipgloss.Width(stat) - 1
	if gap < 1 {
		gap = 1
	}
	if lipgloss.Width(head) > w-8 {
		head = " " + sTitle.Render(gSpark+" EINO")
		gap = w - lipgloss.Width(head) - lipgloss.Width(stat) - 1
	}

	lines := []string{
		head + strings.Repeat(" ", gap) + stat + " ",
		sFaint.Render(strings.Repeat("─", w)),
		"",
	}
	if c.adding {
		lines = append(lines, section("add provider", w)...)
		lines = append(lines, "")
		labels := []string{"name", "base url", "api key"}
		vals := []string{c.aName, c.aURL, c.aKey}
		for i, label := range labels {
			cur := "  "
			if i == c.focus {
				cur = sTitle.Render("> ")
			}
			v := vals[i]
			if i == 2 && v != "" {
				v = strings.Repeat("*", len(v))
			}
			if v == "" {
				v = sFaint.Render("-")
			} else {
				v = lipgloss.NewStyle().Foreground(cText).Render(v)
			}
			lines = append(lines, " "+cur+sDim.Render(padRight(label, 10))+v)
		}
		lines = append(lines, "")
		if c.testNote != "" {
			lines = append(lines, "  "+sAmber.Render(truncate(c.testNote, w-4)))
		}
		hint := "enter tests it before keeping it   ·   tab moves   ·   esc cancels"
		if w < 72 {
			// The long hint truncates to "tab move…" on a phone, which hides
			// the one key a person needs to get out of this form.
			hint = "enter tests · tab moves · esc cancels"
		}
		if c.testNote != "" && !c.testing {
			// After a rejection the reason is above; say how to leave and how
			// to try again, in that order.
			hint = "esc closes · enter tests again"
		}
		if c.testing {
			hint = "testing the endpoint..."
		}
		lines = append(lines, "  "+sFaint.Render(truncate(hint, w-4)), "")
	}

	lines = append(lines, section("providers", w)...)
	lines = append(lines, "")

	if c.loading && len(c.probes) == 0 {
		lines = append(lines, "  "+sDim.Render(fmt.Sprintf("checking %d configured providers…", len(c.cfg.Providers))))
	} else {
		for _, p := range c.probes {
			lines = append(lines, c.providerBlock(p, w)...)
			lines = append(lines, "")
		}
	}

	lines = append(lines, section("routing", w)...)
	lines = append(lines, "")
	tasks := []string{config.TaskSmallEdit, config.TaskLongReasoning, config.TaskToolHeavy, config.TaskChat}
	// Four copies of the same chain is what most configs have, and at 52
	// columns four copies push the last one off the screen. Say it once.
	chains := map[string]bool{}
	for _, task := range tasks {
		chains[strings.Join(c.cfg.Chain(task), "|")] = true
	}
	if len(chains) == 1 {
		chain := c.cfg.Chain(tasks[0])
		if w < 72 {
			lines = append(lines, "  "+sDim.Render("all tasks"))
			for i, ref := range chain {
				prefix := "    "
				if i > 0 {
					prefix = "    → "
				}
				lines = append(lines, sFaint.Render(truncate(prefix+ref, w-2)))
			}
		} else {
			lines = append(lines, "  "+sDim.Render(padRight("all tasks", 16))+sFaint.Render(strings.Join(chain, " → ")))
		}
	}
	for _, task := range tasks {
		if len(chains) == 1 {
			break
		}
		chain := c.cfg.Chain(task)
		if w < 72 {
			// A phone frame cannot hold two model ids on one line, and cutting
			// the second one mid-id tells nobody which provider would answer.
			lines = append(lines, "  "+sDim.Render(task))
			for i, ref := range chain {
				prefix := "    "
				if i > 0 {
					prefix = "    → "
				}
				lines = append(lines, sFaint.Render(truncate(prefix+ref, w-2)))
			}
			continue
		}
		lines = append(lines, "  "+sDim.Render(padRight(task, 16))+sFaint.Render(strings.Join(chain, " → ")))
	}

	if c.note != "" {
		lines = append(lines, "", "  "+sAmber.Render(c.note))
	}

	parts := []string{"r rescan", "a add provider", "d doctor", "q back to the chat"}
	if w < 72 {
		// "a add provider" is the one key a person needs here, and the long
		// wording is what does not fit. Shorten it, do not drop it.
		parts = []string{"r rescan", "a add", "q back"}
	}
	foot := " "
	for i, p := range parts {
		cand := foot
		if i > 0 {
			cand += sFaint.Render("   ·   ")
		}
		cand += sFaint.Render(p)
		if lipgloss.Width(cand) > w-1 {
			break
		}
		foot = cand
	}

	if len(lines) > h-3 {
		lines = lines[:h-3]
	}
	for len(lines) < h-3 {
		lines = append(lines, "")
	}
	lines = append(lines, "", foot)

	// The same budget as the chat view: one column of slack, because a line
	// that fills the last column wraps and takes the border with it.
	for i, l := range lines {
		if lipgloss.Width(l) > w-1 {
			lines[i] = lipgloss.NewStyle().MaxWidth(w - 1).Render(l)
		}
	}
	if len(lines) > h-1 {
		lines = lines[:h-1]
	}
	return strings.Join(lines, "\n")
}

func (c *connectModel) providerBlock(p gateway.Probe, w int) []string {
	dot := sGreen.Render(gBullet)
	state := sGreen.Render("connected")
	if !p.OK {
		dot = sFaint.Render(gRing)
		state = sRed.Render("unreachable")
	}
	name := lipgloss.NewStyle().Foreground(cText).Bold(true).Render(p.Name)

	right := state
	if p.OK {
		right = sGreen.Render("connected") + sFaint.Render("   "+fmt.Sprintf("%dms", int(p.Latency.Seconds()*1000)+1))
	}
	left := " " + dot + " " + name
	gap := w - lipgloss.Width(left) - lipgloss.Width(right) - 2
	if gap < 1 {
		gap = 1
	}
	line1 := left + strings.Repeat(" ", gap) + right + " "

	meta := "   " + sDim.Render(p.BaseURL)
	if w < 72 {
		meta = "   " + sDim.Render(truncate(strings.TrimPrefix(strings.TrimPrefix(p.BaseURL, "http://"), "https://"), w-4))
	}
	if p.OK {
		models := fmt.Sprintf("%d models", len(p.Models))
		if p.FreeCount > 0 {
			models += fmt.Sprintf(" · %d free", p.FreeCount)
		}
		meta += "   " + sDim.Render(models)
	} else if p.Err != "" && w >= 72 {
		meta += sFaint.Render("   ·   ") + sRed.Render(truncate(p.Err, max(10, w-46)))
	}

	out := []string{line1, meta}
	if !p.OK && p.Err != "" && w < 72 {
		// A phone frame cannot fit the reason beside the URL, and "401 Inval…"
		// tells nobody anything. Give the reason its own line at full width.
		out = append(out, "   "+sRed.Render(truncate(p.Err, w-4)))
	}

	if p.OK {
		if len(p.Quotas) > 0 {
			for _, q := range p.Quotas {
				if w < 72 {
					out = append(out, c.quotaLineNarrow(q, w)...)
				} else {
					out = append(out, c.quotaLine(q, w))
				}
			}
		} else if p.Rate.LimitTokens > 0 {
			frac := 1 - float64(p.Rate.RemainingTokens)/float64(p.Rate.LimitTokens)
			if w < 72 {
				out = append(out, c.rateLineNarrow(frac, p.Rate.RemainingTokens, p.Rate.LimitTokens, w)...)
			} else {
				out = append(out, "   "+sDim.Render(padRight("auto", 18))+" "+bar(frac, 20)+"  "+
					sDim.Render(padRight(fmt.Sprintf("%d%%", int(frac*100)), 4))+
					sFaint.Render(fmt.Sprintf(" %s of %s tokens left", fmtTokens(p.Rate.RemainingTokens), fmtTokens(p.Rate.LimitTokens))))
			}
		} else {
			out = append(out, "   "+sFaint.Render("quota: this gateway does not report it"))
		}
	}
	return out
}

// rateLineNarrow is the same trade for a provider that reports its budget in
// headers: on a phone the figure is the point and the bar is decoration, so the
// bar goes and the numbers keep their unit.
func (c *connectModel) rateLineNarrow(frac float64, remaining, limit, w int) []string {
	detail := fmt.Sprintf("%d%% used  ·  %s of %s left", int(frac*100), fmtTokens(remaining), fmtTokens(limit))
	return []string{
		"   " + sDim.Render(truncate("auto", w-4)),
		"   " + sFaint.Render(truncate(detail, w-4)),
	}
}

// quotaLineNarrow drops the bar and keeps the numbers, which is what a phone
// screen can actually show without cutting anything off.
func (c *connectModel) quotaLineNarrow(q gateway.Quota, w int) []string {
	detail := fmt.Sprintf("%d%% of %s tokens", int(q.UsedPct*100), fmtTokens(q.Limit))
	if q.ResetInSec > 0 {
		detail += "  ·  resets in " + fmtDur(float64(q.ResetInSec))
	}
	name := truncate(q.Model, w-4)
	out := []string{"   " + sDim.Render(name), "   " + sFaint.Render(detail)}
	return out
}

func (c *connectModel) quotaLine(q gateway.Quota, w int) string {
	frac := q.UsedPct
	detail := fmt.Sprintf("%s / %s tokens", fmtTokens(q.Used), fmtTokens(q.Limit))
	if q.Window != "" {
		detail += "  ·  " + q.Window
	}
	if q.ResetInSec > 0 {
		detail += "  ·  resets in " + fmtDur(float64(q.ResetInSec))
	}
	name := q.Model
	if lipgloss.Width(name) > 18 {
		name = truncate(name, 18)
	}
	return "   " + sDim.Render(padRight(name, 18)) + " " + bar(frac, 20) + "  " +
		sDim.Render(padRight(fmt.Sprintf("%d%%", int(frac*100)), 4)) + sFaint.Render(" "+detail)
}
