package secui

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// Load reads the engagement the screens display. Every value comes from the
// engagement's own files: the scope for the header, the audit log for the runs
// and the head, the findings store for what was proven.
func Load(dir string) (*Console, error) {
	eng, err := sec.OpenEng(dir)
	if err != nil {
		return nil, err
	}
	sc := eng.Guard.Scope
	c := &Console{Engagement: sc.Engagement, Targets: sc.Targets}
	c.Window = sc.StartsAt + " → " + sc.EndsAt
	recs, err := sec.ReadRecords(sec.AuditPathFor(dir))
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		c.Audit = append(c.Audit, AuditRow{Seq: r.Seq, Kind: r.Kind, Class: r.Class, Hash: r.Hash, Prev: r.PrevHash})
		if r.Kind == "result" {
			c.Runs = append(c.Runs, Run{Seq: r.Seq, Class: r.Class, Target: r.Target, Outcome: r.Outcome, Requests: r.Requests, URL: r.URL})
		}
	}
	if len(recs) > 0 {
		head := recs[len(recs)-1].Hash
		if len(head) > 12 {
			head = head[:12]
		}
		c.AuditHead = head
	}
	st, err := sec.OpenStore(sec.FindingsPathFor(dir))
	if err != nil {
		return nil, err
	}
	fs, err := st.All()
	if err != nil {
		return nil, err
	}
	c.Findings = fs
	// The retest history and the coverage ledger are what a client asks for
	// next, so the finding screen carries them rather than pointing at a report.
	if rs, rerr := readRetests(dir); rerr == nil {
		c.Retests = rs
	}
	if eng.Guard != nil {
		c.Coverage = sec.BuildCoverage(eng.Guard, recs, fs)
	}
	return c, nil
}

// readRetests loads the engagement's retest history, if it has one.
func readRetests(dir string) ([]sec.RetestResult, error) {
	b, err := os.ReadFile(sec.RetestsPathFor(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []sec.RetestResult
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r sec.RetestResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// LastRetest is the newest retest of one finding, if it was ever retested.
func (c *Console) LastRetest(id string) (sec.RetestResult, bool) {
	for i := len(c.Retests) - 1; i >= 0; i-- {
		if c.Retests[i].FindingID == id {
			return c.Retests[i], true
		}
	}
	return sec.RetestResult{}, false
}

// ClassLine summarises what the ledger says about one class on one target: how
// many times it ran and what was left untested.
func (c *Console) ClassLine(class, target string) string {
	if c.Coverage == nil {
		return ""
	}
	for _, t := range c.Coverage.Targets {
		if !strings.HasPrefix(target, t.Target) && !strings.HasPrefix(t.Target, target) {
			continue
		}
		for _, cell := range t.Cells {
			if cell.Activity != class {
				continue
			}
			// A sentence, not a table row: say what the numbers count, because
			// a reader cannot tell a class's runs from a finding's runs unless
			// the line tells them.
			// "ran twice" for two, "ran 3 times" for the rest, and the count
			// always present: a line that says "ran times" lost its number.
			times := fmt.Sprintf("%d times", cell.Runs)
			switch cell.Runs {
			case 1:
				times = "once"
			case 2:
				times = "twice"
			}
			line := fmt.Sprintf("%s ran %s on this target and spent %s", class, times, plural(cell.Requests, "request", "requests"))
			if n := c.classFindings(class); n > 0 {
				line += "; the engagement holds " + plural(n, "finding", "findings") + " for it"
			} else {
				line += "; it has not produced a finding here"
			}
			return line
		}
	}
	return ""
}

// classFindings counts the findings one class holds in this engagement.
func (c *Console) classFindings(class string) int {
	n := 0
	for _, f := range c.Findings {
		if classOf(f) == class {
			n++
		}
	}
	return n
}

// Finding returns one finding by id, or the newest one when id is empty.
func (c *Console) Finding(id string) (sec.Finding, error) {
	if len(c.Findings) == 0 {
		return sec.Finding{}, fmt.Errorf("this engagement has no findings yet")
	}
	if id == "" {
		return c.Findings[len(c.Findings)-1], nil
	}
	for _, f := range c.Findings {
		if f.ID == id {
			return f, nil
		}
	}
	return sec.Finding{}, fmt.Errorf("no finding %s in this engagement", id)
}
