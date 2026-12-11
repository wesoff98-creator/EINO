package sec

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// The vulnerable version table is operator data, not code. A version range
// hardcoded here would be wrong the week after it was written and nobody would
// know where it came from. The table lives in the engagement's data directory
// and every entry carries the source it came from, so a report can say why a
// version was called vulnerable.

// CVERange is one product's vulnerable versions.
type CVERange struct {
	Product string `json:"product"`
	// Range is the vulnerable range in the form ">=1.0.0 <1.25.3", or a single
	// version "1.2.3" for an exact match.
	Range string `json:"range"`
	// ID is the advisory the range came from (CVE, GHSA, vendor bulletin).
	ID string `json:"id"`
	// Source is where the range was read: a URL or a document name.
	Source string `json:"source"`
	// Severity is the advisory's severity, so a match can be graded.
	Severity string `json:"severity,omitempty"`
}

// CVETable is the loaded table.
type CVETable struct {
	// Generated is when the operator last refreshed it.
	Generated string     `json:"generated"`
	Entries   []CVERange `json:"entries"`
}

// CVEPath is where the table lives inside an engagement directory.
func CVEPath(engDir string) string { return filepath.Join(engDir, "data", "cve-versions.json") }

// LoadCVETable reads the operator's table. A missing file is not an error: it
// means there is no version evidence available, and every version path will say
// so instead of guessing.
func LoadCVETable(path string) (*CVETable, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &CVETable{}, nil
	}
	if err != nil {
		return nil, err
	}
	var t CVETable
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("cve table %s: %w", path, err)
	}
	for i, e := range t.Entries {
		if strings.TrimSpace(e.Product) == "" || strings.TrimSpace(e.Range) == "" {
			return nil, fmt.Errorf("cve table %s: entry %d has no product or range", path, i+1)
		}
	}
	return &t, nil
}

// Match reports the first entry whose product matches and whose range contains
// the version. Matching is case-insensitive on the product, and a version with
// more parts than the range is compared on the parts the range names.
func (t *CVETable) Match(product, version string) (CVERange, bool) {
	v, ok := parseVersion(version)
	if !ok {
		return CVERange{}, false
	}
	entries := append([]CVERange{}, t.Entries...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Product < entries[j].Product })
	for _, e := range entries {
		if !strings.EqualFold(e.Product, product) {
			continue
		}
		if rangeContains(e.Range, v) {
			return e, true
		}
	}
	return CVERange{}, false
}

// rangeContains evaluates ">=1.0.0 <1.25.3", "<1.2.3", "=1.2.3" or "1.2.3".
func rangeContains(rng string, v []int) bool {
	rng = strings.TrimSpace(rng)
	if rng == "" {
		return false
	}
	if !strings.ContainsAny(rng, "<>=") {
		// A bare version is an exact match on the parts it names.
		want, ok := parseVersion(rng)
		return ok && compareParts(v, want) == 0
	}
	for _, clause := range strings.Fields(rng) {
		op := ""
		switch {
		case strings.HasPrefix(clause, ">="), strings.HasPrefix(clause, "<="):
			op = clause[:2]
		case strings.HasPrefix(clause, ">"), strings.HasPrefix(clause, "<"), strings.HasPrefix(clause, "="):
			op = clause[:1]
		default:
			continue
		}
		want, ok := parseVersion(strings.TrimPrefix(clause, op))
		if !ok {
			return false
		}
		c := compareParts(v, want)
		switch op {
		case ">=":
			if c < 0 {
				return false
			}
		case ">":
			if c <= 0 {
				return false
			}
		case "<=":
			if c > 0 {
				return false
			}
		case "<":
			if c >= 0 {
				return false
			}
		case "=":
			if c != 0 {
				return false
			}
		}
	}
	return true
}

func parseVersion(s string) ([]int, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		// A suffix such as "1.24.0-1ubuntu1" compares on the numeric part.
		i := 0
		for i < len(p) && p[i] >= '0' && p[i] <= '9' {
			i++
		}
		if i == 0 {
			return nil, false
		}
		n, err := strconv.Atoi(p[:i])
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// compareParts compares two versions on the shorter length, so a range written
// as 1.25 does not silently miss 1.25.3.
func compareParts(a, b []int) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}
