package secui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/wesoff98-creator/eino/internal/sec"
)

// Engagement is one row of the list an operator starts from: what it is, what
// it authorized, and when a person put their name on it.
type Engagement struct {
	Name         string
	Dir          string
	Targets      string
	Window       string
	AuthorizedBy string
	SignedAt     string
	Signed       bool
	Findings     int
	Runs         int
	AuditHead    string
	LastAt       string
}

// LoadEngagements reads every engagement directory under root, plus any extra
// directory that is already open, so the list always holds the one in use.
func LoadEngagements(root string, extra ...string) []Engagement {
	seen := map[string]bool{}
	var dirs []string
	if entries, err := os.ReadDir(root); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			p := filepath.Join(root, e.Name())
			if fileExists(sec.ScopePathFor(p)) || fileExists(filepath.Join(p, "scope.draft.json")) {
				dirs = append(dirs, p)
			}
		}
	}
	for _, d := range extra {
		if d != "" && !contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	var out []Engagement
	for _, d := range dirs {
		if seen[d] {
			continue
		}
		seen[d] = true
		e := Engagement{Dir: d, Name: filepath.Base(d)}
		var sc struct {
			Engagement   string   `json:"engagement"`
			Targets      []string `json:"targets"`
			StartsAt     string   `json:"starts_at"`
			EndsAt       string   `json:"ends_at"`
			Confirmed    bool     `json:"confirmed"`
			ConfirmedBy  string   `json:"confirmed_by"`
			ConfirmedAt  string   `json:"confirmed_at"`
			AuthorizedBy string   `json:"authorized_by"`
		}
		path := sec.ScopePathFor(d)
		if !fileExists(path) {
			path = filepath.Join(d, "scope.draft.json")
		}
		if b, err := os.ReadFile(path); err == nil {
			if json.Unmarshal(b, &sc) == nil {
				if sc.Engagement != "" {
					e.Name = sc.Engagement
				}
				e.Targets = strings.Join(sc.Targets, ", ")
				e.Window = sc.StartsAt + " → " + sc.EndsAt
				e.Signed = sc.Confirmed
				e.AuthorizedBy = sc.ConfirmedBy
				if e.AuthorizedBy == "" {
					e.AuthorizedBy = sc.AuthorizedBy
				}
				e.SignedAt = sc.ConfirmedAt
			}
		}
		if recs, err := sec.ReadRecords(sec.AuditPathFor(d)); err == nil && len(recs) > 0 {
			e.AuditHead = recs[len(recs)-1].Hash
			e.LastAt = recs[len(recs)-1].At
			for _, r := range recs {
				if r.Kind == sec.KindResult {
					e.Runs++
				}
			}
		}
		if st, err := sec.OpenStore(sec.FindingsPathFor(d)); err == nil {
			if fs, err := st.All(); err == nil {
				e.Findings = len(fs)
			}
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].LastAt > out[j].LastAt })
	return out
}

// ScopeView is everything the scope screen prints: the document a person signs,
// and the record that says they signed it.
type ScopeView struct {
	Dir          string
	Engagement   string
	Targets      []string
	Techniques   []string
	Classes      []string
	StartsAt     string
	EndsAt       string
	AuthorizedBy string
	Signed       bool
	SignedAt     string
	RecordSeq    int64
	RecordHMAC   string
	ScopeSHA     string
	MaxAgeDays   int
	DaysLeft     int
	Notes        string
	Draft        bool
	Deny         []string
	File         string
	Method       string
	Note         string
	RecordAt     string
}

// LoadScope reads the engagement's scope and its authorization record. A draft
// with no signature is a draft, and the screen says so rather than implying a
// permission nobody gave.
func LoadScope(dir string) (ScopeView, error) {
	v := ScopeView{Dir: dir}
	path := sec.ScopePathFor(dir)
	if !fileExists(path) {
		path = filepath.Join(dir, "scope.draft.json")
		v.Draft = true
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return v, err
	}
	v.File = path
	var sc sec.Scope
	if err := json.Unmarshal(b, &sc); err != nil {
		return v, err
	}
	var rec struct {
		AuthorizationRecord struct {
			RecordSeq  int64  `json:"record_seq"`
			RecordHMAC string `json:"record_hmac"`
		} `json:"authorization_record"`
	}
	_ = json.Unmarshal(b, &rec)
	v.Engagement = sc.Engagement
	v.Targets = sc.Targets
	v.Techniques = sc.Techniques
	v.Classes = sc.PayloadClasses
	v.StartsAt, v.EndsAt = sc.StartsAt, sc.EndsAt
	v.AuthorizedBy = sc.AuthorizedBy
	v.Signed = sc.Confirmed
	v.SignedAt = sc.ConfirmedAt
	if sc.ConfirmedBy != "" {
		v.AuthorizedBy = sc.ConfirmedBy
	}
	v.RecordSeq = rec.AuthorizationRecord.RecordSeq
	v.RecordHMAC = rec.AuthorizationRecord.RecordHMAC
	v.Deny = sc.Deny
	sum := sha256.Sum256(b)
	v.ScopeSHA = hex.EncodeToString(sum[:])
	// The authorization ledger holds what the scope file cannot: when the
	// signature was made, over which bytes, and how long it stays valid.
	if lb, err := os.ReadFile(filepath.Join(dir, "authorization.jsonl")); err == nil {
		for _, line := range strings.Split(string(lb), "\n") {
			var a struct {
				At          string `json:"at"`
				Note        string `json:"note"`
				Method      string `json:"method"`
				SignedAt    string `json:"signed_at"`
				ScopeSHA256 string `json:"scope_sha256"`
				MaxAgeDays  int    `json:"max_age_days"`
			}
			if json.Unmarshal([]byte(line), &a) != nil {
				continue
			}
			if a.SignedAt != "" {
				v.SignedAt = a.SignedAt
				v.ScopeSHA = a.ScopeSHA256
			}
			if a.MaxAgeDays > 0 {
				v.MaxAgeDays = a.MaxAgeDays
			}
			v.Method, v.Note, v.RecordAt = a.Method, a.Note, a.At
		}
	}
	if v.SignedAt != "" {
		if t, err := time.Parse(time.RFC3339, v.SignedAt); err == nil && v.MaxAgeDays > 0 {
			v.DaysLeft = int(time.Until(t.AddDate(0, 0, v.MaxAgeDays)).Hours() / 24)
		}
	}
	return v, nil
}

// ExportFile is one artefact the report step wrote.
type ExportFile struct {
	Name     string
	Bytes    int64
	SHA      string
	Sections int
	Mod      string
}

// ExportView is the export screen: what was written, and what is inside it.
type ExportView struct {
	Dir        string
	Engagement string
	Set        string
	Files      []ExportFile
	Findings   int
	Runs       int
	Headline   string
	AuditHd    string
	Command    string
	// FindingsList is what the report carries, so the screen shows the contents
	// and not only the size.
	FindingsList []ExportFinding
}

// ExportFinding is one finding the report carries, as the export screen lists
// it.
type ExportFinding struct {
	ID       string
	Class    string
	Severity string
	Target   string
}

// LoadExport reads the newest report set in the engagement's reports directory.
func LoadExport(dir string) (ExportView, error) {
	v := ExportView{Dir: filepath.Join(dir, "reports")}
	if sc, err := LoadScope(dir); err == nil {
		v.Engagement = sc.Engagement
	}
	v.Command = "eino sec report --dir " + dir + " --lang ar"
	entries, err := os.ReadDir(v.Dir)
	if err != nil {
		return v, nil // no reports yet is a state, not an error
	}
	names := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		names[e.Name()] = true
	}
	// One report set shares a timestamp; show the newest set, not every set.
	newest := ""
	for n := range names {
		if t := stampOf(n); t > newest {
			newest = t
		}
	}
	var list []string
	for n := range names {
		if stampOf(n) == newest {
			list = append(list, n)
		}
	}
	v.Set = newest
	sort.Strings(list)
	for _, n := range list {
		p := filepath.Join(v.Dir, n)
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		f := ExportFile{Name: n, Bytes: st.Size(), Mod: st.ModTime().Format("2006-01-02T15:04:05Z07:00")}
		if b, err := os.ReadFile(p); err == nil {
			sum := sha256.Sum256(b)
			f.SHA = hex.EncodeToString(sum[:])
			text := string(b)
			switch {
			case strings.HasSuffix(n, ".md"):
				f.Sections = strings.Count(text, "\n## ")
				for _, line := range strings.Split(text, "\n") {
					if strings.HasPrefix(line, "# ") {
						v.Headline = strings.TrimPrefix(line, "# ")
						break
					}
				}
			case strings.HasSuffix(n, ".html"):
				f.Sections = strings.Count(text, "<h2")
			}
		}
		v.Files = append(v.Files, f)
	}
	if st, err := sec.OpenStore(sec.FindingsPathFor(dir)); err == nil {
		if fs, err := st.All(); err == nil {
			v.Findings = len(fs)
			for _, f := range fs {
				class := ""
				if f.Proof != nil {
					class = f.Proof.Class
				}
				v.FindingsList = append(v.FindingsList, ExportFinding{ID: f.ID, Class: class, Severity: f.Severity, Target: identityOf(f)})
			}
		}
	}
	if recs, err := sec.ReadRecords(sec.AuditPathFor(dir)); err == nil && len(recs) > 0 {
		v.AuditHd = recs[len(recs)-1].Hash
		for _, r := range recs {
			if r.Kind == sec.KindResult {
				v.Runs++
			}
		}
	}
	return v, nil
}

// stampOf pulls the report's own timestamp out of its file name, so a set is
// the files written by one run.
func stampOf(name string) string {
	i := strings.Index(name, "-")
	if i < 0 {
		return ""
	}
	rest := name[i+1:]
	if j := strings.LastIndex(rest, "."); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// shortHash keeps a hash readable on one line and leaves no doubt it is cut.
func shortHash(h string) string {
	if len(h) <= 16 {
		return h
	}
	return h[:16]
}

// humanBytes is what a person reads, not what a filesystem counts.
func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f kB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// headerFor is the same header the run and finding screens use, for the screens
// that are not about one engagement's chain.
func headerFor(name, sub string, w int) []string {
	line1 := fit(" "+strong.Render("EINO")+"  "+title.Render(name), w)
	line2 := fit(" "+dim.Render(sub), w)
	return []string{line1, line2, rule.Render(strings.Repeat("─", w))}
}

// footerRaw closes a screen with its keys and a chain head, when there is one.
func footerRaw(hint, head, what string, w int) []string {
	out := []string{rule.Render(strings.Repeat("─", w)), fit(" "+dim.Render(hint), w)}
	if head != "" {
		out = append(out, fit(" "+dim.Render(what+" "+short(head)), w))
	}
	return out
}

// RenderEngagements is the screen an operator starts from: every engagement,
// what it authorized, and who put their name on it. Three lines each, because
// a name with no authorization behind it is the one thing this list must never
// hide.
func RenderEngagements(list []Engagement, sel, w, h int) string {
	signed := 0
	for _, e := range list {
		if e.Signed {
			signed++
		}
	}
	sub := fmt.Sprintf("%s · %d signed · %s", plural(len(list), "engagement", "engagements"), signed, plural(len(list)-signed, "draft", "drafts"))
	out := headerFor("engagements", sub, w)
	foot := footerRaw("↑↓ move  ·  enter open  ·  q quit", "", "audit head", w)
	room := h - len(out) - len(foot) - 1
	shown := 0
	for i, e := range list {
		if room < 3 {
			break
		}
		mark := " "
		if i == sel {
			// The same chevron as the palette and the input: one selection
			// glyph everywhere.
			mark = "❯"
		}
		state := "DRAFT, not signed"
		if e.Signed {
			state = "signed " + e.SignedAt
		}
		out = append(out, fit(" "+mark+" "+strong.Render(e.Name)+dim.Render("   "+state), w))
		// The window is already on the row above; a second copy costs the
		// finding count its room and cuts a word in half.
		out = append(out, fit(" "+dim.Render("   "+e.Targets+"  ·  "+plural(e.Findings, "finding", "findings")+"  ·  "+plural(e.Runs, "run", "runs")), w))
		by := e.AuthorizedBy
		if by == "" {
			by = "nobody yet"
		}
		// The directory comes before the timestamps: two engagements can share
		// a name, and only the path tells them apart when the line is cut.
		line := "   by " + by + "  ·  " + e.Dir
		if e.AuditHead != "" {
			line += "  ·  audit head " + short(e.AuditHead)
		}
		if e.LastAt != "" {
			line += "  ·  last work " + e.LastAt
		}
		out = append(out, fit(" "+dim.Render(line), w))
		room -= 3
		shown++
		// A blank line between engagements: two engagements with the same name
		// are told apart by their directory, and only if the rows do not run
		// together.
		if room >= 4 && i < len(list)-1 {
			out = append(out, strings.Repeat(" ", w))
			room--
		}
	}
	if shown < len(list) {
		out = append(out, fit(" "+dim.Render("… "+plural(len(list)-shown, "more engagement", "more engagements")), w))
	}
	// The footer follows the content and the empty rows go below the whole
	// composition. Padding above the footer draws a box around nothing and
	// reads as a screen that failed to load.
	out = append(out, foot...)
	return clampBelow(out, w, h)
}

// pathTail is a path shortened from the left. The tail is the part that
// identifies a directory; the head is the part that does not.
func pathTail(p string, width int) string {
	if width < 8 {
		width = 8
	}
	r := []rune(p)
	if len(r) <= width {
		return p
	}
	return "…" + string(r[len(r)-(width-1):])
}

// clampBelow pads the frame after its last line instead of between the content
// and the footer: a screen that has said everything it has leaves the space
// under itself, not inside itself.
func clampBelow(lines []string, w, h int) string {
	out := make([]string, 0, h)
	for _, l := range lines {
		out = append(out, fit(l, w))
	}
	for len(out) < h {
		out = append(out, "")
	}
	if len(out) > h {
		out = out[:h]
	}
	return strings.Join(out, "\n")
}

// RenderScope is the document screen: what a person is about to put their name
// on, in the order that matters. A screen that lets someone sign without
// reading the targets, the open classes and the window has failed.
func RenderScope(v ScopeView, w, h int) string {
	out := headerFor(v.Engagement, "scope · the document the signature covers", w)
	state := red.Bold(true).Render("DRAFT · NOT SIGNED · nothing here is authorized")
	if v.Signed {
		state = green.Bold(true).Render("SIGNED") + dim.Render("  "+v.SignedAt+"  by "+quote(v.AuthorizedBy))
	}
	out = append(out, fit(" "+state, w))
	out = append(out, rule.Render(strings.Repeat("─", w)))
	if !v.Signed {
		for _, line := range wrap("this scope authorizes nothing until a person runs: eino sec confirm --by <your name>", w-2) {
			out = append(out, fit(" "+dim.Render(line), w))
		}
		out = append(out, fit("", w))
	}

	block := func(name, value string) {
		out = append(out, fit(" "+label.Render(pad(name, 14))+value, w))
	}
	blockWrap := func(name, value string) {
		lines := wrap(value, w-16)
		if len(lines) == 0 {
			lines = []string{""}
		}
		out = append(out, fit(" "+label.Render(pad(name, 14))+lines[0], w))
		for _, extra := range lines[1:] {
			out = append(out, fit(" "+strings.Repeat(" ", 14)+extra, w))
		}
	}
	targets := "none: a scope with no target authorizes nothing"
	if len(v.Targets) > 0 {
		targets = strings.Join(v.Targets, ", ")
	}
	blockWrap("targets", targets)
	if len(v.Deny) > 0 {
		blockWrap("never", strings.Join(v.Deny, ", ")+"  (refused even inside a target)")
	}
	classes := fmt.Sprintf("none named in the draft; confirming opens all %d classes that are not permanently refused", len(sec.DefaultProofClasses()))
	if len(v.Classes) > 0 {
		// "named in this scope", not "open": the open-by-default classes are
		// counted in the table below, and two different counts of the same
		// thing on one screen is how a reader stops trusting both.
		classes = fmt.Sprintf("%d named in this scope: %s", len(v.Classes), strings.Join(v.Classes, ", "))
	}
	// A short terminal keeps the signature record, which is what makes the
	// screen a liability document, and gives up the class list first: the full
	// list is in the scope file either way.
	if h < 30 && len(v.Classes) > 4 {
		classes = fmt.Sprintf("%d named in this scope, starting with %s; the scope file lists all of them",
			len(v.Classes), strings.Join(v.Classes[:4], ", "))
	}
	blockWrap("classes", classes)
	if len(v.Techniques) > 0 {
		blockWrap("work allowed", strings.Join(v.Techniques, ", "))
	}
	block("window", v.StartsAt+" → "+v.EndsAt)
	by := v.AuthorizedBy
	if by == "" {
		by = "nobody named"
	}
	if v.Signed {
		block("signed by", quote(by))
	} else {
		block("signed by", "nobody yet: a draft carries no signature and authorizes nothing")
	}
	if v.Signed {
		// Days left is derived, never a stored literal: it is the window's end
		// date against the clock, so a screen cannot claim 0 days left next to a
		// window that has two weeks to run. With no end date there is no number
		// to give, so the screen says what it does know.
		valid := "no expiry recorded"
		if end, err := time.Parse("2006-01-02", v.EndsAt); err == nil {
			days := int(time.Until(end).Hours() / 24)
			if days < 0 {
				days = 0
			}
			valid = fmt.Sprintf("%s left, ends %s", plural(days, "day", "days"), v.EndsAt)
		} else if v.MaxAgeDays > 0 {
			valid = fmt.Sprintf("%s from signing, %d left", plural(v.MaxAgeDays, "day", "days"), v.DaysLeft)
		}
		block("valid", valid)
		block("record", fmt.Sprintf("seq %d  ·  hmac %s", v.RecordSeq, shortHash(v.RecordHMAC)))
		block("scope sha256", shortHash(v.ScopeSHA))
	}
	if v.Notes != "" {
		blockWrap("notes", v.Notes)
	}

	// What the signature does and does not cover, in one sentence a person can
	// disagree with before they sign.
	out = append(out, fit("", w))
	plain := fmt.Sprintf("This signed scope allows testing only %s, only the classes named above, only between %s and %s, and only as %s.",
		targets, v.StartsAt, v.EndsAt, quote(by))
	if !v.Signed {
		plain = fmt.Sprintf("Signing this would allow testing only %s, only the classes named above, only between %s and %s, and only once a person signs it as themselves.",
			targets, v.StartsAt, v.EndsAt)
	}
	for _, line := range wrap(plain, w-2) {
		out = append(out, fit(" "+line, w))
	}

	// The rest of the screen is the record behind the signature: the file that
	// was signed, and the line in the ledger that says who signed it.
	out = append(out, fit("", w))
	if v.File != "" && h >= 30 {
		block("signed file", v.File)
	}
	if len(v.Deny) > 0 {
		blockWrap("never", strings.Join(v.Deny, ", ")+"  (refused even inside a target)")
	}
	if v.Note != "" && h >= 30 {
		blockWrap("record note", v.Note)
	}
	if v.Signed {
		how := v.Method
		if how == "" {
			how = "typed"
		}
		// The record line is built from the parts it has: a dangling separator
		// reads as a missing value.
		record := fmt.Sprintf("seq %d  ·  %s", v.RecordSeq, how)
		if v.RecordAt != "" {
			record += "  ·  " + v.RecordAt
		}
		block("recorded", record)
		if h >= 30 {
			blockWrap("hmac", v.RecordHMAC+"  (over the scope bytes, with the engagement key)")
			blockWrap("sha256", v.ScopeSHA+"  (the bytes a signature covers)")
		} else {
			blockWrap("hmac", v.RecordHMAC)
			blockWrap("sha256", v.ScopeSHA)
		}
	}
	if h >= 30 {
		// What a grant covers, and the two no grant opens. The rows add up to
		// the catalogue: a table that hides a class without counting it is a
		// table that cannot be audited.
		named := map[string]bool{}
		for _, c := range v.Classes {
			named[strings.ToLower(strings.TrimSpace(c))] = true
		}
		open, granted, refused := len(sec.OpenProofClasses), len(sec.GrantedProofClasses), len(sec.RefusedProofClasses)
		total := open + granted + refused
		var rows []string
		for _, c := range sec.RefusedProofClasses {
			rows = append(rows, "   "+pad(c, 18)+"refused in code: no grant opens it, whatever the scope says")
		}
		for _, c := range sec.GrantedProofClasses {
			state := "not named in this scope, so not granted"
			if named[strings.ToLower(c)] {
				state = "granted by name in this scope"
			}
			rows = append(rows, "   "+pad(c, 18)+state)
		}
		openN := 0
		for _, c := range sec.OpenProofClasses {
			if named[strings.ToLower(c)] {
				openN++
			}
		}
		if openN >= open {
			rows = append(rows, "   every class open by default is also named in this scope")
		} else {
			rows = append(rows, fmt.Sprintf("   the other %s are open by default once a person signs", plural(open-openN, "class", "classes")))
		}
		room := h - len(footerRaw("esc back  ·  x export  ·  q quit", "", "", w)) - len(out) - 3
		if room > 0 {
			out = append(out, fit("", w))
			// The sentence wraps instead of being cut: a fragment that runs into
			// its own continuation is unreadable.
			intro := fmt.Sprintf("what a grant covers: %s in the catalogue, %d open by default, %d granted by name, %d refused in code",
				plural(total, "class", "classes"), open, granted, refused)
			for _, l := range wrap(intro, w-2) {
				out = append(out, fit(" "+dim.Render(l), w))
				room--
			}
			if room >= 1 && len(rows) > room {
				hidden := len(rows) - room + 1
				rows = append(rows[:room-1], fmt.Sprintf("   … %s not shown here; %d rows cover all %d classes",
					plural(hidden, "row", "rows"), len(rows), total))
			}
			for _, r := range rows {
				out = append(out, fit(" "+dim.Render(r), w))
			}
		}
	}

	what := "scope sha256"
	if !v.Signed {
		what = "draft sha256"
	}
	foot := footerRaw("esc back  ·  x export  ·  q quit", v.ScopeSHA, what, w)
	if len(out) > h-len(foot) {
		out = out[:h-len(foot)]
	}
	for len(out) < h-len(foot) {
		out = append(out, strings.Repeat(" ", w))
	}
	out = append(out, foot...)
	return clamp(out, w, h)
}

// RenderExport is the last screen: what was written, where, and what is inside
// it, so nobody sends a file they have not seen the shape of.
func RenderExport(v ExportView, w, h int) string {
	name := v.Engagement
	if name == "" {
		name = "export"
	}
	out := headerFor(name, "export · the report set this engagement wrote", w)
	if len(v.Files) == 0 {
		out = append(out, fit(" "+strong.Render("no report has been written for this engagement yet"), w))
		out = append(out, fit("", w))
		out = append(out, fit(" "+dim.Render("write one: "+v.Command), w))
		foot := footerRaw("esc back  ·  q quit", v.AuditHd, "audit head", w)
		out = append(out, foot...)
		return clampBelow(out, w, h)
	}
	block := func(name, value string) {
		out = append(out, fit(" "+label.Render(pad(name, 14))+value, w))
	}
	blockWrap := func(name, value string) {
		lines := wrap(value, w-16)
		if len(lines) == 0 {
			lines = []string{""}
		}
		out = append(out, fit(" "+label.Render(pad(name, 14))+lines[0], w))
		for _, extra := range lines[1:] {
			out = append(out, fit(" "+strings.Repeat(" ", 14)+extra, w))
		}
	}
	// A path keeps its tail: "…/smooth/eng" names the directory, "2 files in
	// /tm…" names nothing.
	// A path is something the operator may act on, so it wraps rather than
	// being cut.
	blockWrap("report set", fmt.Sprintf("%s  ·  %s in %s", v.Set, plural(len(v.Files), "file", "files"), v.Dir))
	if v.Headline != "" {
		// Prose wraps: a title cut mid-sentence is a title that says less than
		// it knows.
		blockWrap("title", asciiOnly(v.Headline))
	}
	out = append(out, fit("", w))
	out = append(out, fit(" "+dim.Render("format   size       sha256            contents"), w))
	for _, f := range v.Files {
		format := "json"
		switch {
		case strings.HasSuffix(f.Name, ".md"):
			format = "md"
		case strings.HasSuffix(f.Name, ".html"):
			format = "html"
		}
		line := " " + pad(format, 9) + pad(humanBytes(f.Bytes), 11) + pad(shortHash(f.SHA), 18)
		if f.Sections > 0 {
			line += plural(f.Sections, "section", "sections")
		} else {
			line += dim.Render("machine-readable")
		}
		out = append(out, fit(line, w))
	}
	out = append(out, fit("", w))
	blockWrap("carries", fmt.Sprintf("%s, %s, audit head %s", plural(v.Findings, "finding", "findings"), plural(v.Runs, "run", "runs"), v.AuditHd))
	block("written", v.Files[0].Mod)
	// What is inside the file, not only how big it is: the findings the report
	// carries, in the report's own order.
	if len(v.FindingsList) > 0 {
		out = append(out, fit("", w))
		out = append(out, fit(" "+dim.Render("the report carries these findings"), w))
		for _, f := range v.FindingsList {
			out = append(out, fit(" "+dim.Render("   "+pad(f.ID, 12)+pad(f.Class, 20)+pad(strings.ToUpper(f.Severity), 10)+f.Target), w))
		}
	}
	blockWrap("regenerate", v.Command)
	foot := footerRaw("esc back  ·  q quit", v.AuditHd, "audit head", w)
	if len(out) > h-len(foot) {
		out = out[:h-len(foot)]
	}
	// The footer follows the content; the space the export did not need falls
	// below the composition rather than between it and its own footer.
	out = append(out, foot...)
	return clampBelow(out, w, h)
}

// asciiOnly keeps the terminal's own direction out of a report title. The
// report is Arabic; the console is one line of a Latin layout, and mixing the
// two inside one field is what makes a bidi line look like a broken screen.
func asciiOnly(s string) string {
	var b strings.Builder
	lastSpace := false
	for _, r := range s {
		if r < 0x80 {
			b.WriteRune(r)
			lastSpace = r == ' '
			continue
		}
		if !lastSpace {
			b.WriteByte(' ')
			lastSpace = true
		}
	}
	out := strings.Trim(strings.Join(strings.Fields(b.String()), " "), " :·-—")
	if out == "" {
		return "(Arabic title; see the report itself)"
	}
	return out
}

// quote keeps a person's name visibly a name.
func quote(s string) string {
	if strings.TrimSpace(s) == "" {
		return "\"\""
	}
	return "\"" + s + "\""
}
