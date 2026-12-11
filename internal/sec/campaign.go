package sec

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// A campaign is the same engagement worked across more than one day. Three
// things have to be true for that to mean anything: the state survives the
// process, the same issue found twice is one finding with two sightings, and
// the numbers a client reads are grouped by the day they happened on.

// Sighting is one time a finding was seen. The first sighting is the finding
// itself; every later proof run on the same issue adds one of these instead of
// a second finding.
type Sighting struct {
	At       string `json:"at"`
	Outcome  string `json:"outcome"`
	AuditSeq int64  `json:"audit_seq,omitempty"`
	// Verdict is the retest verdict the sighting produced, when the class could
	// tell: an effect that is gone is a fix, not a new finding.
	Verdict string `json:"verdict,omitempty"`
	// Note is the one line a reader needs about this sighting.
	Note string `json:"note,omitempty"`
}

// SameIssue says whether two findings are the same problem: the same class, on
// the same target, in the same parameter. The title is not part of the
// identity: a title is written for a reader, and a second run would phrase it
// differently.
func (f Finding) SameIssue(other Finding) bool {
	if !strings.EqualFold(f.Target, other.Target) {
		return false
	}
	// The host is not the endpoint. When both sides carry the full target, the
	// scheme, port and path have to match too, or a proof against one endpoint
	// would be recorded as a sighting of a claim about another one.
	if f.TargetURL != "" && other.TargetURL != "" {
		if !strings.EqualFold(targetIdentity(f.TargetURL), targetIdentity(other.TargetURL)) {
			return false
		}
	}
	if !strings.EqualFold(findingClass(f), findingClass(other)) {
		return false
	}
	if !strings.EqualFold(findingParam(f), findingParam(other)) {
		return false
	}
	// A port and a service are part of what makes two findings the same issue.
	// Without them, port 22 and port 23 on one host collapse into "the same
	// problem seen twice", which is how a scan of two open ports reports one.
	if f.Port != other.Port {
		return false
	}
	if f.Service != "" && other.Service != "" && !strings.EqualFold(f.Service, other.Service) {
		return false
	}
	// Two crawled endpoints on one host are two endpoints, not a sighting.
	if f.TargetURL != "" && other.TargetURL != "" {
		if !strings.EqualFold(targetIdentity(f.TargetURL), targetIdentity(other.TargetURL)) {
			return false
		}
	}
	return true
}

// targetIdentity is a URL reduced to what makes it the same endpoint: scheme,
// host, port and path. The query is dropped because the parameter is compared
// separately, and the fragment never reaches a server.
func targetIdentity(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}

// FindDuplicate returns the finding that already describes this issue.
func (s *Store) FindDuplicate(f Finding) (Finding, bool) {
	all, err := s.All()
	if err != nil {
		return Finding{}, false
	}
	for _, existing := range all {
		if existing.SameIssue(f) {
			return existing, true
		}
	}
	return Finding{}, false
}

// AddOrSight stores a finding, or records a sighting on the finding that already
// describes the same issue. Every scanner result goes through here: a campaign
// runs for days, the same open port answers every morning, and without this the
// store either grows a row a day or silently replaces the old one and loses the
// fact that it was seen again.
//
// The second return value says which happened, so the caller can count sightings
// and new findings separately instead of calling both "stored".
func (s *Store) AddOrSight(f Finding, note string) (Finding, bool, error) {
	if dup, ok := s.FindDuplicate(f); ok {
		at := f.At
		if at == "" {
			at = time.Now().UTC().Format(time.RFC3339)
		}
		sg := Sighting{At: at, Outcome: f.Confidence, AuditSeq: f.Evidence.AuditSeq, Note: note}
		updated, err := s.AddSighting(dup.ID, sg)
		return updated, true, err
	}
	stored, err := s.Add(f)
	return stored, false, err
}

// AddSighting appends one sighting to a stored finding and returns the updated
// record. The finding keeps its id, its title and its first date: a second
// sighting is evidence about the same issue, not a new issue.
func (s *Store) AddSighting(id string, sg Sighting) (Finding, error) {
	all, err := s.All()
	if err != nil {
		return Finding{}, err
	}
	for i := range all {
		if all[i].ID != id {
			continue
		}
		all[i].Sightings = append(all[i].Sightings, sg)
		if err := s.rewrite(all); err != nil {
			return Finding{}, err
		}
		return all[i], nil
	}
	return Finding{}, fmt.Errorf("no finding %s to add a sighting to", id)
}

// DailyRequests counts the requests the engagement sent on one local day. It
// reads the log, not a counter in memory, so a second process on the same day
// sees the same number the first one spent.
func DailyRequests(records []Record, now time.Time, loc *time.Location) int {
	if loc == nil {
		loc = now.Location()
	}
	day := now.In(loc).Format("2006-01-02")
	n := 0
	for _, r := range records {
		if r.Kind != KindRequest {
			continue
		}
		t, err := time.Parse(time.RFC3339, r.At)
		if err != nil {
			continue
		}
		if t.In(loc).Format("2006-01-02") == day {
			n++
		}
	}
	return n
}

// ReportDay is one day of a campaign as the report prints it.
type ReportDay struct {
	Day      string   `json:"day"`
	Runs     int      `json:"runs"`
	Requests int      `json:"requests"`
	Classes  []string `json:"classes,omitempty"`
	// Findings is how many findings were first recorded that day; SeenAgain is
	// how many were met a second time.
	Findings  int `json:"findings"`
	SeenAgain int `json:"seen_again"`
	Retests   int `json:"retests"`
	// Verdicts counts the retest verdicts of that day.
	Verdicts map[string]int `json:"verdicts,omitempty"`
}

// CampaignDays groups the engagement by local day. Every number comes from the
// log, the findings file and the retest log; nothing is estimated from the
// wall clock.
func CampaignDays(records []Record, retests []RetestResult, findings []Finding, loc *time.Location) []ReportDay {
	if loc == nil {
		loc = time.Local
	}
	dayOf := func(s string) string {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return ""
		}
		return t.In(loc).Format("2006-01-02")
	}
	byDay := map[string]*ReportDay{}
	get := func(day string) *ReportDay {
		if day == "" {
			return &ReportDay{}
		}
		if d, ok := byDay[day]; ok {
			return d
		}
		d := &ReportDay{Day: day, Verdicts: map[string]int{}}
		byDay[day] = d
		return d
	}
	seenClass := map[string]map[string]bool{}
	for _, r := range records {
		if r.Tool == retestTool {
			continue
		}
		// Only work creates a day. A refusal is a fact about a day that already
		// has work on it, and an empty row for a day where nothing ran reads as
		// a day of silence rather than a day of refusals.
		switch r.Kind {
		case KindRun:
			day := dayOf(r.At)
			d := get(day)
			d.Runs++
			if a := r.Class; a != "" {
				if seenClass[day] == nil {
					seenClass[day] = map[string]bool{}
				}
				if !seenClass[day][a] {
					seenClass[day][a] = true
					d.Classes = append(d.Classes, a)
				}
			}
		case KindRequest:
			get(dayOf(r.At)).Requests++
		}
	}
	for _, f := range findings {
		get(dayOf(f.At)).Findings++
		for _, sg := range f.Sightings {
			d := get(dayOf(sg.At))
			d.SeenAgain++
		}
	}
	for _, r := range retests {
		d := get(dayOf(r.RetestedAt))
		d.Retests++
		d.Verdicts[r.Verdict]++
	}
	days := make([]ReportDay, 0, len(byDay))
	for _, d := range byDay {
		sort.Strings(d.Classes)
		if len(d.Verdicts) == 0 {
			d.Verdicts = nil
		}
		days = append(days, *d)
	}
	sort.Slice(days, func(i, j int) bool { return days[i].Day < days[j].Day })
	return days
}

// campaignSummary is the one sentence above the day table.
func campaignSummary(days []ReportDay) string {
	if len(days) == 0 {
		return "مفيش أي يوم فيه شغل مسجّل في الـ engagement ده."
	}
	var runs, req, found, again, ret int
	for _, d := range days {
		runs += d.Runs
		req += d.Requests
		found += d.Findings
		again += d.SeenAgain
		ret += d.Retests
	}
	return fmt.Sprintf("الحملة على %d يوم: %d تشغيل، %d طلب، %d نتيجة اتسجلت، %d نتيجة اتشافت تاني، و%d إعادة اختبار.",
		len(days), runs, req, found, again, ret)
}
