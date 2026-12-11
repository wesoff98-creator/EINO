package sec

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Observation is one fact a scanner reported, with the exact text that says it.
// Everything the tools report is built from these, so a finding can always be
// traced back to a line of output.
type Observation struct {
	Kind    string // port | service | http | endpoint
	Host    string
	Port    int
	Proto   string
	State   string
	Service string
	Product string
	Version string
	// The rest of what nmap's service element says. It is kept apart instead
	// of folded into Product because each field answers a different question:
	// what the software is, which version, what it runs on, and what it is
	// reachable through.
	ExtraInfo string
	OSType    string
	Device    string
	Tunnel    string
	CPE       []string
	URL       string
	Status    int
	Title     string
	Server    string
	Tech      []string
	// The endpoint side: where the URL sits, what it answered with, and where
	// it went. A path with no content type and a path that answers JSON are
	// different findings for whoever has to test them next.
	Scheme        string
	Path          string
	Method        string
	ContentType   string
	ContentLength int
	FinalURL      string
	Redirect      string
	CDN           string
	// Depth is how far the crawler was from its seed when it read this page,
	// and Source says what named it: the seed, a link, or a wordlist word.
	Depth  int
	Source string
	// ParamNames is the inputs a crawled page offered, kept on the observation
	// so the finding says what made the page worth listing.
	ParamNames []string
	Raw        string
	Severity   string
	Detail     string
}

// Params is the input list a crawled page offered.
func (o Observation) Params() []string { return o.ParamNames }

// Key is the identity of an observation, used to keep a retest from turning one
// open port into two findings.
func (o Observation) Key() string {
	switch o.Kind {
	case "port", "service":
		return fmt.Sprintf("%s|%s|%d/%s", o.Kind, o.Host, o.Port, o.Proto)
	case "http", "endpoint":
		return fmt.Sprintf("http|%s|%d", o.URL, o.Status)
	}
	return o.Kind + "|" + o.Host + "|" + o.Raw
}

// Title renders a short human line for the screen and the report.
func (o Observation) Title_() string {
	switch o.Kind {
	case "port", "service":
		t := fmt.Sprintf("%d/%s open", o.Port, o.Proto)
		if o.Service != "" {
			t += " (" + o.Service + ")"
		}
		// The service detail is the difference between "a port is open" and
		// "Werkzeug 2.2.3 is open", and only the second one is actionable.
		if o.Product != "" {
			t += " · " + o.Product
		}
		if o.ExtraInfo != "" {
			t += " (" + o.ExtraInfo + ")"
		}
		return t
	case "http", "endpoint":
		t := fmt.Sprintf("%s → %d", o.URL, o.Status)
		if o.Title != "" {
			t += " " + strconv.Quote(o.Title)
		}
		if o.ContentType != "" {
			t += " · " + o.ContentType
			if o.ContentLength > 0 {
				t += fmt.Sprintf(" %d bytes", o.ContentLength)
			}
		}
		if o.Redirect != "" {
			t += " → " + o.Redirect
		}
		if o.Depth > 0 || o.Source != "" {
			t += fmt.Sprintf(" [%s, depth %d]", o.Source, o.Depth)
		}
		return t
	}
	return o.Kind
}

// nmapRun is the part of nmap's XML we read. Nmap's schema is stable and
// documented; anything not in this struct is ignored rather than guessed at.
type nmapRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
		} `xml:"address"`
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			PortID   int    `xml:"portid,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name      string   `xml:"name,attr"`
				Product   string   `xml:"product,attr"`
				Version   string   `xml:"version,attr"`
				ExtraInfo string   `xml:"extrainfo,attr"`
				OSType    string   `xml:"ostype,attr"`
				Device    string   `xml:"devicetype,attr"`
				Tunnel    string   `xml:"tunnel,attr"`
				Method    string   `xml:"method,attr"`
				Conf      string   `xml:"conf,attr"`
				CPE       []string `xml:"cpe"`
			} `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
	RunStats struct {
		Finished struct {
			Exit   string `xml:"exit,attr"`
			ErrMsg string `xml:"errormsg,attr"`
		} `xml:"finished"`
	} `xml:"runstats"`
}

// ScanError is a scan the tool itself says it did not finish. nmap writes
// valid XML with a runstats element that says the scan failed; reading only
// the port list would turn that failure into "nothing was found", which is the
// silent zero this tool must never produce.
type ScanError struct {
	Tool   string
	Exit   string
	ErrMsg string
}

func (e *ScanError) Error() string {
	msg := strings.Join(strings.Fields(e.ErrMsg), " ")
	if msg == "" {
		msg = "no reason given"
	}
	return fmt.Sprintf("%s reported a failed scan (exit=%q): %s", e.Tool, e.Exit, msg)
}

// ScriptEngine reports whether the failure is the NSE script engine missing.
// Version detection needs it, and a static nmap build does not ship it.
func (e *ScanError) ScriptEngine() bool {
	m := strings.ToLower(e.ErrMsg)
	return strings.Contains(m, "nse_main") || strings.Contains(m, "script engine") || strings.Contains(m, "nse:")
}

// ParseNmapXML turns nmap's XML into observations. It reads only open ports:
// "filtered" is not a finding, it is a fact about the network between here and
// there, and reporting it as a service would be a lie.
func ParseNmapXML(out string) ([]Observation, error) {
	start := strings.Index(out, "<nmaprun")
	if start < 0 {
		return nil, fmt.Errorf("nmap output has no <nmaprun> element; it may not have run")
	}
	end := strings.LastIndex(out, "</nmaprun>")
	if end < 0 {
		return nil, fmt.Errorf("nmap output is truncated: no closing </nmaprun>")
	}
	body := out[start : end+len("</nmaprun>")]
	var run nmapRun
	if err := xml.Unmarshal([]byte(body), &run); err != nil {
		return nil, fmt.Errorf("nmap XML: %v", err)
	}
	if fin := run.RunStats.Finished; fin.Exit != "" && !strings.EqualFold(fin.Exit, "success") {
		return nil, &ScanError{Tool: "nmap", Exit: fin.Exit, ErrMsg: fin.ErrMsg}
	}
	var obs []Observation
	for _, h := range run.Hosts {
		host := ""
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				host = a.Addr
				break
			}
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			// The raw line is what the report quotes as evidence, so it carries
			// every attribute that went into the finding, not only the two that
			// happened to be printed first.
			raw := fmt.Sprintf("<port protocol=%q portid=%q><state state=%q/><service name=%q product=%q version=%q extrainfo=%q ostype=%q devicetype=%q tunnel=%q method=%q conf=%q cpe=%q/></port>",
				p.Protocol, strconv.Itoa(p.PortID), p.State.State, p.Service.Name, p.Service.Product,
				p.Service.Version, p.Service.ExtraInfo, p.Service.OSType, p.Service.Device,
				p.Service.Tunnel, p.Service.Method, p.Service.Conf, p.Service.CPE)
			product := strings.TrimSpace(p.Service.Product + " " + p.Service.Version)
			obs = append(obs, Observation{
				Kind:      "port",
				Host:      host,
				Port:      p.PortID,
				Proto:     p.Protocol,
				State:     p.State.State,
				Service:   p.Service.Name,
				Product:   product,
				Version:   p.Service.Version,
				ExtraInfo: strings.TrimSpace(p.Service.ExtraInfo),
				OSType:    strings.TrimSpace(p.Service.OSType),
				Device:    strings.TrimSpace(p.Service.Device),
				Tunnel:    strings.TrimSpace(p.Service.Tunnel),
				CPE:       append([]string(nil), p.Service.CPE...),
				Raw:       raw,
			})
		}
	}
	return obs, nil
}

// httpxLine is one line of `httpx -json`.
type httpxLine struct {
	URL           string   `json:"url"`
	Input         string   `json:"input"`
	StatusCode    int      `json:"status_code"`
	Title         string   `json:"title"`
	Tech          []string `json:"tech"`
	WebServer     string   `json:"webserver"`
	Host          string   `json:"host"`
	Port          string   `json:"port"`
	Scheme        string   `json:"scheme"`
	Path          string   `json:"path"`
	Method        string   `json:"method"`
	ContentType   string   `json:"content_type"`
	ContentLength int      `json:"content_length"`
	FinalURL      string   `json:"final_url"`
	Location      string   `json:"location"`
	CDNName       string   `json:"cdn_name"`
	Error         string   `json:"error"`
}

// ParseHttpxJSONL reads httpx's JSON lines. A line that does not parse is
// reported rather than skipped silently: half a result set presented as a whole
// one is how a report becomes wrong.
func ParseHttpxJSONL(out string) ([]Observation, error) {
	var obs []Observation
	bad := 0
	var firstBad string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var l httpxLine
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			bad++
			if firstBad == "" {
				firstBad = line
			}
			continue
		}
		if l.URL == "" {
			continue
		}
		host := l.Host
		if host == "" {
			host = l.Input
		}
		path := l.Path
		if path == "" {
			if u, perr := url.Parse(l.URL); perr == nil {
				path = u.RequestURI()
			}
		}
		obs = append(obs, Observation{
			Kind:          "http",
			Host:          host,
			URL:           l.URL,
			Status:        l.StatusCode,
			Title:         strings.TrimSpace(l.Title),
			Server:        strings.TrimSpace(l.WebServer),
			Tech:          l.Tech,
			State:         "open",
			Scheme:        l.Scheme,
			Path:          path,
			Method:        l.Method,
			ContentType:   strings.TrimSpace(l.ContentType),
			ContentLength: l.ContentLength,
			FinalURL:      strings.TrimSpace(l.FinalURL),
			Redirect:      strings.TrimSpace(l.Location),
			CDN:           strings.TrimSpace(l.CDNName),
			Raw:           line,
			Detail:        l.Error,
		})
	}
	if bad > 0 && len(obs) == 0 {
		return obs, fmt.Errorf("httpx produced %d unreadable line(s); first: %s", bad, truncateStr(firstBad, 160))
	}
	if bad > 0 {
		return obs, fmt.Errorf("%d of %d httpx line(s) did not parse; the findings below are from the rest", bad, bad+len(obs))
	}
	return obs, nil
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// riskyServices are ports whose exposure is worth a low-severity finding on its
// own. This is a fact about exposure, not a vulnerability claim: phase 2 does
// not claim vulnerabilities, and the severity says so.
var riskyServices = map[string]string{
	"telnet":        "telnet sends credentials in clear text",
	"ftp":           "ftp is unencrypted",
	"microsoft-ds":  "SMB is exposed",
	"netbios-ssn":   "NetBIOS is exposed",
	"ms-wbt-server": "RDP is exposed",
	"vnc":           "VNC is exposed",
	"redis":         "redis is exposed; it is often unauthenticated",
	"mongodb":       "mongodb is exposed",
	"elasticsearch": "elasticsearch is exposed",
	"mysql":         "mysql is exposed",
	"postgresql":    "postgresql is exposed",
	"smb":           "SMB is exposed",
}

// SeverityOf grades an observation for the store. Everything here is what the
// tool literally reported: an open port is a fact, and an exposed telnet is a
// fact with a reason, not a vulnerability.
func SeverityOf(o Observation) (severity, why string) {
	switch o.Kind {
	case "port", "service":
		if reason, ok := riskyServices[strings.ToLower(o.Service)]; ok {
			return "low", reason
		}
		if o.Port == 23 {
			return "low", "telnet is unencrypted"
		}
		if o.Port == 21 {
			return "low", "ftp is unencrypted"
		}
		return "info", "open port"
	case "http":
		if o.Status >= 500 {
			return "info", "server error on a reachable URL"
		}
		return "info", "HTTP endpoint answered"
	case "endpoint":
		// A crawled page that takes input is not a vulnerability and is not
		// called one. It is the thing the next step has to test, which is why
		// it is worth a row at all.
		if len(o.Params()) > 0 {
			return "info", "page takes input: " + strings.Join(o.Params(), ", ")
		}
		return "info", "page found by the crawl"
	}
	return "info", ""
}

// Rank orders findings for the report: severity first, then confidence, then
// target. It is stable so the same store always prints the same order.
func Rank(fs []Finding) []Finding {
	out := append([]Finding{}, fs...)
	sort.SliceStable(out, func(i, j int) bool {
		si, sj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if si != sj {
			return si > sj
		}
		ci, cj := confidenceRank(out[i].Confidence), confidenceRank(out[j].Confidence)
		if ci != cj {
			return ci > cj
		}
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	}
	return 0
}

func confidenceRank(s string) int {
	switch strings.ToLower(s) {
	case "confirmed":
		return 3
	case "observed":
		return 2
	case "unverified":
		return 1
	}
	return 0
}
