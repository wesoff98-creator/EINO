package sec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// NmapParams is what the model may choose for a port scan. Every field is
// validated and turned into a fixed argv: the model never supplies a raw
// command line, so there is nothing to inject into.
type NmapParams struct {
	Target  string
	Profile string // quick | top | full | ping | custom
	Ports   string // only with profile custom
	Timeout time.Duration
}

// NucleiParams is a template run.
type NucleiParams struct {
	Target   string
	Severity []string
	Tags     []string
	Rate     int
	Timeout  time.Duration
}

// HttpxParams is an HTTP probe.
type HttpxParams struct {
	Target  string
	Timeout time.Duration
}

var severities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true, "unknown": true}

// NmapArgv builds the argument list for a port scan. The profile decides the
// flags; nothing the model wrote reaches argv except the validated host.
func NmapArgv(p NmapParams, t Target) ([]string, error) {
	return NmapArgvMode(p, t, true)
}

// NmapArgvMode builds the same command with or without version detection.
// -sV needs the NSE engine, which a static nmap build does not ship; when that
// is the reason a scan failed, the scan is re-run without it rather than
// reported as a host with no open ports.
func NmapArgvMode(p NmapParams, t Target, versionDetection bool) ([]string, error) {
	prof := strings.ToLower(strings.TrimSpace(p.Profile))
	if prof == "" {
		prof = "top"
	}
	argv := []string{"-oX", "-", "-T3", "-Pn"}
	switch prof {
	case "ping":
		argv = append(argv, "-sn")
	case "quick":
		argv = append(argv, "-F")
		argv = appendVersion(argv, versionDetection)
	case "top":
		argv = appendVersion(argv, versionDetection)
	case "full":
		argv = append(argv, "-p-")
		argv = appendVersion(argv, versionDetection)
	case "custom":
		if !ValidPorts(p.Ports) {
			return nil, fmt.Errorf("profile custom needs ports, like 22,80,443 or 1-1000")
		}
		argv = append(argv, "-p", strings.TrimSpace(p.Ports))
		argv = appendVersion(argv, versionDetection)
	default:
		return nil, fmt.Errorf("unknown nmap profile %q; use quick, top, full, ping or custom", p.Profile)
	}
	return append(argv, t.Host), nil
}

// appendVersion adds version detection when it is usable.
func appendVersion(argv []string, on bool) []string {
	if on {
		return append(argv, "-sV", "--version-light")
	}
	return argv
}

// NmapTechnique is the technique a profile needs from the scope: a ping sweep
// is recon, anything that touches ports is enumeration.
func NmapTechnique(profile string) string {
	if strings.EqualFold(strings.TrimSpace(profile), "ping") {
		return TechRecon
	}
	return TechEnum
}

// NmapPorts is the port list a profile scans, for the scope's port check.
func NmapPorts(p NmapParams) string {
	switch strings.ToLower(strings.TrimSpace(p.Profile)) {
	case "ping":
		return ""
	case "custom":
		return strings.TrimSpace(p.Ports)
	case "quick":
		return "1-10000"
	default:
		return ""
	}
}

// NucleiArgv builds the template run. -duc stops the update check, which on a
// phone is a long stall before the first request.
func NucleiArgv(p NucleiParams, t Target) ([]string, error) {
	argv := []string{"-u", t.URL, "-jsonl", "-silent", "-duc", "-no-color", "-timeout", "10", "-retries", "1"}
	if len(p.Severity) > 0 {
		for _, s := range p.Severity {
			if !severities[strings.ToLower(strings.TrimSpace(s))] {
				return nil, fmt.Errorf("unknown severity %q; use critical, high, medium, low or info", s)
			}
		}
		argv = append(argv, "-severity", strings.Join(lowerAll(p.Severity), ","))
	}
	if len(p.Tags) > 0 {
		if len(p.Tags) > 20 {
			return nil, fmt.Errorf("too many tags: 20 at most")
		}
		for _, tag := range p.Tags {
			if !validTag(tag) {
				return nil, fmt.Errorf("tag %q is not a template tag (letters, digits, dot, dash, underscore)", tag)
			}
		}
		argv = append(argv, "-tags", strings.Join(lowerAll(p.Tags), ","))
	}
	if p.Rate > 0 {
		rate := p.Rate
		if rate > 150 {
			rate = 150
		}
		argv = append(argv, "-rate-limit", strconv.Itoa(rate))
	}
	return argv, nil
}

// HttpxArgv builds the HTTP probe.
func HttpxArgv(p HttpxParams, t Target) ([]string, error) {
	return []string{"-u", t.URL, "-json", "-silent", "-status-code", "-title", "-tech-detect", "-server", "-timeout", "10"}, nil
}

func validTag(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 40 {
		return false
	}
	for _, r := range s {
		ok := r == '-' || r == '_' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func lowerAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, strings.ToLower(strings.TrimSpace(s)))
	}
	return out
}

// NSEMissing is set once a scan has shown that version detection cannot run on
// this nmap. Later scans skip -sV instead of failing and retrying every time.
func (r *Runner) NSEMissing() bool { return r.nseMissing }

// MarkNSEMissing records that version detection is not usable here.
func (r *Runner) MarkNSEMissing() { r.nseMissing = true }

// ProbeNSE asks nmap to do the smallest possible version-detection scan against
// a closed port on loopback. If the NSE engine is missing, nmap says so in its
// own runstats and this reports the reason.
func (r *Runner) ProbeNSE(ctx context.Context) error {
	argv := []string{"-oX", "-", "-sV", "-p", "1", "--host-timeout", "5s", "127.0.0.1"}
	run, err := r.Exec(ctx, "nmap", argv, 20*time.Second)
	if err != nil && run.Exit == 0 && run.Output == "" {
		return err
	}
	if _, perr := ParseNmapXML(run.Output); perr != nil {
		var se *ScanError
		if errors.As(perr, &se) {
			return se
		}
		return perr
	}
	return nil
}

// InstallHints says how to get each tool in Termux. Kept in one place so a
// wrong hint is one edit.
var InstallHints = map[string]string{
	"nmap":   "pkg install nmap",
	"nuclei": "pkg install golang && go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && mv ~/go/bin/nuclei $PREFIX/bin/",
	"httpx":  "pkg install golang && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && mv ~/go/bin/httpx $PREFIX/bin/",
}

// Run is one completed tool invocation: what ran, and what it said.
type Run struct {
	Tool      string
	Argv      []string
	Output    string
	ErrOutput string
	Exit      int
	Elapsed   time.Duration
	Truncated bool
}

// Command is the line a person would type, for the audit log and the screen.
func (r Run) Command() string { return r.Tool + " " + strings.Join(r.Argv, " ") }

// Runner finds and executes a tool binary.
type Runner struct {
	// nseMissing is learned once: a static nmap build has no NSE engine, so
	// version detection fails and every scan would otherwise pay for the
	// failure before falling back.
	nseMissing bool
	// Look is exec.LookPath in production and a stub in tests.
	Look func(string) (string, error)
	// MaxOutput caps captured stdout (default 2 MiB).
	MaxOutput int
}

// Exec runs one tool. A missing binary is an error with the install hint; a
// non-zero exit is not, because scanners exit non-zero on partial results.
func (r *Runner) Exec(ctx context.Context, tool string, argv []string, timeout time.Duration) (Run, error) {
	return r.ExecInput(ctx, tool, argv, "", timeout)
}

// ExecInput runs a tool with stdin, for the tools that take a list of targets
// on stdin. The list is built here, never by the model.
func (r *Runner) ExecInput(ctx context.Context, tool string, argv []string, stdin string, timeout time.Duration) (Run, error) {
	look := r.Look
	if look == nil {
		look = exec.LookPath
	}
	path, err := look(tool)
	if err != nil {
		hint := InstallHints[tool]
		if hint == "" {
			hint = "install it and put it on PATH"
		}
		return Run{Tool: tool, Argv: argv}, fmt.Errorf("%s is not installed or not on PATH; in Termux: %s", tool, hint)
	}
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, path, argv...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	start := time.Now()
	runErr := cmd.Run()
	run := Run{Tool: tool, Argv: argv, Output: out.String(), ErrOutput: errb.String(), Elapsed: time.Since(start)}
	if cmd.ProcessState != nil {
		run.Exit = cmd.ProcessState.ExitCode()
	}
	max := r.MaxOutput
	if max <= 0 {
		max = 2 << 20
	}
	if len(run.Output) > max {
		run.Output = run.Output[:max]
		run.Truncated = true
	}
	if cctx.Err() == context.DeadlineExceeded {
		return run, fmt.Errorf("%s timed out after %s", tool, timeout)
	}
	if runErr != nil && run.Exit == 0 {
		run.Exit = 1
	}
	return run, nil
}

// toolSpec is how a wrapped tool proves it is itself. A name on PATH is not
// evidence: this machine has a python `httpx` that is not the scanner, and
// running it with scanner arguments produces a confusing failure at best.
type toolSpec struct {
	VersionFlag string
	Markers     []string
	// MinMajor is the oldest version whose flags we rely on (0 = any).
	MinMajor int
}

var toolSpecs = map[string]toolSpec{
	"nmap":   {VersionFlag: "--version", Markers: []string{"Nmap version"}},
	"nuclei": {VersionFlag: "-version", Markers: []string{"Nuclei Engine", "nuclei version"}},
	"httpx":  {VersionFlag: "-version", Markers: []string{"projectdiscovery", "ProjectDiscovery"}},
	"ffuf":   {VersionFlag: "-V", Markers: []string{"ffuf"}},
}

// ToolSpec exposes the marker list so doctor and the wrappers agree on one
// definition of "the right program".
func ToolSpec(tool string) (flag string, markers []string, ok bool) {
	sp, ok := toolSpecs[tool]
	return sp.VersionFlag, sp.Markers, ok
}

// Verified is a tool that has proved it is the program we think it is.
// versionPattern is what a version looks like. A tool's -version output starts
// with a banner, not a version: httpx prints ASCII art and nmap prints a blank
// line, so the first line is the wrong answer.
var versionPattern = regexp.MustCompile(`\d+\.\d+`)

// VersionLine picks the line of a tool's version output that carries a
// version, preferring one that also names the tool.
func VersionLine(tool, out string) string {
	fallback := ""
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || !versionPattern.MatchString(l) {
			continue
		}
		if strings.Contains(strings.ToLower(l), strings.ToLower(tool)) {
			return l
		}
		if fallback == "" {
			fallback = l
		}
	}
	if fallback != "" {
		return fallback
	}
	return firstLine(out)
}

type Verified struct {
	Tool    string
	Path    string
	Version string
}

// Verify runs the tool's own version flag and matches a marker only that tool
// prints. It is the collision check, and every wrapper calls it before a scan.
func (r *Runner) Verify(ctx context.Context, tool string) (Verified, error) {
	sp, ok := toolSpecs[tool]
	if !ok {
		return Verified{}, fmt.Errorf("%s has no version check defined; refusing to run a tool I cannot identify", tool)
	}
	look := r.Look
	if look == nil {
		look = exec.LookPath
	}
	path, err := look(tool)
	if err != nil {
		hint := InstallHints[tool]
		if hint == "" {
			hint = "install it and put it on PATH"
		}
		return Verified{}, fmt.Errorf("%s is not installed or not on PATH; in Termux: %s", tool, hint)
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, path, sp.VersionFlag).CombinedOutput()
	text := string(out)
	for _, m := range sp.Markers {
		if strings.Contains(text, m) {
			return Verified{Tool: tool, Path: path, Version: VersionLine(tool, text)}, nil
		}
	}
	got := VersionLine(tool, text)
	if got == "" {
		got = "no version output"
	}
	return Verified{}, fmt.Errorf("%s on PATH is not %s (%s): %s", path, tool, sp.VersionFlag+" said", truncateStr(got, 120))
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i > 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}
