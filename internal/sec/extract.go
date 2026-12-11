package sec

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// The runner's one hard problem: a command is a string, and the guard needs a
// target before anything executes. Everything else about running an arbitrary
// binary is plumbing; this is the part that keeps the coverage ledger honest.
//
// The readers are ordered from most explicit to least, and they never guess
// upward. If none of them finds something a guard could check, the command does
// not run: an unrunnable target is a refusal with its own code, not an
// exception to the rule.

// Why a command had no target. These are different problems for the person
// reading them, so they are different sentences.
const (
	// TargetNoFlag means the command named nothing the reader could check.
	TargetNoFlag = "no target could be determined in this command"
	// TargetFlagNeedsValue means a target flag was there with nothing after it.
	TargetFlagNeedsValue = "the command names a target flag with no value after it"
)

// targetFlags are the flags that conventionally carry a target. A flag's value
// is read only when the flag is one of these, so "-o report.txt" is never
// mistaken for a host.
var targetFlags = map[string]bool{
	"-u": true, "--url": true, "--urls": true,
	"-target": true, "--target": true, "--targets": true,
	"-host": true, "--host": true, "--hosts": true,
	"-d": true, "--domain": true, "--domains": true,
	"-h": true, "--hostname": true,
	"-ip": true, "--ip": true, "--ip-address": true,
	"-a": true, "--addr": true, "--address": true,
	"--server": true, "--endpoint": true, "--base-url": true,
}

// ExtractTarget reads a command line and returns the one target a guard can
// check. ok is false when the command does not name one, and why says which
// kind of nothing it was.
func ExtractTarget(argv []string) (raw string, ok bool, why string) {
	if len(argv) == 0 {
		return "", false, "the command is empty"
	}
	args := argv[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		// A URL anywhere on the line is the most explicit thing there is.
		if strings.Contains(a, "://") {
			if u, err := url.Parse(a); err == nil && u.Host != "" {
				return a, true, ""
			}
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, value, hasValue := a, "", false
		if j := strings.IndexByte(a, '='); j > 0 {
			name, value, hasValue = a[:j], a[j+1:], true
		}
		if !targetFlags[name] {
			continue
		}
		if !hasValue {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return "", false, fmt.Sprintf("%s: %s (%s)", TargetFlagNeedsValue, name, a)
			}
			value = args[i+1]
		}
		if strings.TrimSpace(value) != "" {
			return value, true, ""
		}
	}
	// Last reader: a bare host, IP or CIDR that is not attached to a flag.
	for _, a := range args {
		if strings.HasPrefix(a, "-") || strings.Contains(a, "/=") {
			continue
		}
		if looksLikeTarget(a) {
			return a, true, ""
		}
	}
	return "", false, TargetNoFlag
}

// looksLikeTarget is deliberately strict: an IP, a CIDR, or a name with a dot
// in it. A bare word like "scan" or "all" is not a target, and treating it as
// one would send the guard to check something the command never meant.
func looksLikeTarget(s string) bool {
	t := strings.Trim(strings.TrimSpace(s), `"'`)
	if t == "" {
		return false
	}
	if _, err := netip.ParseAddr(t); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(t); err == nil {
		return true
	}
	host := t
	if h, _, err := netSplitHostPort(t); err == nil {
		host = h
	}
	if !strings.Contains(host, ".") {
		return false
	}
	// A file name is not a host. A path or an extension the tool would read is
	// the most common false positive here.
	if strings.ContainsAny(host, "/\\") {
		return false
	}
	for _, ext := range []string{".txt", ".json", ".xml", ".csv", ".yaml", ".yml", ".md", ".log", ".html"} {
		if strings.HasSuffix(strings.ToLower(host), ext) {
			return false
		}
	}
	return true
}

func netSplitHostPort(s string) (host, port string, err error) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 || strings.Contains(s, "://") {
		return "", "", fmt.Errorf("no port")
	}
	if strings.Count(s, ":") > 1 {
		return "", "", fmt.Errorf("looks like ipv6")
	}
	return s[:i], s[i+1:], nil
}

// SplitCommand turns a command line into argv without a shell. It honours single
// and double quotes and backslash escapes, and it refuses a line that would need
// a shell: pipes, redirection, command substitution and backgrounding are not
// features of a runner whose whole point is that every argument is an argument.
func SplitCommand(line string) ([]string, error) {
	var (
		out   []string
		cur   strings.Builder
		quote rune
		esc   bool
		have  bool
	)
	for _, r := range line {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
			have = true
		case r == '\\' && quote != '\'':
			esc = true
		case quote != 0:
			if r == quote {
				quote = 0
				continue
			}
			cur.WriteRune(r)
			have = true
		case r == '\'' || r == '"':
			quote = r
			have = true
		case r == ' ' || r == '\t':
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		case r == '|' || r == ';' || r == '&' || r == '<' || r == '>' || r == '`' || r == '$' || r == '(' || r == ')':
			return nil, fmt.Errorf("this is a shell operator (%q): the runner takes one command and its arguments, not a shell line", r)
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if esc {
		return nil, fmt.Errorf("the command ends with a backslash")
	}
	if quote != 0 {
		return nil, fmt.Errorf("the command has an unclosed quote")
	}
	if have {
		out = append(out, cur.String())
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the command is empty")
	}
	return out, nil
}
