package sec

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ProbeTarget is one URL to probe, with the reason it was chosen. A probe that
// follows a port scan must be built from what the scan found: probing port 80
// on a host whose only web service is on 8080 produces a clean-looking zero
// that says nothing about the host.
type ProbeTarget struct {
	URL string
	Why string
}

// webPorts are the ports that are a web service often enough to probe.
var webPorts = map[int]string{
	80: "http", 443: "https", 3000: "http", 5000: "http", 8000: "http",
	8008: "http", 8080: "http", 8081: "http", 8443: "https", 8888: "http",
	9000: "http", 9090: "http", 9200: "http", 9443: "https", 10443: "https",
}

// httpsPorts are the ones that speak TLS by convention.
var httpsPorts = map[int]bool{443: true, 8443: true, 9443: true, 10443: true}

// HTTPProbeTargets turns a probe request into concrete URLs. An explicit URL or
// host:port is used as given. A bare host is resolved against the open ports
// already stored for it; with none stored it is an error, not a guess.
func HTTPProbeTargets(raw string, known []Finding) ([]ProbeTarget, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return nil, fmt.Errorf("no target given")
	}
	if i := strings.Index(target, "://"); i > 0 {
		return []ProbeTarget{{URL: target, Why: "given as a URL"}}, nil
	}
	if host, portStr, err := net.SplitHostPort(target); err == nil {
		port, perr := strconv.Atoi(portStr)
		if perr != nil {
			return nil, fmt.Errorf("target %q has a port that is not a number", target)
		}
		return []ProbeTarget{{URL: schemeFor(port, "") + "://" + host + ":" + portStr,
			Why: fmt.Sprintf("port %d given explicitly", port)}}, nil
	}

	host := target
	seen := map[int]bool{}
	var out []ProbeTarget
	for _, f := range known {
		if f.Port <= 0 || seen[f.Port] {
			continue
		}
		if !strings.EqualFold(f.Target, host) {
			continue
		}
		scheme, ok := webScheme(f.Port, f.Service)
		if !ok {
			continue
		}
		seen[f.Port] = true
		why := fmt.Sprintf("nmap found port %d open", f.Port)
		if f.Service != "" {
			why = fmt.Sprintf("nmap found %s on port %d", f.Service, f.Port)
		}
		out = append(out, ProbeTarget{URL: fmt.Sprintf("%s://%s:%d", scheme, host, f.Port), Why: why})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no open ports are stored for %s, so there is nothing to probe: run nmap_scan on it first, or give a URL with a port such as http://%s:8080/", host, host)
	}
	return out, nil
}

// webScheme decides whether a port is worth an HTTP probe, and with which
// scheme. A service name that says http or ssl wins over the port number.
func webScheme(port int, service string) (string, bool) {
	svc := strings.ToLower(service)
	switch {
	case strings.Contains(svc, "https"), strings.Contains(svc, "ssl"), strings.Contains(svc, "tls"):
		return "https", true
	case strings.Contains(svc, "http"), strings.Contains(svc, "www"), strings.Contains(svc, "proxy"):
		return schemeFor(port, svc), true
	}
	if name, ok := webPorts[port]; ok {
		return name, true
	}
	return "", false
}

func schemeFor(port int, service string) string {
	if httpsPorts[port] || strings.Contains(strings.ToLower(service), "ssl") {
		return "https"
	}
	return "http"
}

// HttpxArgvInput probes a list of URLs read from stdin, so one run covers every
// port the scan found instead of one process per port.
//
// There is deliberately no "-l -": httpx v1.13.1 does not read stdin through
// -l, it prints "[FTL] No input provided" and exits 1. Given no -l and no -u it
// reads stdin, which is what this does.
func HttpxArgvInput(p HttpxParams, t Target) ([]string, error) {
	if t.Host == "" {
		return nil, fmt.Errorf("no host to probe")
	}
	return []string{"-json", "-silent", "-status-code", "-title", "-tech-detect", "-server", "-timeout", "10"}, nil
}
