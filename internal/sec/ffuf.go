package sec

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// FfufParams is one directory-brute run: a base URL with FUZZ where the word
// goes, and the wordlist to put there.
type FfufParams struct {
	Target   string
	Wordlist string
	Ext      string
	Timeout  int
	Threads  int
}

// FfufArgv is the command line, built here so the audit record and the screen
// show the same bytes that ran. -json gives one JSON record per hit on stdout,
// which is the only output shape worth parsing: the pretty format is for people.
func FfufArgv(p FfufParams) ([]string, error) {
	if strings.TrimSpace(p.Target) == "" {
		return nil, fmt.Errorf("ffuf: needs a target")
	}
	if !strings.Contains(p.Target, "FUZZ") {
		return nil, fmt.Errorf("ffuf: the target must contain FUZZ where the word goes")
	}
	if strings.TrimSpace(p.Wordlist) == "" {
		return nil, fmt.Errorf("ffuf: needs a wordlist")
	}
	argv := []string{"-u", p.Target, "-w", p.Wordlist, "-json", "-s"}
	if p.Ext != "" {
		argv = append(argv, "-e", p.Ext)
	}
	if p.Threads > 0 {
		argv = append(argv, "-t", fmt.Sprint(p.Threads))
	}
	if p.Timeout > 0 {
		argv = append(argv, "-timeout", fmt.Sprint(p.Timeout))
	}
	return argv, nil
}

// FfufHit is one path the brute found, as ffuf's -json line reports it.
type FfufHit struct {
	Input       map[string]string `json:"input"`
	Status      int               `json:"status"`
	Length      int               `json:"length"`
	Words       int               `json:"words"`
	Lines       int               `json:"lines"`
	ContentType string            `json:"content_type"`
	URL         string            `json:"url"`
	Redirect    string            `json:"redirectlocation"`
}

// ParseFfufJSONL reads ffuf's -json stream. A line that is not JSON is skipped
// rather than fatal: ffuf prints its banner and its warnings on the same stream,
// and a hit is only ever the line that parses.
func ParseFfufJSONL(out string) ([]FfufHit, error) {
	var hits []FfufHit
	var bad int
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var h FfufHit
		if err := json.Unmarshal([]byte(line), &h); err != nil {
			bad++
			continue
		}
		if h.URL == "" {
			continue
		}
		// ffuf base64-encodes the input values in -json output: "YWRtaW4=" is
		// the word admin. A report that says YWRtaW4= names nothing, so the
		// value is decoded here, once, where it enters the tool.
		for k, v := range h.Input {
			if dec, err := base64.StdEncoding.DecodeString(v); err == nil && isPrintable(dec) {
				h.Input[k] = string(dec)
			}
		}
		delete(h.Input, "FFUFHASH")
		hits = append(hits, h)
	}
	if len(hits) == 0 && bad > 0 {
		return nil, fmt.Errorf("ffuf: %d line(s) looked like JSON and none parsed", bad)
	}
	return hits, nil
}

// FfufObservation turns one hit into the observation the store keeps. The word
// that produced it is kept: without it the operator cannot re-run the one
// request that mattered.
func FfufObservation(h FfufHit, base string) Observation {
	word := h.word()
	title := fmt.Sprintf("%s %s (%d bytes)", h.URL, statusWord(h.Status), h.Length)
	if word != "" {
		title = fmt.Sprintf("%s /%s %s (%d bytes)", base, word, statusWord(h.Status), h.Length)
	}
	tags := []string{"class:recon.path", "http:" + fmt.Sprint(h.Status)}
	if h.ContentType != "" {
		tags = append(tags, "type:"+h.ContentType)
	}
	return Observation{
		Kind:   "http",
		Host:   base,
		URL:    h.URL,
		Title:  title,
		Status: h.Status,
		Detail: fmt.Sprintf("%d bytes, %d words, %d lines, content-type %s", h.Length, h.Words, h.Lines, h.ContentType),
		Raw:    strings.Join(tags, " "),
	}
}

// statusWord names a status the way a person reads it in a list.
func statusWord(code int) string {
	switch code {
	case 200:
		return "ok"
	case 301, 302, 307, 308:
		return "redirect"
	case 401:
		return "auth required"
	case 403:
		return "forbidden"
	case 404:
		return "not found"
	case 500:
		return "server error"
	}
	return fmt.Sprintf("status %d", code)
}

// FfufBase is the URL the brute runs against: the target with FUZZ taken out,
// so the guard checks the host that will actually be hit.
func FfufBase(target string) (string, error) {
	t := strings.TrimSpace(target)
	i := strings.Index(t, "FUZZ")
	if i < 0 {
		return "", fmt.Errorf("ffuf: the target must contain FUZZ where the word goes")
	}
	base := strings.TrimSuffix(t[:i], "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return "", fmt.Errorf("ffuf: the target must be an http(s) URL, got %q", base)
	}
	return base, nil
}

// word is the value that produced the hit: the FUZZ key when it is there,
// because FFUFHASH is noise from the same map.
func (h FfufHit) word() string {
	if v, ok := h.Input["FUZZ"]; ok {
		return v
	}
	for _, v := range h.Input {
		return v
	}
	return ""
}

// isPrintable keeps a decoded value only when it is text: a binary body that
// happens to decode as base64 is not a path.
func isPrintable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return len(b) > 0
}

// FfufHitLine is one hit as a person reads it: the word, the status and the
// size, in that order.
func FfufHitLine(h FfufHit) string {
	return fmt.Sprintf("%-24s %-12s %6d bytes", "/"+h.word(), statusWord(h.Status), h.Length)
}

// EnsureWordlist writes the built-in common list once, under the user's EINO
// home, and returns its path. A brute whose wordlist cannot be named later is a
// brute whose result cannot be reproduced, so the list lives with the tool.
func EnsureWordlist() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".eino", "wordlists")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "common.txt")
	if st, err := os.Stat(path); err == nil && st.Size() > 0 {
		return path, nil
	}
	if err := os.WriteFile(path, []byte(builtinWords), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// builtinWords is the list the tool ships with: the paths that answer on most
// web apps, small enough to run in seconds. It is not a substitute for a real
// wordlist, and the tool prints which one it used.
const builtinWords = `admin
api
app
assets
backup
backups
bin
blog
cgi-bin
config
console
css
dashboard
data
db
debug
docs
download
downloads
files
fonts
graphql
health
home
images
img
index
internal
js
login
logs
metrics
old
phpinfo.php
private
public
robots.txt
server-status
settings
setup
sitemap.xml
static
status
swagger
temp
test
tests
tmp
upload
uploads
user
users
v1
v2
vendor
web
wp-admin
wp-login.php
`
