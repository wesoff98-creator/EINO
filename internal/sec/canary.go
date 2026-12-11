package sec

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// A canary is the only file this tool ever writes to a target host, and it
// exists for one reason: a traversal read proves nothing unless the file it read
// could not have been produced by the page itself. So the tool plants a file
// with a random token and then asks the target to read it back.
//
// Writing to a target is a capability, not a habit. It is off by default, it is
// granted per engagement by a named field in the signed scope, it happens at
// exactly one shape of path with exactly one shape of content, and every plant
// and every cleanup is a line in the audit chain. Nothing here can write
// anywhere else: the path is derived by this file, checked against its own
// pattern before the write, and an existing file is never overwritten.

// CanaryDir is the only directory a canary may live in.
func CanaryDir() string { return filepath.Join(os.TempDir(), "eino-canary") }

var canaryName = regexp.MustCompile(`^eino-canary-[0-9a-f]{12}\.txt$`)

// Canary is one planted file: where it is, the relative payload that reaches it
// from a target at a given depth, and the hash of its token (never the token).
type Canary struct {
	Path      string `json:"path"`
	Payload   string `json:"payload"`
	TokenHash string `json:"token_sha256"`
	Size      int    `json:"size"`
	At        string `json:"at"`
}

// TokenHash is what goes into the log and the report. The token itself is the
// only thing that proves a read, so it lives in memory for the length of the
// proof and in the planted file, and nowhere else.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// AllowsCanaryWrite is the capability check. A scope that does not name the
// capability refuses with its own code, so the refusal is a line in the log like
// every other refusal rather than a missing feature.
func (g *Guard) AllowsCanaryWrite() error {
	if g == nil || g.Scope == nil {
		return g.refuse(CodeNoScope, "no engagement is loaded, so no canary can be planted", "")
	}
	if !g.Scope.Confirmed {
		return g.refuse(CodeUnconfirmed, "the scope is a draft; nothing runs until a person confirms it", "")
	}
	if !g.Scope.CanaryWrite {
		return g.refuse(CodeCanaryNotGranted,
			"this engagement's scope does not grant canary_write: planting a file on a target is a capability, and this signature did not name it", "")
	}
	return nil
}

// CanaryPayloadFor is the relative path a traversal proof sends from a page at
// the given depth. It is derived from the target, never typed by a model.
func CanaryPayloadFor(depth int, name string) string {
	if depth < 1 {
		depth = 1
	}
	if depth > 12 {
		depth = 12
	}
	return strings.Repeat("../", depth) + strings.TrimPrefix(filepath.Join(CanaryDir(), name), "/")
}

// CanaryDepthFor is how many directories a payload climbs for this URL: one per
// path segment, plus three to get out of the directory the server treats as its
// root. It is derived, never typed by a model, and the number that was used goes
// into the proof record so a miss can be read back instead of guessed at.
func CanaryDepthFor(rawURL string) int {
	depth := 3
	if u, err := url.Parse(rawURL); err == nil {
		for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
			if seg != "" {
				depth++
			}
		}
	}
	if depth > 12 {
		depth = 12
	}
	return depth
}

// PlantCanary writes one canary file and returns it. The caller has already
// passed AllowsCanaryWrite; this function checks the capability and the path
// shape again, because a check in one place and a write in another is how a
// write escapes.
func PlantCanary(g *Guard, eng *Eng, depth int, reason string) (Canary, error) {
	if err := g.AllowsCanaryWrite(); err != nil {
		if eng != nil {
			_ = eng.RecordRefusal("canary", "", Target{}, TechWeb, err.Error())
		}
		return Canary{}, err
	}
	raw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		return Canary{}, err
	}
	name := "eino-canary-" + hex.EncodeToString(raw) + ".txt"
	if !canaryName.MatchString(name) {
		return Canary{}, fmt.Errorf("canary: %q is not the canary name pattern", name)
	}
	path := filepath.Join(CanaryDir(), name)
	if err := checkCanaryPath(path); err != nil {
		return Canary{}, err
	}
	if err := os.MkdirAll(CanaryDir(), 0o755); err != nil {
		return Canary{}, err
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return Canary{}, err
	}
	content := "EINO-CANARY-" + hex.EncodeToString(token) + "\n"
	// O_EXCL: an existing file is never overwritten, whoever put it there.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return Canary{}, fmt.Errorf("canary: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return Canary{}, err
	}
	if err := f.Close(); err != nil {
		return Canary{}, err
	}
	c := Canary{
		Path:      path,
		Payload:   CanaryPayloadFor(depth, name),
		TokenHash: TokenHash(strings.TrimSpace(content)),
		Size:      len(content),
		At:        time.Now().UTC().Format(time.RFC3339),
	}
	if eng != nil {
		if err := eng.RecordCanary(KindCanaryPlant, c, reason); err != nil {
			// A plant nobody can audit is a write nobody can account for.
			_ = os.Remove(path)
			return Canary{}, fmt.Errorf("canary: the plant could not be recorded, so it was removed: %v", err)
		}
	}
	return c, nil
}

// CleanupCanary removes the planted file and records the outcome. A delete that
// fails is recorded as a leftover and returned as an error: a file left on a
// target is something the report has to say, not something to hide.
func CleanupCanary(eng *Eng, c Canary, reason string) error {
	if err := checkCanaryPath(c.Path); err != nil {
		return err
	}
	rerr := os.Remove(c.Path)
	if eng != nil {
		note := reason
		if rerr != nil && !os.IsNotExist(rerr) {
			note = "leftover: " + rerr.Error() + " (" + reason + ")"
		}
		_ = eng.RecordCanary(KindCanaryCleanup, c, note)
	}
	if rerr != nil && !os.IsNotExist(rerr) {
		return fmt.Errorf("canary: the file is still on the target at %s: %v", c.Path, rerr)
	}
	return nil
}

// checkCanaryPath is the one place that decides whether a path is a canary path.
func checkCanaryPath(path string) error {
	if filepath.Clean(filepath.Dir(path)) != filepath.Clean(CanaryDir()) {
		return fmt.Errorf("canary: %s is not inside %s", path, CanaryDir())
	}
	if !canaryName.MatchString(filepath.Base(path)) {
		return fmt.Errorf("canary: %s is not the canary name pattern", filepath.Base(path))
	}
	return nil
}

// CanaryToken reads a planted canary back for the proof that reads it. It only
// ever opens a path that passes the same check.
func CanaryToken(path string) (string, error) {
	if err := checkCanaryPath(path); err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
