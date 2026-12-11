package sec

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// A backup is only worth having if a restore is exercised. Two things can go
// wrong with an engagement directory and neither is visible in the files:
//
//   - a file is damaged, so the report quotes something the log does not say;
//   - the log lost its tail, so the chain still verifies and the engagement
//     looks shorter than it was.
//
// The bundle closes the first by carrying a hash per file, and the restore
// closes the second by checking the bundle against the anchor, which lives
// outside the directory and survives the directory being wiped.
//
// The bundle holds the engagement key (authz.key), because a restored
// engagement that cannot sign or verify its own authorization record is not the
// engagement that was backed up. It is written 0600 and it is as sensitive as
// the directory it came from.

// BackupVersion names the bundle format. A restore refuses a version it does
// not know instead of guessing at the layout.
const BackupVersion = "eino-backup-1"

// BackupFile is one file in the bundle, with the hash the restore checks.
type BackupFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// BackupManifest is the bundle's own account of what it holds: the file hashes,
// where the chain stood, and the anchor as it was when the copy was taken.
type BackupManifest struct {
	Version    string       `json:"version"`
	Engagement string       `json:"engagement"`
	CreatedAt  string       `json:"created_at"`
	SourceDir  string       `json:"source_dir"`
	Files      []BackupFile `json:"files"`
	// Records and Head are the chain at copy time. The restore recomputes them
	// from the bundle's own runs.jsonl and refuses a bundle that disagrees with
	// itself.
	Records int64  `json:"records"`
	Head    string `json:"head"`
	// ScopeSHA256 is the hash of the scope file, so a restored engagement can be
	// told apart from one whose scope was swapped.
	ScopeSHA256 string `json:"scope_sha256,omitempty"`
	KeyID       string `json:"key_id,omitempty"`
	Findings    int    `json:"findings"`
	// Anchor is the anchor as it stood at copy time. It is evidence of what the
	// source claimed; the live anchor at the destination is what the restore
	// trusts.
	Anchor *Anchor `json:"anchor,omitempty"`
	Note   string  `json:"note,omitempty"`
}

// engagementFiles lists the files a bundle carries: every regular file under the
// engagement directory, relative and slash-separated.
func engagementFiles(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			// A symlink out of the engagement is not part of it, and following
			// one would put a file from elsewhere into the bundle under this
			// engagement's name.
			return nil
		}
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			return rerr
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(out)
	return out, err
}

// Backup writes one bundle: a gzipped tar of the engagement directory plus a
// manifest. It refuses to copy a chain that does not verify, or a log that is
// shorter than its anchor: a bundle of a damaged engagement restores the damage
// with a clean bill of health attached.
func Backup(dir, out string) (BackupManifest, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return BackupManifest{}, err
	}
	dir = abs
	logBytes, err := os.ReadFile(AuditPathFor(dir))
	if err != nil {
		return BackupManifest{}, fmt.Errorf("backup: %w", err)
	}
	records, head, verr := verifyChain(logBytes)
	if verr != nil {
		return BackupManifest{}, fmt.Errorf("backup: the chain does not verify, so a bundle of it would not restore: %w", verr)
	}
	if _, aerr := ReadAnchor(dir); aerr == nil {
		if _, _, _, verr := VerifyAgainstAnchor(dir); verr != nil {
			return BackupManifest{}, fmt.Errorf("backup: the log does not match its anchor: %w", verr)
		}
	}
	names, err := engagementFiles(dir)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("backup: %w", err)
	}
	files := make(map[string][]byte, len(names))
	m := BackupManifest{
		Version:    BackupVersion,
		Engagement: filepath.Base(dir),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		SourceDir:  dir,
		Records:    records,
		Head:       head,
		KeyID:      KeyIDFor(dir),
		Note:       "carries the engagement key (authz.key): store it as sensitive as the directory it came from",
	}
	for _, name := range names {
		b, rerr := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if rerr != nil {
			return BackupManifest{}, fmt.Errorf("backup: %w", rerr)
		}
		sum := sha256.Sum256(b)
		files[name] = b
		m.Files = append(m.Files, BackupFile{Name: name, Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])})
		if name == "scope.json" {
			m.ScopeSHA256 = hex.EncodeToString(sum[:])
		}
	}
	if f, ok := files["findings.jsonl"]; ok {
		m.Findings = len(nonEmptyLines(f))
	}
	if a, aerr := ReadAnchor(dir); aerr == nil {
		m.Anchor = &a
	}
	if err := writeBundle(out, m, files); err != nil {
		return BackupManifest{}, err
	}
	return m, nil
}

func nonEmptyLines(b []byte) [][]byte {
	var out [][]byte
	for _, line := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(line)) > 0 {
			out = append(out, line)
		}
	}
	return out
}

// writeBundle lays the manifest and the files into one gzipped tar. The
// manifest goes in first so a reader can stop after it.
func writeBundle(path string, m BackupManifest, files map[string][]byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	man, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	man = append(man, '\n')
	entries := []struct {
		name string
		body []byte
	}{{"manifest.json", man}}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entries = append(entries, struct {
			name string
			body []byte
		}{"files/" + name, files[name]})
	}
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.body)), ModTime: time.Now()}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(e.body); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadBundle reads a bundle back: the manifest, and the files it carries with
// every hash checked against it. A file that does not match is a refusal, not a
// warning: a restore that quietly lands a different byte is worse than no
// restore.
func ReadBundle(path string) (BackupManifest, map[string][]byte, error) {
	var m BackupManifest
	f, err := os.Open(path)
	if err != nil {
		return m, nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return m, nil, fmt.Errorf("restore: %s is not a bundle: %w", filepath.Base(path), err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	sawManifest := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, nil, fmt.Errorf("restore: %w", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return m, nil, fmt.Errorf("restore: %w", err)
		}
		switch {
		case hdr.Name == "manifest.json":
			if err := json.Unmarshal(body, &m); err != nil {
				return m, nil, fmt.Errorf("restore: the bundle's manifest is not readable: %w", err)
			}
			sawManifest = true
		case strings.HasPrefix(hdr.Name, "files/"):
			files[strings.TrimPrefix(hdr.Name, "files/")] = body
		default:
			return m, nil, fmt.Errorf("restore: the bundle holds an unexpected entry %q", hdr.Name)
		}
	}
	if !sawManifest {
		return m, nil, fmt.Errorf("restore: the bundle has no manifest, so nothing in it can be checked")
	}
	if m.Version != BackupVersion {
		return m, nil, fmt.Errorf("restore: the bundle is %q and this build reads %q", m.Version, BackupVersion)
	}
	for _, want := range m.Files {
		body, ok := files[want.Name]
		if !ok {
			return m, nil, fmt.Errorf("restore: the manifest lists %s and the bundle does not hold it", want.Name)
		}
		sum := sha256.Sum256(body)
		if got := hex.EncodeToString(sum[:]); got != want.SHA256 {
			return m, nil, fmt.Errorf("restore: %s in the bundle is not the file the manifest describes (%s, manifest says %s)", want.Name, got[:16], want.SHA256[:16])
		}
		if int64(len(body)) != want.Size {
			return m, nil, fmt.Errorf("restore: %s is %d bytes and the manifest says %d", want.Name, len(body), want.Size)
		}
	}
	for name := range files {
		found := false
		for _, want := range m.Files {
			if want.Name == name {
				found = true
				break
			}
		}
		if !found {
			return m, nil, fmt.Errorf("restore: the bundle holds %s and the manifest does not list it", name)
		}
	}
	return m, files, nil
}

// Restore lands a bundle in a directory and then checks what landed: the chain
// recomputed from the restored files, the record count the manifest claims, and
// the anchor that was already at the destination. Anything that disagrees is a
// refusal with the numbers in it.
func Restore(bundle, into string, force bool) (BackupManifest, error) {
	var m BackupManifest
	m, files, err := ReadBundle(bundle)
	if err != nil {
		return m, err
	}
	logBytes, ok := files["runs.jsonl"]
	if !ok {
		return m, fmt.Errorf("restore: the bundle holds no runs.jsonl, so there is no chain to restore")
	}
	records, head, verr := verifyChain(logBytes)
	if verr != nil {
		return m, fmt.Errorf("restore: the bundle's chain does not verify: %w", verr)
	}
	if records != m.Records || head != m.Head {
		return m, fmt.Errorf("restore: the bundle disagrees with itself: its chain ends at %d (%s) and its manifest says %d (%s)", records, head[:12], m.Records, m.Head[:12])
	}
	abs, err := filepath.Abs(into)
	if err != nil {
		return m, err
	}
	into = abs
	// The anchor is the check the bundle cannot carry on its own: an attacker who
	// rebuilds a truncated bundle rebuilds its manifest too, and only the record
	// kept outside the directory knows how long the log was.
	if a, aerr := ReadAnchor(into); aerr == nil {
		if m.Records < a.Seq {
			return m, fmt.Errorf("restore: the bundle holds %d record(s) and the anchor says %d: %d record(s) are missing from the bundle's tail", m.Records, a.Seq, a.Seq-m.Records)
		}
		if m.Records == a.Seq && m.Head != a.Head {
			return m, fmt.Errorf("restore: the bundle has %d record(s) like the anchor but a different head: the chain was rewritten", m.Records)
		}
		if a.KeyID != "" && m.KeyID != "" && a.KeyID != m.KeyID {
			return m, fmt.Errorf("restore: the bundle was written with a different engagement key (anchor %s, bundle %s)", a.KeyID, m.KeyID)
		}
	}
	if ents, rerr := os.ReadDir(into); rerr == nil && len(ents) > 0 && !force {
		return m, fmt.Errorf("restore: %s already holds %d file(s); a restore replaces them, so pass --force if that is what you mean", into, len(ents))
	}
	if err := os.MkdirAll(into, 0o700); err != nil {
		return m, err
	}
	if force {
		// A restore that leaves files behind leaves a directory that is not the
		// engagement the bundle holds, and the next backup would carry them.
		if err := pruneTo(into, m.Files); err != nil {
			return m, err
		}
	}
	for _, want := range m.Files {
		body := files[want.Name]
		path := filepath.Join(into, filepath.FromSlash(want.Name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return m, err
		}
		tmp := path + ".restore-tmp"
		if err := os.WriteFile(tmp, body, 0o600); err != nil {
			return m, err
		}
		if err := os.Rename(tmp, path); err != nil {
			return m, err
		}
	}
	// Read back from disk: what the restore reports is what the directory now
	// holds, not what it intended to write.
	landed, err := os.ReadFile(AuditPathFor(into))
	if err != nil {
		return m, fmt.Errorf("restore: %w", err)
	}
	gotRecords, gotHead, verr := verifyChain(landed)
	if verr != nil {
		return m, fmt.Errorf("restore: the restored chain does not verify: %w", verr)
	}
	if gotRecords != m.Records || gotHead != m.Head {
		return m, fmt.Errorf("restore: the directory holds %d record(s) (%s) and the bundle said %d (%s)", gotRecords, gotHead[:12], m.Records, m.Head[:12])
	}
	if _, aerr := ReadAnchor(into); aerr == nil {
		if _, _, _, verr := VerifyAgainstAnchor(into); verr != nil {
			return m, fmt.Errorf("restore: the restored engagement does not match the anchor: %w", verr)
		}
	}
	return m, nil
}

// pruneTo removes every regular file under dir that the bundle does not hold,
// then every directory it leaves empty. It is only called for a forced restore.
func pruneTo(dir string, keep []BackupFile) error {
	want := make(map[string]bool, len(keep))
	for _, f := range keep {
		want[filepath.FromSlash(f.Name)] = true
	}
	var dirs []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			return rerr
		}
		if d.IsDir() {
			if rel != "." {
				dirs = append(dirs, path)
			}
			return nil
		}
		if want[rel] {
			return nil
		}
		return os.Remove(path)
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		ents, rerr := os.ReadDir(dirs[i])
		if rerr == nil && len(ents) == 0 {
			os.Remove(dirs[i])
		}
	}
	return nil
}

// hashOf is the hex SHA-256 of a body: the same hash the manifest carries.
func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// RestoreNote is the one line an operator needs after a restore: what landed,
// and whether the chain that landed has an anchor to be checked against.
func RestoreNote(dir string, m BackupManifest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "restored %s: %d record(s), chain head %s, %d file(s)\n", m.Engagement, m.Records, ShortHash(m.Head), len(m.Files))
	if a, err := ReadAnchor(dir); err == nil {
		fmt.Fprintf(&b, "anchor: %d record(s) at %s, and the restored chain matches it\n", a.Seq, ShortHash(a.Head))
	} else {
		b.WriteString("anchor: none at this path yet, so the chain is internally consistent but nothing outside it says how long it was\n")
		b.WriteString("run `eino sec anchor write` once the engagement is open again, and keep the receipt off the machine\n")
	}
	return b.String()
}
