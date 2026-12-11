package sec

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A bundle is only worth the restore behind it. These four tests are the whole
// claim: a copy lands the same engagement, a copy that lost its tail is refused,
// a damaged copy is refused, and a restore does not walk over a live engagement.

// backedUpEngagement builds a real engagement with a note, a refusal and a
// finding, anchors it, and returns it with a bundle on disk.
func backedUpEngagement(t *testing.T) (*Eng, string, string, BackupManifest) {
	t.Helper()
	eng, _ := canaryEngagement(t, true)
	if _, err := eng.RecordNoteFrom("127.0.0.1", "http", "the login form looks custom", "the model", NoteOriginModel); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.RecordNote("127.0.0.1", "http", "I checked the header myself", "Ahmed"); err != nil {
		t.Fatal(err)
	}
	if err := eng.RecordRefusal("nmap", "proof.dos", Target{Raw: "127.0.0.1", Host: "127.0.0.1"}, "web", "proof.dos is refused in code"); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(FindingsPathFor(eng.Dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Add(Finding{
		Title: "path traversal on /view", Severity: "high", Confidence: ConfidenceConfirmed,
		Target: "127.0.0.1", Technique: "web", Tool: "eino", At: "2026-12-11T19:00:00Z",
		Evidence: Evidence{Tool: "eino", Argv: []string{"sec", "proof"}, Target: "127.0.0.1",
			Raw: "root:x:0:0", Captured: "2026-12-11T19:00:00Z"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteAnchor(eng.Dir); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "engagement.tar.gz")
	m, err := Backup(eng.Dir, out)
	if err != nil {
		t.Fatal(err)
	}
	return eng, out, m.Head, m
}

func TestABundleRestoresTheEngagementItCopied(t *testing.T) {
	eng, bundle, _, m := backedUpEngagement(t)
	dir := eng.Dir
	before := m.Records
	if before < 3 {
		t.Fatalf("the engagement only wrote %d record(s); the test needs a chain with two notes and a refusal in it", before)
	}
	eng.Close()
	// The directory is gone: a lost laptop, a wiped phone, a deleted folder.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(bundle, dir, false); err != nil {
		t.Fatal(err)
	}

	// The chain that landed verifies, at the length the bundle claimed, and the
	// anchor outside the directory agrees with it.
	landed, err := os.ReadFile(AuditPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	records, _, verr := verifyChain(landed)
	if verr != nil {
		t.Fatalf("the restored chain does not verify: %v", verr)
	}
	if records != before {
		t.Fatalf("restored %d record(s) of %d", records, before)
	}
	if _, _, _, verr := VerifyAgainstAnchor(dir); verr != nil {
		t.Fatalf("the restored engagement does not match its anchor: %v", verr)
	}
	// The notes came back with their origins, so a restored report still says
	// which words a model wrote.
	notes, err := Notes(dir)
	if err != nil {
		t.Fatal(err)
	}
	var model, human bool
	for _, n := range notes {
		switch n.Origin {
		case NoteOriginModel:
			model = true
		case NoteOriginHuman:
			human = true
		}
	}
	if len(notes) != 2 || !model || !human {
		t.Fatalf("the notes did not survive the restore with their origins: %+v", notes)
	}
	// The findings survived, and the scope is the scope that was authorized.
	found, err := readFindings(FindingsPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 {
		t.Fatalf("restored %d finding(s), the engagement had 1", len(found))
	}
	if _, err := LoadScopeFile(ScopePathFor(dir)); err != nil {
		t.Fatalf("the restored scope does not load: %v", err)
	}
	if id := KeyIDFor(dir); id == "" || id != m.KeyID {
		t.Fatalf("the restored engagement key is %q and the bundle recorded %q", id, m.KeyID)
	}
}

func TestARestoreRefusesABundleThatLostItsTail(t *testing.T) {
	eng, bundle, _, m := backedUpEngagement(t)
	dir := eng.Dir
	eng.Close()
	// The attacker's bundle: the last two records cut, and the manifest rebuilt
	// so every hash inside the bundle agrees with itself. This is the case the
	// file hashes cannot catch and the anchor has to.
	m2, files, err := ReadBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	lines := nonEmptyLines(files["runs.jsonl"])
	if len(lines) < 3 {
		t.Fatalf("the chain is too short for this test: %d line(s)", len(lines))
	}
	cut := append([][]byte{}, lines[:len(lines)-2]...)
	newLog := bytes.Join(cut, []byte("\n"))
	newLog = append(newLog, '\n')
	recs, head, verr := verifyChain(newLog)
	if verr != nil {
		t.Fatalf("the cut chain should still verify on its own: %v", verr)
	}
	files["runs.jsonl"] = newLog
	for i := range m2.Files {
		if m2.Files[i].Name == "runs.jsonl" {
			m2.Files[i].Size = int64(len(newLog))
			m2.Files[i].SHA256 = hashOf(newLog)
		}
	}
	m2.Records, m2.Head = recs, head
	if err := writeBundle(bundle, m2, files); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = Restore(bundle, dir, false)
	if err == nil {
		t.Fatal("a bundle two records short restored cleanly")
	}
	if !strings.Contains(err.Error(), "anchor") || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("the refusal does not name the anchor and the missing records: %v", err)
	}
	if !strings.Contains(err.Error(), "2 record") {
		t.Fatalf("the refusal does not say how many records are missing: %v", err)
	}
	// And nothing landed: a refused restore leaves the directory as it found it.
	ents, _ := os.ReadDir(dir)
	if len(ents) != 0 {
		t.Fatalf("a refused restore wrote %d file(s) anyway", len(ents))
	}
	if m.Records != m2.Records+2 {
		t.Fatalf("the test cut %d records, not 2", m.Records-m2.Records)
	}
}

func TestABundleWithAnEditedRecordIsRefused(t *testing.T) {
	_, bundle, _, _ := backedUpEngagement(t)
	m, files, err := ReadBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	// One character changed in the log, manifest left alone: the file hash is the
	// only thing between the operator and a silently different record.
	edited := bytes.Replace(files["runs.jsonl"], []byte(`"kind":"refusal"`), []byte(`"kind":"result"`), 1)
	if bytes.Equal(edited, files["runs.jsonl"]) {
		t.Fatal("the edit did not change anything; the test would prove nothing")
	}
	files["runs.jsonl"] = edited
	if err := writeBundle(bundle, m, files); err != nil {
		t.Fatal(err)
	}
	into := t.TempDir()
	_, err = Restore(bundle, into, true)
	if err == nil {
		t.Fatal("a bundle with an edited record restored cleanly")
	}
	if !strings.Contains(err.Error(), "not the file the manifest describes") {
		t.Fatalf("the refusal does not name the hash mismatch: %v", err)
	}
}

func TestARestoreWillNotOverwriteALiveEngagement(t *testing.T) {
	eng, bundle, _, _ := backedUpEngagement(t)
	live := eng.Dir
	eng.Close()
	marker := filepath.Join(live, "keep-me.txt")
	if err := os.WriteFile(marker, []byte("live engagement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(bundle, live, false); err == nil {
		t.Fatal("the restore wrote over a live engagement without --force")
	} else if !strings.Contains(err.Error(), "--force") {
		t.Fatalf("the refusal does not say how to mean it: %v", err)
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "live engagement\n" {
		t.Fatalf("the live directory was touched by a refused restore: %v", err)
	}
	// With --force it is a restore, and the marker is the only thing gone.
	if _, err := Restore(bundle, live, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("--force restored the engagement and left a file that is not part of it")
	}
	if _, _, _, verr := VerifyAgainstAnchor(live); verr != nil {
		t.Fatalf("the forced restore does not match the anchor: %v", verr)
	}
}
