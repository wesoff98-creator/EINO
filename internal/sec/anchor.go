package sec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The chain proves a log is internally consistent. It cannot prove the log is
// the whole log: a tail removed cleanly leaves a shorter chain that verifies.
//
// The anchor closes that. It is a copy of the chain head kept OUTSIDE the
// engagement directory, in the tool's own state directory, written whenever the
// log is closed. Two things follow:
//
//   - A log shorter than its anchor had its tail removed. That is a failure, not
//     a shorter engagement.
//   - A log whose head differs from its anchor at the same length was rewritten.
//
// The anchor alone does not survive an attacker who can write the whole home
// directory, so the second half is a receipt: `sec anchor show` prints the head
// for the operator to keep somewhere off the machine, and `sec anchor verify
// --expect` checks a kept value later. That value is the only one an attacker
// with write access to this machine cannot change, and it is why the receipt is
// the part worth doing.
type Anchor struct {
	Engagement string `json:"engagement"`
	Seq        int64  `json:"seq"`
	Head       string `json:"head"`
	At         string `json:"at"`
	// KeyID is the fingerprint of the engagement key that signed the chain, so
	// an anchor from another engagement (or after a key swap) is refused rather
	// than silently compared.
	KeyID string `json:"key_id,omitempty"`
}

// AnchorDir is where anchors live: the tool's own state directory, never the
// engagement directory. A copy inside the engagement is a copy the same attacker
// can edit.
func AnchorDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), "eino-anchors")
	}
	return filepath.Join(home, ".eino", "anchors")
}

// AnchorPathFor names one engagement's anchor. The name is a hash of the
// absolute engagement path, so two engagements cannot overwrite each other and
// the name does not leak the path into a directory listing.
func AnchorPathFor(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(AnchorDir(), hex.EncodeToString(sum[:8])+".json")
}

// KeyIDFor fingerprints the engagement key without revealing it.
func KeyIDFor(dir string) string {
	key, err := LoadAuthzKey(dir)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// WriteAnchor records the current head of the chain. It is called when the log
// closes and by `sec anchor write`, and it never lowers the recorded sequence:
// an anchor that could move backwards would let a truncation re-anchor itself.
func WriteAnchor(dir string) (Anchor, error) {
	b, err := os.ReadFile(AuditPathFor(dir))
	if err != nil {
		return Anchor{}, err
	}
	seq, head, verr := verifyChain(b)
	if verr != nil {
		return Anchor{}, fmt.Errorf("anchor: the chain is broken, refusing to anchor it: %w", verr)
	}
	a := Anchor{
		Engagement: filepath.Base(dir),
		Seq:        seq,
		Head:       head,
		At:         time.Now().UTC().Format(time.RFC3339),
		KeyID:      KeyIDFor(dir),
	}
	if old, oerr := ReadAnchor(dir); oerr == nil && old.Seq > a.Seq {
		return Anchor{}, fmt.Errorf("anchor: the record on disk is at seq %d and the log is at %d; the log is shorter than the anchor, so it is not re-anchored", old.Seq, a.Seq)
	}
	if err := os.MkdirAll(AnchorDir(), 0o700); err != nil {
		return Anchor{}, err
	}
	out, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return Anchor{}, err
	}
	tmp := AnchorPathFor(dir) + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return Anchor{}, err
	}
	return a, os.Rename(tmp, AnchorPathFor(dir))
}

// ReadAnchor returns the anchor for an engagement.
func ReadAnchor(dir string) (Anchor, error) {
	var a Anchor
	b, err := os.ReadFile(AnchorPathFor(dir))
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return a, fmt.Errorf("anchor %s: %w", AnchorPathFor(dir), err)
	}
	return a, nil
}

// VerifyAgainstAnchor checks the log against the anchor kept outside it.
//
// A log longer than its anchor is normal: the anchor is written when the log
// closes. A log shorter than its anchor, or the same length with a different
// head, is not.
func VerifyAgainstAnchor(dir string) (Anchor, int64, string, error) {
	a, err := ReadAnchor(dir)
	if err != nil {
		return a, 0, "", fmt.Errorf("no anchor for this engagement: %v (run `eino sec anchor write` while the log is intact)", err)
	}
	b, err := os.ReadFile(AuditPathFor(dir))
	if err != nil {
		return a, 0, "", err
	}
	seq, head, verr := verifyChain(b)
	if verr != nil {
		return a, seq, head, verr
	}
	if id := KeyIDFor(dir); a.KeyID != "" && id != "" && id != a.KeyID {
		return a, seq, head, fmt.Errorf("the anchor was written with a different engagement key (anchor %s, this engagement %s)", a.KeyID, id)
	}
	if seq < a.Seq {
		return a, seq, head, fmt.Errorf("the log holds %d record(s) and the anchor says %d: %d record(s) were removed from the tail", seq, a.Seq, a.Seq-seq)
	}
	if seq == a.Seq && head != a.Head {
		return a, seq, head, fmt.Errorf("the log has %d record(s) like the anchor, but a different head: the chain was rewritten", seq)
	}
	return a, seq, head, nil
}

// CheckReceipt compares the log with a value the operator kept off the machine.
// This is the check an attacker with write access here cannot pass: the expected
// value is not here.
func CheckReceipt(dir string, expectSeq int64, expectHead string) error {
	b, err := os.ReadFile(AuditPathFor(dir))
	if err != nil {
		return err
	}
	seq, head, verr := verifyChain(b)
	if verr != nil {
		return verr
	}
	expectHead = strings.ToLower(strings.TrimSpace(expectHead))
	if seq < expectSeq {
		return fmt.Errorf("the receipt names record %d and the log ends at %d: the tail was removed", expectSeq, seq)
	}
	if seq == expectSeq && strings.ToLower(head) != expectHead {
		return fmt.Errorf("the receipt names a different head at record %d: the chain was rewritten", expectSeq)
	}
	if seq > expectSeq {
		return fmt.Errorf("the receipt is at record %d and the log is at %d: the head on the receipt is older than the log (not a failure, but not the current head)", expectSeq, seq)
	}
	return nil
}

// Receipt is the line an operator keeps: one engagement, one record number, one
// head. It is printed by `sec anchor show`.
func Receipt(a Anchor) string {
	return fmt.Sprintf("%s %d %s", a.Engagement, a.Seq, a.Head)
}
