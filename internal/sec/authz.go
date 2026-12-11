package sec

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Authorization is the record behind an engagement. It names who said yes, how,
// when, for how long, and which exact scope they said yes to. The scope hash is
// the binding: change a target and the record no longer covers the file.
//
// The record lives in authorization.jsonl, never in the scope file. The scope
// file only names which record of the chain is in force for it, because two
// copies of an authorization is two answers to one question and only one of
// them can be checked.
type Authorization struct {
	AuthorizedBy string `json:"authorized_by"`
	Organization string `json:"organization,omitempty"`
	// Method is how the permission was given: "typed" for a written message,
	// "signed-document" for a signed statement or contract.
	Method string `json:"method"`
	// DocumentSHA256 is the hash of the signed document, when there is one.
	DocumentSHA256 string `json:"document_sha256,omitempty"`
	SignedAt       string `json:"signed_at"`
	// ScopeSHA256 binds the record to one exact scope.
	ScopeSHA256 string `json:"scope_sha256"`
	// MaxAgeDays is written into the record, always, with no default applied at
	// read time: how long an authorization stays valid is part of what was
	// authorized, and a value that only exists in the reader's head is a value
	// nobody can check.
	MaxAgeDays int `json:"max_age_days"`
}

// MaxAge is the validity the record itself states.
func (a *Authorization) MaxAge() time.Duration {
	if a.MaxAgeDays <= 0 {
		return 0
	}
	return time.Duration(a.MaxAgeDays) * 24 * time.Hour
}

// ScopeBinding names the record the scope file was written against. It is a
// pointer into the chain, not an authorization: nothing here can be read as who
// agreed to what, and the record it names is the only place that says.
type ScopeBinding struct {
	RecordSeq  int    `json:"record_seq"`
	RecordHMAC string `json:"record_hmac"`
}

// AuthzRecord is one line of authorization.jsonl: the authorization, the link
// to the record before it, and its own digest. A record cannot be dropped from
// the middle, reordered, edited or appended without the engagement key, because
// each of those breaks either the link, the numbering, or the digest.
type AuthzRecord struct {
	Seq      int    `json:"seq"`
	At       string `json:"at"`
	Note     string `json:"note,omitempty"`
	PrevHMAC string `json:"prev_hmac,omitempty"`
	HMAC     string `json:"hmac"`
	Authorization
}

// canonical is the exact byte string the record's digest covers: every field of
// the record except the digest itself, in a fixed order.
func (r *AuthzRecord) canonical() []byte {
	c := *r
	c.HMAC = ""
	b, _ := json.Marshal(c)
	return b
}

func (r *AuthzRecord) signWith(key []byte) { r.HMAC = AuthzMAC(key, r.canonical()) }

// verifyWith recomputes the digest from the record as it is on disk.
func (r *AuthzRecord) verifyWith(key []byte) error {
	got, err := hex.DecodeString(r.HMAC)
	if err != nil || len(got) != sha256.Size {
		return fmt.Errorf("record %d has a malformed digest", r.Seq)
	}
	want, _ := hex.DecodeString(AuthzMAC(key, r.canonical()))
	if !hmac.Equal(got, want) {
		return fmt.Errorf("record %d was edited after it was written (its digest does not match its contents)", r.Seq)
	}
	return nil
}

// ScopeHash is the fingerprint of everything that decides what may be tested.
// The engagement name, the targets, the window, the techniques, the ports and
// the deny list all go in. The confirmation fields and the authorization do
// not, so re-confirming does not invalidate the record.
func ScopeHash(sc *Scope) string {
	canon := struct {
		Engagement   string   `json:"engagement"`
		AuthorizedBy string   `json:"authorized_by"`
		StartsAt     string   `json:"starts_at"`
		EndsAt       string   `json:"ends_at"`
		Targets      []string `json:"targets"`
		Techniques   []string `json:"techniques"`
		Ports        string   `json:"ports"`
		Payloads     []string `json:"payload_classes"`
		Deny         []string `json:"deny"`
		Ambiguous    []string `json:"ambiguous"`
		MaxRate      int      `json:"max_rate"`
	}{
		Engagement:   strings.TrimSpace(sc.Engagement),
		AuthorizedBy: strings.TrimSpace(sc.AuthorizedBy),
		StartsAt:     strings.TrimSpace(sc.StartsAt),
		EndsAt:       strings.TrimSpace(sc.EndsAt),
		Targets:      normList(sc.Targets),
		Techniques:   normList(sc.Techniques),
		Ports:        strings.TrimSpace(sc.Ports),
		// PayloadClasses belong in the hash: they decide which classes may run,
		// and a hash that leaves them out lets a hand edit open proof.shell on
		// an engagement that was never authorized for it.
		Payloads:  normList(sc.PayloadClasses),
		Deny:      normList(sc.Deny),
		Ambiguous: normList(sc.Ambiguous),
		MaxRate:   sc.MaxRate,
	}
	b, _ := json.Marshal(canon)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func normList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// SessionFingerprint is the short, non-reversible label a session is shown by:
// enough to tell two sessions apart on a terminal, useless as a credential.
func SessionFingerprint(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])[:12]
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

// Check verifies the record against the scope and the clock. Every failure is
// a reason not to run.
func (a *Authorization) Check(sc *Scope, now time.Time) error {
	if a == nil {
		return fmt.Errorf("no authorization record")
	}
	if strings.TrimSpace(a.AuthorizedBy) == "" {
		return fmt.Errorf("authorization: authorized_by is empty")
	}
	switch a.Method {
	case "typed", "signed-document":
	default:
		return fmt.Errorf("authorization: method must be \"typed\" or \"signed-document\", got %q", a.Method)
	}
	if a.Method == "signed-document" && strings.TrimSpace(a.DocumentSHA256) == "" {
		return fmt.Errorf("authorization: a signed document needs its document_sha256")
	}
	if a.DocumentSHA256 != "" && !validSHA256(a.DocumentSHA256) {
		return fmt.Errorf("authorization: document_sha256 is not a SHA-256 hex digest")
	}
	if a.MaxAgeDays <= 0 || a.MaxAgeDays > 3650 {
		return fmt.Errorf("authorization: max_age_days must be between 1 and 3650, got %d; the record has to state its own validity", a.MaxAgeDays)
	}
	signed, err := parseWhen(a.SignedAt)
	if err != nil {
		return fmt.Errorf("authorization: signed_at: %v", err)
	}
	if signed.After(now.Add(24 * time.Hour)) {
		return fmt.Errorf("authorization: signed_at %s is in the future", a.SignedAt)
	}
	if now.Sub(signed) > a.MaxAge() {
		return fmt.Errorf("authorization: signed %s, which is older than the %d days it states; re-confirm with the owner",
			signed.Format("2006-01-02"), a.MaxAgeDays)
	}
	if !validSHA256(a.ScopeSHA256) {
		return fmt.Errorf("authorization: scope_sha256 is missing or malformed")
	}
	if want := ScopeHash(sc); a.ScopeSHA256 != want {
		return fmt.Errorf("authorization: the scope was edited after it was signed (the record covers %s, the file on disk is %s); re-confirm the scope before running anything",
			shortHash(a.ScopeSHA256), shortHash(want))
	}
	return nil
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// The engagement key. One random 32-byte key per engagement, written 0600 next
// to the record. It is what turns the authorization from a note into something
// whose edits show, and it is also the limit of the claim: whoever can read the
// engagement can recompute the digest, so the record proves it was not edited
// after it was made, not that a person signed it in front of a witness. The
// report says exactly that in one sentence.
func AuthzKeyPathFor(dir string) string { return filepath.Join(dir, "authz.key") }

// LoadAuthzKey reads the engagement key. A missing key is not an empty key: the
// caller decides what that means, and for a signed record it means the record
// can no longer be verified.
func LoadAuthzKey(dir string) ([]byte, error) {
	b, err := os.ReadFile(AuthzKeyPathFor(dir))
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s is not a hex key: %v", AuthzKeyPathFor(dir), err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("%s holds %d bytes, want 32", AuthzKeyPathFor(dir), len(key))
	}
	return key, nil
}

// ensureAuthzKey returns the engagement key, creating it on the first
// confirmation. It never overwrites an existing key: a new key would silently
// invalidate every record already signed with the old one.
func ensureAuthzKey(dir string) ([]byte, error) {
	key, err := LoadAuthzKey(dir)
	if err == nil {
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generating the engagement key: %v", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(AuthzKeyPathFor(dir), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(hex.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return key, f.Close()
}

// AuthzMAC is the digest itself.
func AuthzMAC(key, canon []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write(canon)
	return hex.EncodeToString(m.Sum(nil))
}

// ReadAuthzChain parses authorization.jsonl without checking anything. The
// caller that wants the chain verified calls VerifyAuthzChain; this one exists
// so a caller can count records or show history without trusting them.
func ReadAuthzChain(dir string) ([]AuthzRecord, error) {
	path := AuthzPathFor(dir)
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	var out []AuthzRecord
	for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec AuthzRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, fmt.Errorf("%s: line %d is not a record: %v", path, i+1, err)
		}
		out = append(out, rec)
	}
	return out, nil
}

// VerifyAuthzChain checks the whole chain: every record is numbered in order,
// every record links to the one before it, and every record's digest matches
// its own contents under the engagement key. A record removed from the middle,
// two records swapped, a field edited in the oldest record, or a record
// appended without the key all fail here, and the failure names the file and
// the record.
func VerifyAuthzChain(dir string) ([]AuthzRecord, error) {
	path := AuthzPathFor(dir)
	recs, err := ReadAuthzChain(dir)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, fmt.Errorf("%s: there is no authorization record", path)
	}
	// A chain written by an older build carries no links and no digests at all.
	// That is named before anything else, because the fix is different.
	for i := range recs {
		if recs[i].Seq == 0 && recs[i].HMAC == "" {
			return nil, fmt.Errorf("%s: record %d was written by an older build and carries no chain; move the file aside and confirm the scope again", path, i+1)
		}
	}
	key, kerr := LoadAuthzKey(dir)
	if kerr != nil {
		return nil, fmt.Errorf("%s: %d record(s) and the key cannot be read (%v); the records can no longer be verified",
			path, len(recs), kerr)
	}
	prev := ""
	for i := range recs {
		r := &recs[i]
		if r.Seq != i+1 {
			return nil, fmt.Errorf("%s: record %d has seq %d, expected %d (a record was removed or the chain was reordered)", path, i+1, r.Seq, i+1)
		}
		if r.PrevHMAC != prev {
			return nil, fmt.Errorf("%s: record %d does not link to the record before it (a record was removed or the chain was reordered)", path, r.Seq)
		}
		if err := r.verifyWith(key); err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		prev = r.HMAC
	}
	return recs, nil
}

// AppendAuthz adds one record to the chain: it numbers it, links it to the
// record before it, and signs it with the engagement key. The chain is only
// ever extended, and it is never extended when it does not already verify: an
// append to a broken chain would bless the break.
func AppendAuthz(dir string, a Authorization, note string, now time.Time) (*AuthzRecord, error) {
	path := AuthzPathFor(dir)
	key, err := ensureAuthzKey(dir)
	if err != nil {
		return nil, err
	}
	seq := 1
	prev := ""
	if recs, rerr := ReadAuthzChain(dir); rerr == nil && len(recs) > 0 {
		if _, verr := VerifyAuthzChain(dir); verr != nil {
			return nil, fmt.Errorf("refusing to append to a chain that does not verify: %v", verr)
		}
		last := recs[len(recs)-1]
		seq = last.Seq + 1
		prev = last.HMAC
	}
	if now.IsZero() {
		now = time.Now()
	}
	rec := &AuthzRecord{
		Seq: seq, At: now.UTC().Format(time.RFC3339), Note: note,
		PrevHMAC: prev, Authorization: a,
	}
	rec.signWith(key)
	line, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return rec, f.Close()
}

// SignScope writes the scope's authorization into the chain and points the
// scope file at the new record. It is the last thing that happens before the
// scope is written, and it is what makes the record checkable.
func SignScope(dir string, sc *Scope) error {
	if sc == nil || sc.Authorization == nil {
		return fmt.Errorf("sign: there is no authorization record to sign")
	}
	rec, err := AppendAuthz(dir, *sc.Authorization, "signed for the scope file", time.Now())
	if err != nil {
		return fmt.Errorf("sign: %v", err)
	}
	sc.Record = &ScopeBinding{RecordSeq: rec.Seq, RecordHMAC: rec.HMAC}
	return nil
}

// AuthzHistory reads every raw line written for an engagement, newest last.
// It does not verify them; VerifyAuthzChain is the function that does.
func AuthzHistory(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}
