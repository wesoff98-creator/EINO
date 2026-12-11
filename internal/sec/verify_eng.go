package sec

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// VerifyCheck is one line of the verdict: what was checked, whether it held,
// the file it was read from, and the detail a person needs to act on it.
type VerifyCheck struct {
	Name   string
	OK     bool
	Detail string
}

// VerifyResult is the whole verdict for one engagement, in the order a reader
// wants it: the chain, the record in force, the scope that names it, the audit
// log.
type VerifyResult struct {
	Dir    string
	Checks []VerifyCheck
	// MAC is the digest of the record in force and Seq is its number, so a
	// report or a caller can cite exactly the record that was verified.
	MAC string
	Seq int
	OK  bool
}

func (r *VerifyResult) add(name string, ok bool, format string, args ...any) {
	r.Checks = append(r.Checks, VerifyCheck{Name: name, OK: ok, Detail: fmt.Sprintf(format, args...)})
}

// FirstFailure is the reason to stop, or nil when everything held.
func (r *VerifyResult) FirstFailure() error {
	if r == nil {
		return fmt.Errorf("nothing was verified")
	}
	for _, c := range r.Checks {
		if !c.OK {
			return fmt.Errorf("%s: %s", c.Name, c.Detail)
		}
	}
	return nil
}

// VerifyEngagement checks an engagement on disk without opening it: the chain
// verifies record by record, the record it ends on still covers the scope, the
// scope names that record, and the audit chain is intact. Every line says which
// file it read and, where it applies, which record, so a reader can tell the
// authorization from the scope from the log.
//
// It answers one question - was anything edited by hand after it was written -
// and nothing about whether a person really signed.
func VerifyEngagement(dir string, now time.Time) *VerifyResult {
	r := &VerifyResult{Dir: dir}
	scopePath, chainPath := ScopePathFor(dir), AuthzPathFor(dir)

	sc, err := LoadScopeFile(scopePath)
	if err != nil {
		r.add("scope", false, "%s: %v", scopePath, err)
		return r
	}

	// The chain first: it is the authorization, and everything below is read
	// against it.
	recs, cerr := VerifyAuthzChain(dir)
	if cerr != nil {
		r.add("chain", false, "%v", cerr)
		return r
	}
	last := recs[len(recs)-1]
	r.MAC, r.Seq = last.HMAC, last.Seq
	r.add("chain", true, "%s: %d record(s), every link and every digest intact", chainPath, len(recs))

	// The record in force, and its own rules against the scope on disk.
	if err := last.Authorization.Check(sc, now); err != nil {
		r.add("record "+strconv.Itoa(last.Seq), false, "%s: %s", chainPath, strings.TrimPrefix(err.Error(), "authorization: "))
	} else {
		days := int(now.Sub(mustWhen(last.SignedAt)).Hours() / 24)
		r.add("record "+strconv.Itoa(last.Seq), true,
			"%s: %s, %s, signed %s (%d day(s) ago), valid %d day(s), scope %s",
			chainPath, last.AuthorizedBy, last.Method, last.SignedAt, days, last.MaxAgeDays, shortHash(last.ScopeSHA256))
	}

	// And the scope has to name that record: a record appended after the scope
	// was written, or a scope pointing at an older record, means the file on
	// disk is not the file that was authorized.
	switch {
	case sc.Record == nil:
		r.add("scope binding", false, "%s: it names no authorization record", scopePath)
	case sc.Record.RecordSeq != last.Seq || sc.Record.RecordHMAC != last.HMAC:
		r.add("scope binding", false, "%s: it names record %d (%s), the chain ends at record %d (%s)",
			scopePath, sc.Record.RecordSeq, shortHash(sc.Record.RecordHMAC), last.Seq, shortHash(last.HMAC))
	default:
		r.add("scope binding", true, "%s: %d target(s), window %s → %s, bound to record %d",
			scopePath, len(sc.Targets), orDash(sc.StartsAt), orDash(sc.EndsAt), last.Seq)
	}

	// The audit log, which is evidence of what ran rather than of who agreed.
	auditPath := AuditPathFor(dir)
	b, aerr := os.ReadFile(auditPath)
	switch {
	case aerr != nil && os.IsNotExist(aerr):
		r.add("audit chain", true, "%s: no runs recorded yet", auditPath)
	case aerr != nil:
		r.add("audit chain", false, "%s: %v", auditPath, aerr)
	default:
		n, head, verr := verifyChain(b)
		if verr != nil {
			r.add("audit chain", false, "%v", verr)
		} else {
			r.add("audit chain", true, "%s: %d record(s), head %s, chain intact", auditPath, n, orDash(ShortHash(head)))
		}
	}

	r.OK = r.FirstFailure() == nil
	return r
}

// VerifyLines is what the command prints, and what the report can quote: the
// verdict plus the limit of what it proves.
func (r *VerifyResult) VerifyLines() []string {
	out := make([]string, 0, len(r.Checks)+2)
	for _, c := range r.Checks {
		mark := "ok  "
		if !c.OK {
			mark = "FAIL"
		}
		out = append(out, fmt.Sprintf("%s %-13s %s", mark, c.Name, c.Detail))
	}
	if r.OK {
		out = append(out, fmt.Sprintf("ok   %-13s the chain, the record it ends on and the scope agree; nothing was edited after it was written", "verdict"))
		out = append(out, fmt.Sprintf("     %-13s that a person signed it: the key that makes the digests is kept in the engagement, next to the records", "not proven"))
	} else {
		out = append(out, fmt.Sprintf("FAIL %-13s the engagement does not verify; do not run it and do not report on it", "verdict"))
	}
	return PluralizeLines(out)
}

func mustWhen(s string) time.Time {
	t, err := parseWhen(s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// AuthzNote is the one sentence the report carries about what the digests
// prove. It is deliberately narrow: the chain shows the records were not edited
// after they were made, and it does not show a third party that a person signed
// them, because the key lives next to the records. Any stronger wording would
// be a claim the tool cannot support.
const AuthzNote = "السجل ده بيثبت إن النطاق والتصريح ما اتعدلوش بعد ما اتكتبوا، ومش بيثبت لحد تالت إن شخص وقّعهم، لأن المفتاح اللي بيحسب الهاش محفوظ جنب السجل في نفس المجلد."
