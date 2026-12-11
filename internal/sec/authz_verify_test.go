package sec

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// confirmedEng builds a real engagement through the review gate: the scope is
// confirmed, a record is written into the chain, and the key is on disk.
// Everything below edits that directory the way a person with a text editor
// would.
func confirmedEng(t *testing.T) (dir string, now time.Time) {
	t.Helper()
	dir = t.TempDir()
	now = time.Now().UTC().Truncate(time.Second)
	d := &Draft{
		Scope: Scope{
			Engagement:   "acme shop",
			AuthorizedBy: "Ahmed",
			StartsAt:     now.Add(-time.Hour).Format(time.RFC3339),
			EndsAt:       now.Add(24 * time.Hour).Format(time.RFC3339),
			Targets:      []string{"10.0.0.5", "shop.acme.example"},
			Techniques:   []string{TechRecon, TechWeb},
			Ports:        "80,443",
		},
		Source:     "test",
		SourceKind: "file",
	}
	if _, err := ConfirmDraft(dir, d, ConfirmOpts{By: "Ahmed", Now: now, HumanConfirmed: true}); err != nil {
		t.Fatalf("ConfirmDraft: %v", err)
	}
	return dir, now
}

// editScope rewrites scope.json in place with the given change.
func editScope(t *testing.T, dir string, change func(m map[string]any)) {
	t.Helper()
	editJSON(t, ScopePathFor(dir), change)
}

// editChain rewrites record n (1-based) of authorization.jsonl in place. The
// bytes on disk change; nothing re-signs them.
func editChain(t *testing.T, dir string, n int, change func(m map[string]any)) {
	t.Helper()
	path := AuthzPathFor(dir)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if n < 1 || n > len(lines) {
		t.Fatalf("record %d does not exist (%d records)", n, len(lines))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(lines[n-1]), &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	lines[n-1] = string(out)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func editJSON(t *testing.T, path string, change func(m map[string]any)) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestConfirmWritesOneRecordAndPointsTheScopeAtIt(t *testing.T) {
	dir, now := confirmedEng(t)
	recs, err := VerifyAuthzChain(dir)
	if err != nil {
		t.Fatalf("the chain does not verify: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("%d records in the chain, want 1", len(recs))
	}
	if recs[0].Seq != 1 || recs[0].HMAC == "" || recs[0].PrevHMAC != "" {
		t.Fatalf("the first record is not the head of a chain: seq %d, hmac %q, prev %q", recs[0].Seq, recs[0].HMAC, recs[0].PrevHMAC)
	}
	if recs[0].MaxAgeDays != 90 {
		t.Fatalf("the record states max_age_days %d, so the validity line comes from nowhere", recs[0].MaxAgeDays)
	}
	// The scope carries no authorization of its own: only a pointer.
	raw, err := os.ReadFile(ScopePathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"authorization"`) {
		t.Fatalf("scope.json still carries an authorization of its own:\n%s", raw)
	}
	sc, err := LoadScopeFile(ScopePathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	if sc.Authorization != nil {
		t.Fatalf("the scope file loaded an authorization from disk")
	}
	if sc.Record == nil || sc.Record.RecordSeq != 1 || sc.Record.RecordHMAC != recs[0].HMAC {
		t.Fatalf("the scope does not name record 1 of the chain: %+v", sc.Record)
	}
	// The key is 32 bytes of hex, readable only by its owner.
	kraw, err := os.ReadFile(AuthzKeyPathFor(dir))
	if err != nil {
		t.Fatalf("the engagement has no key: %v", err)
	}
	if len(strings.TrimSpace(string(kraw))) != 64 {
		t.Fatalf("the key file holds %q, want 32 bytes as hex", strings.TrimSpace(string(kraw)))
	}
	if fi, err := os.Stat(AuthzKeyPathFor(dir)); err == nil && fi.Mode().Perm() != 0o600 {
		t.Fatalf("the key is readable by others: %v", fi.Mode().Perm())
	}
	if !VerifyEngagement(dir, now).OK {
		t.Fatalf("a freshly confirmed engagement does not verify")
	}
}

// The whole point of the chain: a single byte changed by hand anywhere fails,
// including in the oldest record.
func TestVerifyFailsWhenTheScopeIsEditedByHand(t *testing.T) {
	cases := []struct {
		name   string
		change func(m map[string]any)
	}{
		{"a target added", func(m map[string]any) { m["targets"] = append(m["targets"].([]any), "10.0.0.9") }},
		{"the window extended", func(m map[string]any) { m["ends_at"] = time.Now().UTC().Add(720 * time.Hour).Format(time.RFC3339) }},
		{"a technique added", func(m map[string]any) { m["techniques"] = append(m["techniques"].([]any), "enum") }},
		{"the engagement renamed", func(m map[string]any) { m["engagement"] = "another client" }},
		{"a port added", func(m map[string]any) { m["ports"] = "80,443,22" }},
		{"the record pointer moved", func(m map[string]any) { m["authorization_record"].(map[string]any)["record_seq"] = 7 }},
		// The payload classes decide which classes may run, so they are part of
		// what was authorized. They were left out of the scope hash, which made
		// this edit invisible: the hash did not move, so the record still
		// "covered" a scope that now allowed a class nobody agreed to.
		{"a payload class granted", func(m map[string]any) {
			m["payload_classes"] = append(m["payload_classes"].([]any), ProofShell)
		}},
		{"a payload class removed", func(m map[string]any) { m["payload_classes"] = []any{} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir, now := confirmedEng(t)
			editScope(t, dir, c.change)
			res := VerifyEngagement(dir, now)
			if res.OK {
				t.Fatalf("an edit (%s) still verifies", c.name)
			}
			if _, err := OpenEng(dir); err == nil {
				t.Fatalf("the guard opened an engagement whose scope was edited by hand")
			}
		})
	}
}

// Every field of a record is covered by its digest, and the fields a person
// would edit to widen a test are the ones that matter.
func TestVerifyFailsWhenARecordIsEditedByHand(t *testing.T) {
	cases := []struct {
		name   string
		change func(m map[string]any)
	}{
		{"the authorizing person", func(m map[string]any) { m["authorized_by"] = "someone else" }},
		{"the signing date", func(m map[string]any) { m["signed_at"] = "2026-01-01T00:00:00Z" }},
		{"the validity", func(m map[string]any) { m["max_age_days"] = 3650 }},
		{"the method", func(m map[string]any) { m["method"] = "signed-document" }},
		{"the scope hash", func(m map[string]any) { m["scope_sha256"] = strings.Repeat("0", 64) }},
		{"the note", func(m map[string]any) { m["note"] = "approved by the client, honestly" }},
		{"the record time", func(m map[string]any) { m["at"] = "2026-01-01T00:00:00Z" }},
		{"the digest itself", func(m map[string]any) { m["hmac"] = strings.Repeat("a", 64) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir, now := confirmedEng(t)
			editChain(t, dir, 1, c.change)
			res := VerifyEngagement(dir, now)
			if res.OK {
				t.Fatalf("an edit to %s still verifies", c.name)
			}
			msg := res.FirstFailure().Error()
			if !strings.Contains(msg, "authorization.jsonl") {
				t.Fatalf("the failure does not name the file: %s", msg)
			}
			if _, err := OpenEng(dir); err == nil {
				t.Fatalf("the guard opened an engagement whose record was edited by hand")
			}
		})
	}
}

// A record cannot be dropped from the middle: the numbering and the links both
// catch it. This is what makes the log worth more than a single record, since
// it is the log that shows a scope was widened on day three.
func TestVerifyFailsWhenARecordIsRemovedFromTheMiddle(t *testing.T) {
	dir, now := confirmedEng(t)
	g, err := Load(ScopePathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ApplyChange(dir, g, Change{
		AddTargets: []string{"10.0.0.7"}, Reason: "client asked", ApprovedBy: "Ahmed",
	}, now); err != nil {
		t.Fatalf("ApplyChange: %v", err)
	}
	if _, _, err := ApplyChange(dir, g, Change{
		AddTargets: []string{"10.0.0.8"}, Reason: "client asked again", ApprovedBy: "Ahmed",
	}, now.Add(time.Minute)); err != nil {
		t.Fatalf("ApplyChange: %v", err)
	}
	if recs, err := VerifyAuthzChain(dir); err != nil || len(recs) != 3 {
		t.Fatalf("the chain has %d records (%v), want 3", len(recs), err)
	}
	// Drop the middle record.
	b, err := os.ReadFile(AuthzPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines, want 3", len(lines))
	}
	kept := []string{lines[0], lines[2]}
	if err := os.WriteFile(AuthzPathFor(dir), []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := VerifyEngagement(dir, now)
	if res.OK {
		t.Fatalf("a chain with its middle record removed still verifies")
	}
	msg := res.FirstFailure().Error()
	if !strings.Contains(msg, "record 2") || !strings.Contains(msg, "authorization.jsonl") {
		t.Fatalf("the failure does not name the record and the file: %s", msg)
	}
	if _, err := OpenEng(dir); err == nil {
		t.Fatalf("the guard opened an engagement with a record missing from the chain")
	}
	// Put it back, and the chain verifies again: the damage is named, not
	// guessed at.
	if err := os.WriteFile(AuthzPathFor(dir), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if !VerifyEngagement(dir, now).OK {
		t.Fatalf("the restored chain does not verify")
	}
}

// Reordering two records is a different edit from removing one, and it is
// caught by the link rather than the numbering.
func TestVerifyFailsWhenRecordsAreReordered(t *testing.T) {
	dir, now := confirmedEng(t)
	g, err := Load(ScopePathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	for i, tgt := range []string{"10.0.0.7", "10.0.0.8"} {
		if _, _, err := ApplyChange(dir, g, Change{
			AddTargets: []string{tgt}, Reason: "client asked", ApprovedBy: "Ahmed",
		}, now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatalf("ApplyChange: %v", err)
		}
	}
	b, err := os.ReadFile(AuthzPathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	swapped := []string{lines[0], lines[2], lines[1]}
	if err := os.WriteFile(AuthzPathFor(dir), []byte(strings.Join(swapped, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := VerifyEngagement(dir, now); res.OK {
		t.Fatalf("a reordered chain still verifies")
	}
	if _, err := OpenEng(dir); err == nil {
		t.Fatalf("the guard opened an engagement with a reordered chain")
	}
}

// Appending a record without the key, or after the scope was written, is not a
// way to change the authorization.
func TestVerifyFailsWhenARecordIsAppendedByHand(t *testing.T) {
	dir, now := confirmedEng(t)
	recs, err := VerifyAuthzChain(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A record that claims a wider scope, appended by hand with a made-up
	// digest.
	forged := *&AuthzRecord{
		Seq: 2, At: now.Format(time.RFC3339), PrevHMAC: recs[0].HMAC,
		HMAC: strings.Repeat("b", 64),
		Authorization: Authorization{
			AuthorizedBy: "Ahmed", Method: "typed", SignedAt: now.Format(time.RFC3339),
			ScopeSHA256: ScopeHash(&Scope{Engagement: "acme shop", Targets: []string{"0.0.0.0/0"}, Techniques: []string{TechWeb}, StartsAt: now.Format(time.RFC3339), EndsAt: now.Add(time.Hour).Format(time.RFC3339)}),
			MaxAgeDays:  90,
		},
	}
	line, _ := json.Marshal(forged)
	f, err := os.OpenFile(AuthzPathFor(dir), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	f.Close()
	res := VerifyEngagement(dir, now)
	if res.OK {
		t.Fatalf("a forged record appended by hand still verifies")
	}
	if !strings.Contains(res.FirstFailure().Error(), "record 2") {
		t.Fatalf("the failure does not name the forged record: %s", res.FirstFailure())
	}
	if _, err := OpenEng(dir); err == nil {
		t.Fatalf("the guard opened an engagement with a forged record in the chain")
	}
}

// Removing the key is not a way out: records that carry digests and have no key
// to check them against cannot be verified, so the engagement is refused.
func TestVerifyFailsWhenTheKeyIsDeleted(t *testing.T) {
	dir, now := confirmedEng(t)
	if err := os.Remove(AuthzKeyPathFor(dir)); err != nil {
		t.Fatal(err)
	}
	res := VerifyEngagement(dir, now)
	if res.OK {
		t.Fatalf("the chain verifies with no key to check it against")
	}
	if !strings.Contains(res.FirstFailure().Error(), "can no longer be verified") {
		t.Fatalf("the failure does not name the missing key: %s", res.FirstFailure())
	}
	if _, err := OpenEng(dir); err == nil {
		t.Fatalf("the guard opened an engagement whose key is gone")
	}
}

// A chain written by an older build has no links and no digests. It is refused
// with the fix in the message rather than trusted or silently migrated.
func TestVerifyFailsOnALegacyChain(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	sc := &Scope{
		Engagement: "old", AuthorizedBy: "Ahmed",
		StartsAt: now.Add(-time.Hour).Format(time.RFC3339), EndsAt: now.Add(time.Hour).Format(time.RFC3339),
		Targets: []string{"10.0.0.5"}, Techniques: []string{TechEnum},
		Confirmed: true, ConfirmedBy: "Ahmed",
	}
	legacy := `{"at":"2026-12-01T00:00:00Z","authorized_by":"Ahmed","method":"typed","signed_at":"` +
		now.Format(time.RFC3339) + `","scope_sha256":"` + ScopeHash(sc) + `"}` + "\n"
	if err := os.WriteFile(AuthzPathFor(dir), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeScope(ScopePathFor(dir), sc); err != nil {
		t.Fatal(err)
	}
	res := VerifyEngagement(dir, now)
	if res.OK {
		t.Fatalf("a legacy record verifies")
	}
	if !strings.Contains(res.FirstFailure().Error(), "older build") {
		t.Fatalf("the failure does not explain what to do: %s", res.FirstFailure())
	}
	// And appending to it is refused rather than blessing the break.
	if _, err := AppendAuthz(dir, Authorization{AuthorizedBy: "Ahmed", Method: "typed", SignedAt: now.Format(time.RFC3339), ScopeSHA256: ScopeHash(sc), MaxAgeDays: 90}, "note", now); err == nil {
		t.Fatalf("a record was appended to a chain that does not verify")
	}
}

// Signing twice keeps the key: a new key would invalidate every record already
// signed with the old one, which is the opposite of tamper-evidence. The chain
// grows by one record and both still verify.
func TestSigningAgainKeepsTheKeyAndExtendsTheChain(t *testing.T) {
	dir, now := confirmedEng(t)
	key1, err := LoadAuthzKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := LoadScopeFile(ScopePathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	sc.Authorization = &Authorization{AuthorizedBy: "Ahmed", Method: "typed", SignedAt: now.Format(time.RFC3339), ScopeSHA256: ScopeHash(sc), MaxAgeDays: 90}
	if err := SignScope(dir, sc); err != nil {
		t.Fatal(err)
	}
	key2, err := LoadAuthzKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(key1) != string(key2) {
		t.Fatalf("signing again replaced the engagement key")
	}
	recs, err := VerifyAuthzChain(dir)
	if err != nil {
		t.Fatalf("the chain does not verify after a second record: %v", err)
	}
	if len(recs) != 2 || recs[1].PrevHMAC != recs[0].HMAC {
		t.Fatalf("the second record is not linked to the first: %+v", recs)
	}
	if err := writeScope(ScopePathFor(dir), sc); err != nil {
		t.Fatal(err)
	}
	if !VerifyEngagement(dir, now).OK {
		t.Fatalf("the engagement does not verify after a second record")
	}
}

// A widened scope is a new record in the chain, and the scope points at it.
func TestAWidenedScopeAddsARecordAndVerifies(t *testing.T) {
	dir, now := confirmedEng(t)
	g, err := Load(ScopePathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, ng, err := ApplyChange(dir, g, Change{
		AddTargets: []string{"10.0.0.7"}, Reason: "client asked", ApprovedBy: "Ahmed",
	}, now); err != nil {
		t.Fatalf("ApplyChange: %v", err)
	} else if ng == nil {
		t.Fatalf("ApplyChange returned no guard")
	}
	res := VerifyEngagement(dir, now)
	if !res.OK {
		t.Fatalf("the widened scope does not verify: %v", res.FirstFailure())
	}
	recs, _ := VerifyAuthzChain(dir)
	if len(recs) != 2 {
		t.Fatalf("the change left %d records, want 2", len(recs))
	}
	if res.Seq != 2 {
		t.Fatalf("the record in force is %d, want 2", res.Seq)
	}
	if !strings.Contains(recs[1].Note, "client asked") {
		t.Fatalf("the new record does not say why the scope was widened: %q", recs[1].Note)
	}
}

// The digest covers every field a person could edit, and only those: the same
// record always produces the same digest.
func TestTheDigestCoversEveryDecidingField(t *testing.T) {
	base := AuthzRecord{
		Seq: 1, At: "2026-12-11T09:00:00Z", Note: "confirmed",
		Authorization: Authorization{
			AuthorizedBy: "Ahmed", Method: "typed", SignedAt: "2026-12-11T08:00:00Z",
			ScopeSHA256: strings.Repeat("c", 64), MaxAgeDays: 90,
		},
	}
	key := []byte(strings.Repeat("ab", 32))
	sign := func(r AuthzRecord) string {
		r.signWith(key)
		return r.HMAC
	}
	want := sign(base)
	if got := sign(base); got != want {
		t.Fatalf("the same record produced two different digests")
	}
	muts := []struct {
		name string
		fn   func(r *AuthzRecord)
	}{
		{"seq", func(r *AuthzRecord) { r.Seq = 2 }},
		{"the record time", func(r *AuthzRecord) { r.At = "2026-12-12T09:00:00Z" }},
		{"the note", func(r *AuthzRecord) { r.Note = "something else" }},
		{"the previous link", func(r *AuthzRecord) { r.PrevHMAC = strings.Repeat("d", 64) }},
		{"the person", func(r *AuthzRecord) { r.AuthorizedBy = "someone else" }},
		{"the organization", func(r *AuthzRecord) { r.Organization = "another client" }},
		{"the method", func(r *AuthzRecord) { r.Method = "signed-document" }},
		{"the document hash", func(r *AuthzRecord) { r.DocumentSHA256 = strings.Repeat("e", 64) }},
		{"the signing date", func(r *AuthzRecord) { r.SignedAt = "2026-01-01T00:00:00Z" }},
		{"the scope hash", func(r *AuthzRecord) { r.ScopeSHA256 = strings.Repeat("f", 64) }},
		{"the validity", func(r *AuthzRecord) { r.MaxAgeDays = 3650 }},
	}
	for _, m := range muts {
		r := base
		m.fn(&r)
		if got := sign(r); got == want {
			t.Fatalf("editing %s does not change the digest", m.name)
		}
	}
}

// The report cites the digest of the record in force, its number, and the one
// sentence about what that digest does not prove.
func TestTheReportCitesTheDigestAndItsLimit(t *testing.T) {
	dir, now := confirmedEng(t)
	g, err := Load(ScopePathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	data := BuildReport(g, nil, nil, ReportOptions{Now: now, TZ: time.UTC})
	if data.Scope.AuthzMAC == "" || data.Scope.AuthzSeq != 1 {
		t.Fatalf("the report data carries no record: seq %d, digest %q", data.Scope.AuthzSeq, data.Scope.AuthzMAC)
	}
	md := RenderReport(data)
	if !strings.Contains(md, data.Scope.AuthzMAC) {
		t.Fatalf("the markdown report does not cite the digest")
	}
	// The record number, the length of the chain and when its oldest record was
	// signed: a client holding an older report can see the history got shorter.
	for _, want := range []string{"رقم 1 من 1", "أول سجل في السلسلة بتاريخ", "طول السلسلة: 1 سجل"} {
		if !strings.Contains(md, want) {
			t.Fatalf("the markdown report does not say %q", want)
		}
	}
	if !strings.Contains(RenderReportHTML(data), "رقم 1 من 1") {
		t.Fatalf("the page does not say which record of how many the digest belongs to")
	}
	if !strings.Contains(md, AuthzNote) {
		t.Fatalf("the markdown report does not carry the sentence about what the digest proves")
	}
	page := RenderReportHTML(data)
	if !strings.Contains(page, data.Scope.AuthzMAC) {
		t.Fatalf("the page does not cite the digest")
	}
	if !strings.Contains(page, AuthzNote) {
		t.Fatalf("the page does not carry the sentence about what the digest proves")
	}
	for _, want := range []string{"ما اتعدلوش", "مش بيثبت", "المفتاح"} {
		if !strings.Contains(AuthzNote, want) {
			t.Fatalf("the sentence lost %q, so it no longer states the limit: %s", want, AuthzNote)
		}
	}
	for _, bad := range []string{"توقيع رقمي", "موقّع قانونياً", "يُعتد به قانوناً"} {
		if strings.Contains(AuthzNote, bad) {
			t.Fatalf("the sentence claims more than a key next to the record can prove: %q", bad)
		}
	}
}

// Every line of the verdict names the file it read, and the record where a
// record applies.
func TestVerifyLinesNameTheirFileAndRecord(t *testing.T) {
	dir, now := confirmedEng(t)
	lines := strings.Join(VerifyEngagement(dir, now).VerifyLines(), "\n")
	for _, want := range []string{
		AuthzPathFor(dir), ScopePathFor(dir), "record 1", "not proven",
	} {
		if !strings.Contains(lines, want) {
			t.Fatalf("a passing verdict does not name %q:\n%s", want, lines)
		}
	}
	editChain(t, dir, 1, func(m map[string]any) { m["authorized_by"] = "someone else" })
	failed := strings.Join(VerifyEngagement(dir, now).VerifyLines(), "\n")
	if !strings.Contains(failed, "FAIL verdict") {
		t.Fatalf("a failed verdict does not say so:\n%s", failed)
	}
	if !strings.Contains(failed, AuthzPathFor(dir)) {
		t.Fatalf("a failed verdict does not name the file it read:\n%s", failed)
	}
}

// A hand edit that opens a class the owner never agreed to is the edit that
// matters most: it turns a reading engagement into a shell on the target. The
// scope hash has to cover the payload classes, and the guard has to refuse the
// file rather than run it.
func TestTheScopeHashCoversThePayloadClasses(t *testing.T) {
	dir, now := confirmedEng(t)
	g, err := Load(ScopePathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	before := ScopeHash(g.Scope)

	editScope(t, dir, func(m map[string]any) {
		m["payload_classes"] = append(m["payload_classes"].([]any), ProofShell)
	})
	sc, err := LoadScopeFile(ScopePathFor(dir))
	if err != nil {
		t.Fatal(err)
	}
	if ScopeHash(sc) == before {
		t.Fatalf("adding %s to the scope did not change the scope hash", ProofShell)
	}
	res := VerifyEngagement(dir, now)
	if res.OK {
		t.Fatalf("verify passed on a scope that was given a class nobody granted")
	}
	if !strings.Contains(res.FirstFailure().Error(), "edited after it was signed") {
		t.Fatalf("the failure does not say the scope was edited: %v", res.FirstFailure())
	}
	if _, err := OpenEng(dir); err == nil {
		t.Fatalf("the guard opened an engagement whose payload classes were edited by hand")
	}
	// Re-confirming is the way back, and it writes a record that says what
	// changed, so the widening is in the history rather than only in the file.
	d := &Draft{Scope: *sc, Source: "test", SourceKind: "file"}
	if _, err := ConfirmDraft(dir, d, ConfirmOpts{By: "Ahmed", Now: now, HumanConfirmed: true}); err != nil {
		t.Fatalf("re-confirming: %v", err)
	}
	if res := VerifyEngagement(dir, now); !res.OK {
		t.Fatalf("the engagement does not verify after a re-confirm: %v", res.FirstFailure())
	}
}
