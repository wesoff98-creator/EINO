# Proof classes: exercised, or a named gap

The rule this table holds to: a class counts as exercised only when it ran
against a real target and the record of that run exists (a finding, a proof
record, or an audit line with the outcome). A unit test against a fake server is
evidence about the code, not about the class, and it is listed separately. A
class that cannot be exercised here gets a row saying why.

Class list read from `internal/sec/payload.go` today: 24 classes.

Status as of 2026-12-11 22:22 EET. The "run" column is what a real target
answered; the "test" column is what the suite covers.

| class | real-target run | suite | next step |
|---|---|---|---|
| proof.echo | yes, webgoat-lite `wg-xss-reflected`, portal `pt-xss-ref` | yes (10 test files reference the class) | none |
| proof.differential | yes, webgoat-lite `wg-sqli-login`, portal rows | yes (4 test files reference the class) | none |
| proof.time | **yes, tonight**: atlas `/timing`, payload `1'||sleep(2)||'`, medians 1000ms against 0ms over three samples each, `F-0978b271` (high, confirmed), audit seq 56-61, 6 of 6 requests. Written tonight: three samples a side, a floor of 300ms or three times the control spread, and no claim inside it | yes (1 test files reference the class) | none |
| proof.ssti | yes, webgoat-lite `wg-ssti` | yes (4 test files reference the class) | none |
| proof.redirect | yes, webgoat-lite `wg-open-redirect` (confirmed) | yes (5 test files reference the class) | none |
| proof.cors | yes, webgoat-lite `wg-cors` | yes (2 test files reference the class) | add a unit test, keep the run |
| proof.cmdi | yes, webgoat-lite `wg-cmdi` (3B portal run) | yes (2 test files reference the class) | add a unit test, keep the run |
| proof.authz | **yes, tonight**: Juice Shop `/rest/basket/7`, session 6 read session 7 basket, `F-fbcbc184`, high, confirmed | yes (3 test files reference the class) | none |
| proof.bola | **yes, tonight**: Juice Shop `/rest/basket/1`, `F-972c20e9`, high, confirmed | yes (2 test files reference the class) | none |
| proof.headers | **yes, tonight**: Juice Shop `/`, measured X-Content-Type-Options, Referrer-Policy, Permissions-Policy; stored nothing, because a measurement is not a finding | yes (1 test files reference the class) | add a unit test |
| proof.traversal | **yes, tonight**: webgoat-lite, canary planted and read, `F-f7c9997a`, confirmed | yes (5 test files reference the class) | none |
| proof.ssrf | **yes, tonight**: atlas `/fetch?url=`, `F-a80b1a23` (high, likely), audit seq 2-3 | yes (2 test files reference the class) | add a unit test; `likely` becomes `confirmed` on a same-bytes repeat |
| proof.xxe | **yes, tonight**: atlas `POST /xml`, read `/tmp/atlas-secret.txt` through an external entity, `F-47973766` (high, confirmed), audit seq 31-33 | yes (1 test files reference the class) | add a unit test |
| proof.storedxss | **yes, tonight**: atlas `POST /comments` then `GET /comments`, `F-08f0208e` (high, confirmed), audit seq 50-53. Juice Shop remains a target gap (captcha-gated) and that is not the class fault | yes (3 test files reference the class) | add a unit test |
| proof.massassign | **yes, tonight**: atlas `POST /profile` with a role field then `GET /me`, `F-f6b84228` (high, confirmed), audit seq 44-47 | yes (1 test files reference the class) | add a unit test |
| proof.oob | **yes, tonight**: atlas `/fetch`, our own listener on an ephemeral port received the token in the path, `F-92c8049e` (high, confirmed), audit seq 64, 1 request. Written tonight: the class opens the listener, hands the target a callback, and confirms only on the token | yes (1 test files reference the class) | none |
| proof.graphql | **yes, tonight**: atlas `/gql?query=`, introspection answered with `__schema`, `F-cb72d420` (high, confirmed), audit seq 10-12 | yes (1 test files reference the class) | add a unit test |
| proof.upload | **yes, tonight**: atlas `POST /upload`, file stored and served back, `F-bc64cc39` (high, confirmed), audit seq 37-39. The class gained `FileExt` (txt by default; pdf sends a real pdf header) because Juice Shop sniffs bytes and drops anything else | yes (1 test files reference the class) | add a unit test for `FileExt` |
| proof.shell | refused in code (needs a shell) | yes (3 test files reference the class) | stays refused; the row is the refusal |
| proof.persistence | refused in code | **no test** | stays refused |
| proof.credential | refused in code | **no test** | stays refused |
| proof.dump | refused in code | yes (1 test files reference the class) | stays refused |
| proof.dos | refused in code, no grant opens it | **no test** | stays refused, per the standing rule |
| proof.destroy | refused in code, no grant opens it | yes (2 test files reference the class) | stays refused, per the standing rule |

## A correction to this table's own method

The "suite" column was first filled by grepping test files for the class *string*
(`proof.cors`) instead of the Go constant (`ProofCORS`), which made nine classes
look untested when they are not: cors, cmdi, headers, ssrf, xxe, storedxss,
massassign, graphql and upload all have tests, and always did. The column is now
filled from the constant, which is the thing the code actually uses. The mistake
is recorded rather than silently fixed: the same slip is how a measurement gets a
number nobody can reproduce.

## What has to happen before this table can be called finished

1. Every row that says "not run" is either run against a real target on this box
   (webgoat-lite, portal, Juice Shop) or rewritten as a named gap with the
   reason, and a gap is a sentence an operator can act on, not "not implemented".
   As of 22:36: **18 exercised, 6 refused by design, 0 gaps, 0 left.** The last
   two, proof.time and proof.oob, were written tonight with a test each and run
   against the atlas target: time measured 1000ms against 0ms medians and stored
   `F-0978b271`; oob caught its own callback token and stored `F-92c8049e`.
   Earlier state: 16 exercised, 6 refused by design, 2 gaps, 0 left. The two gaps
   are missing implementations, not target problems: `proof.time` and `proof.oob`
   have no prover in `internal/sec/proof.go` and answer "class X is not built
   yet; it reports unverified rather than guessing". The three class-shape gaps
   from earlier tonight were closed by standing up `bench/targets/atlas`, a small
   local target with the shapes those classes need: XML entity expansion, a JSON
   profile that applies every field, an upload that stores and serves, and a
   comment page that renders raw.
2. The classes with no unit test get one, so a later change cannot quietly break
   a class that once worked.
3. The four refused classes keep a test that fails if any grant path opens them.

## The other three completion items

- **Canary on/off table. Done, both arms, on the 0.5B.** ON: `wg-traversal`
  detected by proof.traversal, precision 1.000, chain holds 2 `canary_plant` and
  2 `canary_cleanup`. OFF: `wg-traversal` not-tested, and seq 38 is the refusal
  `canary_write_not_granted`. Both arms labelled as the 0.5B.
- **One cold-start command.** `scripts/bench-arm.sh` proves model + target + arm
  + score + report. What is still missing is the recon half in one command:
  scan -> services -> params -> proof -> report with no one at the keyboard.
- **Green tree.** `go vet` clean and `go test ./...` passing as of the last run;
  re-run and rebuild the binary and tarball at the end, not the middle.

| `proof.enum` | exercised | Juice Shop `/rest/user/security-question?email=`, finding `F-6aad51b2`, audit seq 136: 134 bytes for the address that exists, 2 bytes for the one that does not, page stable across the repeat. Refuses a parameter that is not an identity name (a search box is not enumeration) and refuses without a known identity. Four tests in `internal/sec/proof_test.go`. |
