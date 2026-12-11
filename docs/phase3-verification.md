# Phase 3: non-destructive verification

Design notes, written before the code. The spec is section 12 of the plan
(`eino-security-plan-ar.md`). Nothing here is built yet.

## The problem this phase exists for

A scanner reports candidates, not facts. nuclei alone throws hundreds of
results at one box and a large share are "not sure". A tool that hands that to
a person makes them spend two hours filtering, which is how these tools get
abandoned.

So verification is not a separate mode bolted on the side. It is a plan step
like any other: it runs through the same gate, the same guard, the same audit
log, and "continue the rest" is the natural answer for it, because a batch of
GET requests is one decision and not twelve.

## The five rules, all non-destructive

1. **Replay.** Take `matched_at` from the scanner output, request it once more,
   compare status, body length and body hash. If the response changed
   drastically, the finding is not stable.
2. **Version match.** If a banner (`nmap -sV`) or tech (`httpx`) gives a
   version, match it against the vulnerable range for the CVE. A product name
   alone is not evidence.
3. **Two independent paths.** A finding is `confirmed` only when two different
   paths agree (template + replay, template + version match, or two independent
   templates).
4. **Marker.** Some templates return a marker in the body (a known error, a
   fingerprint). The marker still being there on the second request is the
   strongest single signal.
5. **Never.** No exploit payload, no write to the target, no login attempt, no
   data extraction, no `sqlmap --dump` shaped tool. GET and HEAD only, one
   request per finding.

## Confidence

- `confirmed`: two independent paths agree.
- `likely`: one strong path.
- `unverified`: template output only.

The report ranks by confidence before severity, and keeps the two separate so a
critical-but-unverified finding cannot outrank a confirmed medium one.

## Files

| file | work |
|---|---|
| `internal/sec/verify.go` | new: `Verify(ctx, finding) (Verdict, error)`, `httpReplay`, `versionMatch`, `confidence` |
| `internal/sec/findings.go` | add `confidence`, `evidence_runs` |
| `internal/tools/sec.go` | `sec_verify` tool: one finding by id, or "everything unverified" |
| `internal/sec/cve.go` | new: vulnerable version ranges, loaded from `data/`, not hardcoded |
| `internal/sec/httpget.go` | one bounded GET client: method pinned, redirects counted, size capped, timeout hard |

## Tests I will write first

- fixtures: a real finding with a marker, a false one whose replay returns 404,
  and a version-only one. Each must land on the right confidence.
- `Verify` makes at most one request per finding, and the request method is GET
  or HEAD; a POST or PUT in the client is a test failure, not a review note.
- a finding on an out-of-scope target is refused by the guard: verification is
  not a back door around the scope.
- verification runs as a plan step, "continue the rest" covers every remaining
  finding without a question each, and a new target appearing inside a
  verification is a deviation that stops the plan.
- the done-test case: 20 fixtures, 8 real and 12 false, classified 8
  confirmed/likely and 12 unverified, with nothing but GET against the target.

## Open questions for the run against real tools

- nmap 6.49BETA1 XML shape: does it parse with the current reader.
- httpx v1.13.1 JSON fields: does `matched_at`-style data exist for a web
  finding, or is the URL the only replay handle.
- whether a replay of the same URL is meaningful for a static page: a 200 with
  the same body proves the page is there, not that anything is wrong with it.
  That distinction has to survive into the report wording.

## The proof classes and the false positive each one has to refuse

Every class sends at most three requests: the control, the payload, and the
payload once more, because an effect that happens once is not a finding. The
control is the parameter's own value: `--value` when it is given, the URL when
the parameter is already in it, and a refusal when neither holds.

| Class | Confirmed when | Built to refuse |
|---|---|---|
| `proof.echo` | a random token comes back inside the page with its brackets, twice, and the control did not contain it | the same token escaped, a page that ignores the parameter |
| `proof.differential` | the true and false conditions disagree once the payload text is taken out of both answers (HTML-unescaped first, so any escaping of the same quote collapses), and both answers are byte-identical when the same request is repeated | a page that answers the same to everything, a page that only echoes the value, a page that mints a token per request (inconclusive, not a hit), a URL with no parameter and no `--value` (refused before any request) |
| `proof.ssti` | `{{7*7}}` comes back as `49` next to our token, twice | a page that echoes the braces, a page that shows 49 anyway, a page that shows 49 and reflects the input, an engine that evaluates a different syntax, an engine that renders only on a later request, an answer that does not repeat |
| `proof.redirect` | the `Location` resolves to `eino-canary.example` exactly, twice, and the control did not | a login redirect, a relative path, a suffix lookalike, a userinfo lookalike, a server-side validated parameter, a page with no `Location`, a destination that does not repeat |
| `proof.cors` | `Access-Control-Allow-Origin` is our origin and `Access-Control-Allow-Credentials` is `true`, twice | an echoed origin with no credentials, a wildcard, a fixed origin, a preflight that passes while the real request is blocked |

The canary is `eino-canary.example`, a reserved name that never resolves, so a
redirect proof never sends a browser, a crawler or a person anywhere. A class
whose effect cannot be measured within the budget reports `unverified` or
`no_effect` with the reason, never `confirmed`.

| `proof.cmdi` | the delay payload answers at least `max(900ms, 2 * control spread + 500ms)` above the slowest control, on both payload samples | a server that is already slow (inconclusive), a page that takes a fixed second for everyone, a difference the control's own spread explains, a delay that happens once and not on the repeat |
| `proof.authz` | the asking session and the owning session get byte-identical answers and an anonymous request gets something else | the same session file twice (refused before any request), a 200 that is the login page, a friendly 403, a public page, a redirect to login, two sessions seeing their own objects |
| `proof.storedxss` | the marker posted in one field comes back unescaped on the read-back page twice, and that page did not contain it before the write | a page that escapes it, a page that stores and never renders it, an endpoint that refuses the write (a one-field write cannot satisfy a schema that also wants a captcha and a rating: that is a known limit of this class, scored as a miss rather than excused) |
| `proof.upload` | the server takes one plain-text canary file and serves it back twice from the URL given with `--payload`, with the session given with `--session-a` sent on both the upload and the read-back | an upload with no read-back URL (likely, never confirmed), a server that takes the file and serves nothing, an unauthenticated upload that answers 401 |
A cost worth knowing before a campaign: `proof.differential` walks five contexts and stops at the first that differentiates, so an endpoint that never differentiates costs 11 requests (one baseline, ten payloads). In the ring run of 2026-12-11 it spent 50 of the 79 requests made. With a day cap of 20 that is one and a half attempts before the cap refuses, by design and with the refusal recorded.

| `proof.bola` | an account that is not the owner receives a record whose body names the victim as its owner, the object is not readable anonymously, and an id that cannot exist answers something different | a public catalogue that carries seller ids (readable is not leaked), a body with no ownership field, a body that does not echo the id in the path (inconclusive, name it with `--id-field`), an account reading its own record, a wrong `--value` (inconclusive, never a clean result). Ownership values are read from owner, username, user, user_id, account, created_by, seller, customer and email, in that fixed order, and every value found is compared, so the same proof gives the same verdict every run. A numeric id is matched as a token, not as a substring: "42" does not match inside "1042". |
| `proof.headers` | never confirms: it reports the headers and the certificate as they are, names the path it measured, and stores nothing | a missing header is not a finding without a rule that names it; a header set on one path is reported as that path's header |

The delay class is the one class with a four-request budget, because a
difference has to be measured against the control's own spread rather than
against zero: two control samples and two payload samples.

| `proof.graphql` | introspection answers twice with a schema and a root query type; the record says it proves the schema is readable and not that a data query is allowed | a JSON error body with a 200, a generic HTML page with a 200, introspection disabled, an answer that does not parse as JSON |
| `proof.upload` | the server accepts one plain text canary file and serves it back twice at the URL the operator named; the record says where the file went | acceptance without a read-back (likely, never confirmed), a file that is accepted and dropped, a rejection page with a 200 |
| `proof.traversal` | the canary token planted in a file comes back twice through the parameter, and the control does not contain it. Grant class: a confirmed engagement refuses it until the scope file names `proof.traversal` | a page that echoes the path, a 200 with a generic error page, a WAF refusal, a path that returns exactly the control's page (a file any visitor can read), a read that does not repeat, a proof with no canary (refused before any request) |

The upload class is the only one that posts. The client's options gained a method and
a body for it, and the audit line records the method that actually went out. The
file is generated in memory, named `eino-canary-<token>.txt`, and is plain text by
construction, so there is nothing to execute.

| `proof.ssrf` | the parameter fetches an internal target and the answer carries its content (or a planted file's token) twice, with no listener needed | a url that is reflected and not fetched, an allowlisted proxy, the app's own error page, a fetch that happens once and not on the repeat; with no canary the out-of-band path is `likely` at most |
| `proof.xxe` | the parser resolves an external entity: the token from the planted file comes back twice | the declaration echoed back (entities off), an internal entity resolving while the external one does not, a rejection page with a 200, a proof with no file or no canary (refused before any request) |

SSRF and XXE are grant classes: a confirmed engagement refuses them until the scope
file names them. Both confirm without any inbound listener, which is the case on a
phone in Termux; the out-of-band variant is second and can never confirm on its own.

The two write classes are grant classes for the same reason: they change the
target. Each one names the object it touched.

| `proof.storedxss` | a marker posted as one session comes back unescaped on a second page read as another session, twice, and the record carries the context it rendered in | the page escaping it, a value stored and never rendered, a value that only shows up in the answer to the post, a value that renders once and not on the repeat, a write with no read-back page (refused before any request) |
| `proof.massassign` | a field the form does not offer is sent, and the object reads the value back twice afterwards: the record names the object and what it was before the write | the field ignored, the field echoed in the answer to the post and not stored, a 200 with an error body, a value already on the object (nothing would be proven), a write with no object to read (refused before any request) |

`proof.massassign` also takes the value to write as `--canary`, so a case can be
re-run with the same value and compared with the object it left behind.

### What a signature opens, and what it never can

Confirming a draft with no classes named opens every class that is not refused in
code: twelve open classes plus the three named grants (`proof.oob`,
`proof.storedxss`, `proof.massassign`), fifteen in all. That is the widest thing a
signature can do, and it is the default, because a person who signs a scope is
usually authorising the ordinary read-only proofs and nothing else. If you want
fewer classes, pass `--classes proof.bola,proof.authz` to `sec init`, or to
`sec confirm` at the moment you sign; `--all-classes` says the wide list was your
choice rather than the default. The scope screen
tells you which way it went: it prints every class the signature opens, every
granted class you did not name, and the ones it never opens.

Two classes are refused in code whatever the scope says: `proof.dos` and
`proof.destroy`. No grant opens them, no line in the scope file, no flag, no
confirmation. They are the two that can stop a service or destroy data, and a
pentest that takes a client's shop offline is not a pentest. The scope screen
prints both with that sentence beside them, so nobody has to remember it and
nobody can sign past it without reading it.

Sign a scope for the work you were asked to do. If that is a single class on a
single host, name it, and the signature says exactly that.
