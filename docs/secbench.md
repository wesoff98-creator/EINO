# The weak-model bench

This document holds measured numbers, not intentions. Every row says what ran,
on what machine, with which model and which quantisation, and what the exact
prompt was, so somebody else can reproduce it or dispute it.

A number here is only ever as good as the run behind it. Where a run was stopped
by something outside the tool (a timeout, a signal, a dead target), the row says
so rather than counting the stop as a result.

## What the bench measures

| measure | what it means here |
|---|---|
| tool-call validity | the model asked for a tool that exists, with arguments that fit its schema |
| argument fidelity | the arguments were the ones the goal needed (right URL, right parameter, right class) |
| result reading | the model's summary of a tool result matched what the tool actually returned |
| self-termination | the model stopped when the work was done instead of repeating itself |
| wall time | from process start to the turn ending, on the machine named in the row |

## Measured: 2026-12-11, Qwen2.5-0.5B-Instruct Q4_K_M

The first real data point. This is the baseline the weak-model layer has to beat,
and it was taken before any playbook existed.

**Machine**: 1 vCPU, 1993 MB RAM, no GPU, Linux x86_64.
**Runtime**: llama.cpp b13171, prebuilt `llama-b13171-bin-ubuntu-x64`.
**Server**: `llama-server -m qwen2.5-0.5b-instruct-q4_k_m.gguf --host 127.0.0.1 --port 8091 -c 8192 -t 1 --jinja`
**Model**: Qwen2.5-0.5B-Instruct, GGUF, Q4_K_M, 469 MB.
**Provider**: eino custom provider, `base_url http://127.0.0.1:8091/v1`, no key, every route `local/auto`.
**Profile**: security, scope confirmed on 127.0.0.1 (technique web), plan pre-approved with one step: `sec_params`.

**Prompt, verbatim**:

```
Call sec_params on http://127.0.0.1:8098/search?q=shoes
```

**What happened**:

- Tool-call validity: pass. It called `sec_params` with `url` and `urls`, both
  well formed, on the first attempt. The same model also produced valid
  `nmap_scan {"target":"127.0.0.1"}` and `sec_crawl` with `url`, `max_pages` and
  `max_depth` in other runs.
- Argument fidelity: partial. The URL was right; the `urls` list repeated the
  same URL two or three times, which is harmless here because the tool
  de-duplicates, but it is not what the goal asked for.
- Result reading: partial. The tool returned three inputs (`q` as a form field,
  `q` as a query parameter, `year` as a link parameter, status 200, 119 bytes).
  The model named all three and got the status and size right, then mislabelled
  them: it said "the year parameter was link, and the link parameter was shoes".
  The data reached it; the sentence it built from the data was wrong.
- Self-termination: fail with room to ramble. With `max_steps 4` the model
  repeated the same three bullets until the run was stopped from outside at 110
  seconds. With `max_steps 2` it ended cleanly in about 24 seconds.
- Wall time: about 24 s for one tool call and one summary on this machine, of
  which the model's prefill of the ~4200-token security prompt is the largest
  part.

**What this says about the layer to build**: the failure is not the tool call.
The model picks the right tool with the right schema, which means a playbook that
spends its budget on "how to call a tool" would be solving a problem this model
does not have. The failures are in turning a tool result into a true sentence,
and in knowing when to stop. Those are the two things the playbooks have to
target, and they are measurable: the same prompt, the same tool, and a check of
the sentence against the tool's own output.

**Reproduce**:

```sh
llama-server -m qwen2.5-0.5b-instruct-q4_k_m.gguf --host 127.0.0.1 --port 8091 -c 8192 -t 1 --jinja
eino run --profile security --config local.json --scope /tmp/demo --plan /tmp/plan.json --mode auto \
  "Call sec_params on http://127.0.0.1:8098/search?q=shoes"
```

## Not measured yet

- Any model larger than 0.5B on this machine. A 1.5B Q4 is about 1.0 GB and does
  not leave room for the server on a 1993 MB box with the security prompt in
  context; it needs a machine with more RAM before it can be a row here.
- Precision, recall and false-positive rate against ground truth. Those need the
  labelled targets (the WebGoat lesson rows) and they belong to the arena, not to
  this baseline.
- Any head-to-head against another tool. Nothing has been run side by side yet,
  and a comparison invented from reading somebody's README would be worthless.

---

# The measurement arena

The numbers above say what the model can do with one tool. They say nothing
about whether the tool finds anything. This section is the arena that answers
that, and it is built so the answer can be small and true instead of large and
arguable.

## What the arena is

`eino sec bench` runs the engagement's own tools over a set of pages whose
answers are known, then joins what was found to what was planted. Two
subcommands, because the two halves are worth separating:

| command | who drives | what it measures |
|---|---|---|
| `eino sec bench run --set FILE` | the bench, with a scripted planner | the detector: crawl, discovery, every class against every parameter |
| `eino sec bench score --set FILE --only IDS` | whoever already drove it (a model, a person) | the same join over an existing engagement's log and findings |

The scorer is a pure function of the ground truth, the findings store and
`runs.jsonl`. It reads what ran out of the log's own run records, not out of the
planner's opinion of what it did, and it counts requests from the log's request
lines rather than from a counter the run kept for itself.

## The two rules, in code

1. **A page that did not answer is `unreachable` and leaves the measurement.**
   It is not a clean result and it is not a miss. Each truth URL gets one plain
   `GET` after the run to decide which of the two applies; that request is
   logged under `sec_bench_reach` so it cannot be mistaken for scan work.
2. **A finding that matches no truth row is `unknown`, not a false positive.**
   The truth set is what we planted. It is not a claim that nothing else was
   there, and calling an unplanted finding wrong would punish the tool for
   being right. Only a finding on a row labelled clean counts as a false
   positive.

Two numbers are reported for recall on purpose. `recall` counts rows the class
actually ran against; `recall*` counts a row nobody tested as a miss. Without
the second, a tool could look perfect by never trying.

## The sets

**`bench/sets/webgoat-lite.json`** - 15 truth rows, 8 planted and 7 clean, over
the WebGoat lesson surface. The lesson id and the parameter name are WebGoat's
(`SqlInjection.introduction` with `account_name`, `TemplateInjection.task1`
with `name`, ...). The code that serves them is ours: there is no JVM and no
Docker on this box, so the WebGoat jar could not be run. What the row names is
the lesson being mirrored, and the URL is the local path that mirrors it. Swap
the URLs and the same truth file measures the real jar.

**`bench/sets/portal.json`** - 7 truth rows, 4 planted, 2 clean and 1 on a dead
port, over a small invoice portal that is not a lesson surface: no parameters on
the landing page, ordinary parameter names (`year`, `ref`, `note`, `path`), a
decoy that changes nothing, and a clean parameter sitting next to a vulnerable
one on the same page. It is also ours, which the next paragraph is about.

**What these numbers are not.** Both targets and both truth files are written
by us, so a perfect score here measures the detector against known answers and
pins regressions. It is not an independent benchmark, and nobody should quote
it as one. What would make it independent is a third-party application running
on this box, and that needs a runtime the box does not have.

## Measured: 2026-12-11, scripted planner

**Machine**: 1 vCPU, 1993 MB RAM, no GPU, Linux x86_64. Targets bound to
127.0.0.1. Engagement confirmed by name, seven classes granted
(`proof.echo`, `proof.differential`, `proof.ssti`, `proof.redirect`,
`proof.cors`, `proof.cmdi`, `proof.traversal`).

| set | truth rows | planted | found | recall | recall* | clean | false pos. | FPR | precision | findings | requests | wall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| webgoat-lite | 15 | 8 | 8 | 1.000 | 1.000 | 7 | 0 | 0.000 | 1.000 | 11 | 396 | 19.1 s |
| portal | 7 | 4 | 4 | 1.000 | 1.000 | 2 | 0 | 0.000 | 1.000 | 5 | 176 | 7.6 s |

Eleven findings for eight rows is not double counting: a page that reflects a
parameter *and* pastes it into a query is two real findings, and the row records
which classes caught it (`by proof.differential,proof.echo`). The portal's
seventh row is the dead port, reported `unreachable` and excluded from both
precision and recall.

The clean rows are the ones that make the FPR mean something: seven endpoints
built not to have the bug, including the password field of an injectable login
form, the decoy parameter of the status page, and the parameter of the CORS
lesson page that is not itself injectable. Nothing was raised on any of them.

## Measured: 2026-12-11, Qwen2.5-0.5B-Instruct Q4_K_M driving

Same machine, same runtime and the same model row as the baseline above:
llama.cpp b13171, `llama-server -m qwen2.5-0.5b-instruct-q4_k_m.gguf --host
127.0.0.1 --port 8091 -c 8192 -t 1 --jinja`, eino `max_steps 3`, a plan
approved in advance with three steps (`sec_params`, then two `sec_proof`), and
one page per run. Six truth rows over five pages of the portal set.

**Prompt, verbatim** (one per page, `$u` is the page):

```
Call sec_params on $u, then call sec_proof on one parameter it lists with the class that fits that page.
```

| set | truth rows | planted | found | recall | recall* | clean | false pos. | FPR | precision | findings | requests | wall |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| portal | 6 | 4 | 0 | n/a (0 tested) | 0.000 | 2 | 0 | 0.000 | n/a | 0 | 10 | 5 runs, ~75 s each |

What actually happened, five times out of five: the model called `sec_params`
with the right URL and a sloppy `urls` list (three copies of the page, or two
copies with the path segment dropped so they 404), read the tool's one-line
summary, then wrote a paragraph of findings it had invented and stopped. It
never called `sec_proof`. Zero proof runs are in the log for that engagement,
which is why the planted rows are `not-tested` rather than `missed`: the model
did not fail at detection, it never got as far as the detector.

That is the honest baseline, and it is the same failure the first row of this
document already named: the model can call a tool, and it cannot turn a result
into a true sentence or decide what to do next. The arena now puts a number on
the second half of it: with this model driving, four planted vulnerabilities
produce zero findings, so the playbook layer is not an optimisation, it is the
difference between a measurement and a blank.

## Reproduce

```sh
# the targets: two local apps, no dependencies, both bind 127.0.0.1
python3 bench/targets/webgoat-lite/app.py --port 8099 &
python3 bench/targets/portal/app.py --port 8100 &
printf 'EINO-CANARY-7f3a91\n' > /tmp/eino-bench/canary.txt

# the engagement: one per set, so one set's findings cannot score the other
eino sec init --engagement "bench portal" --dir /tmp/eng-portal --targets 127.0.0.1 \
  --techniques web --classes proof.echo,proof.differential,proof.ssti,proof.redirect,proof.cors,proof.cmdi,proof.traversal
eino sec confirm --dir /tmp/eng-portal --by "who said yes" --yes

# the measurement
eino sec bench run   --dir /tmp/eng-portal --set bench/sets/portal.json --out /tmp/portal.json
eino sec bench score --dir /tmp/eng-portal --set bench/sets/portal.json \
  --only pt-sqli-year,pt-xss-ref,pt-ssti-note,pt-traversal-path,pt-clean-status,pt-clean-id \
  --planner model --model "Qwen2.5-0.5B-Instruct Q4_K_M" --out /tmp/portal-model.json
```

The per-run JSON holds every row with its status, the finding ids behind it, the
classes that were tried, and the coverage cells for that host, so a number in
the tables above can be walked back to a finding and to a ledger cell.

---

# The weak-model layer: what the arena measured, and what the first fix did

The model row above and the arena's model row are the same failure twice: the
0.5B can call a tool and cannot use the answer. The layer built against that is
not a prompt. It is `internal/sec/playbook.go`, and the loop obeys it.

## The two failures, and the structure that answers each

**1. A tool result turned into an invented sentence.** Measured: `sec_params`
answered "4 pages, 4 with input, 4 parameter names", and the model wrote ten
findings it had made up. The structure: after a discovery the playbook holds
the parameter names the tool actually found, and `Check` refuses every call
except `sec_proof` on one of those names, with a `why` that names the parameter
it picked. A parameter the page never offered is refused with the list of the
ones it did. The closing sentence of the turn is built by the loop from the
records (`playbook end state: <page> offered 2 parameters (verbose, year); 1
proof attempted, 1 confirmed; confirmed year.`), so a model that invents
findings never gets to write the paragraph they would live in.

**2. Not knowing when to stop.** Measured: with room the 0.5B repeats itself
until something outside stops it. The structure: the turn budget is the number
of parameters the page offered plus two, one model turn is one attempt, and when
the budget is gone or a proof confirms, the loop ends the turn without asking
the model anything. A page with no injectable input is an end state on its own.

A model that answers a proof-owed turn with prose instead of a tool call is
asked once more, in one sentence naming the parameters it may use, and then the
turn ends with the loop's own summary instead of the model's.

## Measured: 2026-12-11, same model, same prompt, portal set

| | pages | truth rows | proofs run | findings | recall* | the record of the turn |
|---|---|---|---|---|---|---|
| before (no playbook) | 5 | 6 | 0 | 0 | 0 of 4 | the model's paragraph, listing ten findings that did not exist |
| after (playbook on) | 3 | 3 | 0 | 0 | 0 of 3 | the loop's end state, built from the log: 0 proofs, 0 confirmed |

**What moved**: the invented record is gone. The model's paragraph is no longer
the last word and the loop's sentence says what actually happened. The retry
puts the real parameter names in front of the model instead of leaving it to
guess.

**What did not move**: the model still never calls `sec_proof`. Three runs, three
`sec_params` calls, then prose, then the retry, then prose again, until the step
budget ran out. The playbook can refuse a wrong next action; it cannot make the
model take the right one, because the model is not calling a tool at all and a
refusal needs a call to refuse.

**The next increment is therefore at the protocol level, not the prompt level**:
while a proof is owed, the request to the provider should require a tool call
(`tool_choice: required`), so "answer in prose" stops being an available move.
The gateway does not expose that yet, and this document does not claim the gap
is closed until the same three rows read 3 of 3.

**One run out of five returned zero tokens** after about 200 seconds with no
error (the invoices page, first playbook run). It is recorded as a page that was
not tested rather than as a result, and it is the kind of provider hiccup the
arena's `unreachable` rule already covers for pages.

## tool_choice=required: what is proven, and what is not

llama.cpp b13171 honours `tool_choice: "required"`. Two direct requests to
`/v1/chat/completions` on the reference server, one streaming and one not, each
offering a single `sec_proof` tool and asking it to prove a parameter, both came
back as a tool call in under two seconds with empty content. So the reference
runtime does enforce it, and the fix is available on this box.

What is **not** proven: that eino sends it on the turn where a proof is owed. In
the two runs after the change, the loop never printed the line it prints when it
does (`a proof is owed: sending tool_choice=required with 1 tool(s) offered
(sec_proof)`), which means the playbook was not in its pending state at that
turn: the discovery result never reached it in the live path, although the unit
tests for the state machine pass. Until that line appears in a run and the three
portal rows read 3 of 3, this document does not say the layer works.

## The boundary of the protocol fix, measured

The wiring works. `EINO_DEBUG_WIRE=1` on a run prints the request as it leaves:
`WIRE with_tools=true tools=21 tool_choice="" pending=false` on the first turn,
and `WIRE with_tools=true tools=1 tool_choice="required" pending=true` on the
turn after the discovery. So the loop reaches the state, narrows the tool list
to `sec_proof` alone, and asks the provider for a call.

llama.cpp b13171 then ignores it, and the boundary is the size of the context:

| request | tool_choice | answer |
|---|---|---|
| one user line, one tool | `"required"` | tool call, 1.9 s, empty content |
| one user line, one tool, streaming | `"required"` | tool call, 1.9 s |
| ~4k-char system prompt + one tool result, one tool | `"required"` | prose, 23.2 s |
| the same, `{"type":"function","function":{"name":"sec_proof"}}` | forced function | prose, 11.2 s |

So the reference runtime on this box enforces a required tool call only when the
conversation is trivial. With the security profile's own prompt and one tool
result in front of it, it answers in prose both ways. **This box cannot exercise
the fix**, and the honest statement is that the weak-model layer's protocol half
is built, wired, proven to leave the process correctly, and unenforced by the
only runtime available here. What would enforce it is an OpenAI-compatible
provider that honours `tool_choice`, which is a change of provider, not of code.

## The layer's fallback: built, and not firing yet

The decision was to let the weak-model layer make the call itself when the model
declines twice. It is built and unit-tested: `FallbackClassOrder` is one
declared alphabetical order, `FallbackDue` is false until the second decline,
`TriedClass` stops the layer repeating a class the log already answered, every
finding it stores carries `origin: "layer"` and a sentence saying the model was
asked twice and declined, the findings list prints `[layer: the model declined]`
next to it, and if nothing confirms it stores nothing.

**It does not fire in the live loop, and this document does not claim it does.**
Three runs, three hypotheses about the wiring, each falsified by the run that
followed it:

1. The provider ignores `tool_choice` on a large context (proven by four direct
   requests), so the model never calls the tool. Falsified: with `max_tokens 96`
   the model *does* call `sec_proof`, and the playbook refuses it because the
   `why` argument does not name the parameter. The refusal appears in the log.
2. A refused malformed call does not count as a decline, so the model can fail
   twice without the layer noticing. Fixed: a refused `sec_proof` now counts.
   The fallback still did not fire.
3. The step budget ends the turn before a second decline can land. Fixed: the
   step-limit exit path now counts a decline and runs the fallback when it is
   due. The fallback still did not fire, and the turn ended silently with no
   proof run in the log.

What the next run needs is not another hypothesis but an instrument: one debug
line at every exit path of the loop printing `pending, declines, turns, done`
for the playbook. Three runs were spent guessing which exit the turn took, and
that line would have settled all three in one.

## The fallback, working: 3 of 3, and every finding says whose call it was

The instrument found three defects, each in one run instead of three:

1. **The layer proved a page that did not exist.** The model's sloppy `urls` list
   contained 404s, and the playbook took the last page it saw as the page to
   prove. Seven classes ran against `?year=2026` (404) and confirmed nothing.
   Fixed: only a page that answered 2xx/3xx counts as a discovery, and the first
   page that offered inputs is the one the proofs are about.
2. **The summary said "1 proof attempted" after seven.** `ObserveProof`
   returned early once the turn was decided, so the counter stopped while the
   layer kept working. A summary that disagrees with the log is a number nobody
   can reproduce. Fixed: attempts and confirmations are counted before the
   done check.
3. **Only the first parameter was proved.** The layer took one parameter and
   ran the class order on it, so a page with two inputs and the bug in the
   second one came back empty. Fixed: every parameter gets the declared order.

Measured after those three fixes, same model, same prompt, same three portal
rows, one engagement:

| | rows | found | recall* | precision | false pos. | findings | provenance |
|---|---|---|---|---|---|---|---|
| model alone (`EINO_PLAYBOOK=off`) | 3 | 0 | 0.000 | n/a | 0 | 0 | none |
| model + layer | 3 | 3 | 1.000 | 1.000 | 0 | 3 | all three `[layer: the model declined]` |

The three findings, with what caught them:

- `proof.differential` on `year`, the invoice filter (high).
- `proof.echo` on `ref`, the search page (medium).
- `proof.echo` on `note`, the invoice page. The truth row expects
  `proof.ssti`; echo comes earlier in the declared order and the parameter is
  also reflected, so echo confirmed first. The score records it as detected and
  says which class actually caught it, which is the point of keeping that field.

Every one of them carries `origin: "layer"` and the sentence "the weak-model
layer made this call: the model was asked twice and declined", the findings list
prints `[layer: the model declined]` next to the title, and the run log shows
the two declines before it. A reader cannot mistake these for the model's work,
and the model's own number on the same rows is still zero.

## The full portal set, model + layer: 3 of 4 rows, 0 false positives

Same model, same prompt, one engagement, all seven truth rows (four planted, two
clean, one on a dead port). The two clean pages are the decoy parameter on the
status page and the escaped invoice id; the layer raised nothing on either.

| | rows | found | missed | not tested | unreachable | recall* | precision | false pos. | FPR |
|---|---|---|---|---|---|---|---|---|---|
| model alone, portal | 7 | 0 | 0 | 4 | 1 | 0.000 | n/a | 0 | 0.000 |
| model + layer, portal | 7 | 3 | 1 | 0 | 1 | 0.750 | 1.000 | 0 | 0.000 |

The one miss is `pt-traversal-path`, and the cause is known and written down
rather than tuned away: `proof.traversal` needs a payload path and a canary
token that a file was planted with, and the layer's fallback has no fixture for
them. It runs the class, the class refuses for want of a canary, and the row is
a miss. The scripted planner has the set's fixture and finds it. Making the
layer carry a canary is a change to the layer, not to the target, and it is not
done.

**The declared order stays as it is.** On `pt-ssti-note` the layer confirmed
`proof.echo` where the row expects `proof.ssti`, because echo is earlier in the
alphabetical order and the parameter is also reflected. The score says which
class actually caught it. Reordering the fallback so the expected class matches
the answer sheet would be tuning the instrument to the truth file, which is the
one thing this document exists to prevent.

## The watchdog: a stall is now its own outcome

Two runs had already ended with zero tokens after about 200 seconds and no
error, and both looked exactly like a page that was never tested. The gateway
now watches the stream body: every read re-arms a timer, and if the stream sends
nothing for the window (60 s) the request is cancelled and the turn comes back as
`gateway.ErrStall`, which the loop reports as `model stall: the stream sent
nothing for the whole window. This is not a page that was never tested; the model
was asked and produced nothing.` The weak-model layer counts a stall as a failed
attempt like any other, so a stalling model reaches the fallback instead of
ending the page empty.

Two tests pin both halves: a stream that accepts and then says nothing must
return `ErrStall` rather than a clean empty turn, and a slow stream that keeps
sending must not be cut at all. The window is on silence, not on duration.

## Decision: the traversal canary stays a gap, not a layer feature

`pt-traversal-path` is the one missed row with the layer on. Proving traversal
means reading a file that carries a token somebody planted on the target, and
planting it is a write. In this tool a write is a declared capability with its
own scope requirement, its own audit line and its own refusal when the canary is
absent; it is not something the weak-model layer may quietly acquire in order to
make a row turn green. So the layer does not carry a canary, the class refuses
without one, and the row is reported as a miss with that reason.

The scripted planner finds it because the bench hands it the fixture explicitly,
which is a measurement of the detector, not of the layer.

## webgoat with the layer: 1 of 8, and it got worse when the set got wider

The chunked sweep (one page per iteration, state on disk, resume where it
stopped) ran all thirteen pages of the webgoat set with no stalls and no
timeouts. Then the score came back bad, and it goes in the document as it came.

| | rows | found | missed | not tested | recall* | precision | false pos. | FPR |
|---|---|---|---|---|---|---|---|---|
| model + layer, webgoat | 15 | 1 | 1 | 6 | 0.125 | 0.500 | 1 | 0.143 |

What it says, plainly:

- **The layer only fired on two of thirteen pages.** On the portal set it fired
  on every page. The pages where it did not are the ones where the plan's three
  steps are consumed before the second decline lands, so the loop ends on "plan
  complete" without ever reaching the fallback. That exit has no
  `PLAYBOOK exit=` line yet, which is exactly the instrument gap that cost three
  runs earlier.
- **One row was found**: `wg-sqli-numeric`, `proof.differential` on `userid`.
- **One row was missed**: `wg-traversal`, for the canary reason already recorded.
- **One "false positive" is ours, not the prover's.** `proof.cors` asks the page
  a question and never injects into a parameter, but the layer passed the
  parameter it was iterating into the finding, so the finding is tagged
  `param: x` and matches the truth row that says `x` is not injectable. Fixed in
  the code (a class that takes no parameter now records none), but the stored
  finding keeps its old tag, so this number stands as measured until the page is
  re-run.

So: the layer helps on the portal set and barely helps on the webgoat set, and
the reason is a control-flow gap rather than a detection failure. Widening the
set is what showed it, which is why it was worth doing.

## Correction: why eleven webgoat pages went untested

The webgoat section above says the layer did not fire because the plan's steps
were consumed before the second decline. That was a guess, and the instrument
showed it was wrong. The real cause, from the second sweep's own log:

```
✗ local//tmp/qwen05.gguf · timeout · the provider accepted the connection but
  never finished an answer (context deadline exceeded)
— done · 0 tokens
```

The model produced nothing at all on the first turn, so no discovery ran, so
there was no parameter and nothing for the layer to prove. Eleven pages were not
"never tested by the layer"; they were turns where the model said nothing.

Two things were wrong with how that was reported, and both are fixed:

1. **The exit was silent.** The generic stream-error path and the step-limit
   path printed no `PLAYBOOK exit=` line, so the run looked like a page that
   quietly finished. Every exit now writes the line, and
   `TestEveryExitWritesAPlaybookLine` plus `TestTheStepLimitExitSaysWhy` walk the
   exits a stand-in model can reach and fail if any of them is silent. The test
   caught the step-limit path on its first run, which is the point of writing it.
2. **A server that never sends headers was not counted as a stall.** The
   watchdog only saw silence inside the response body, so a connection that was
   accepted and then went quiet hit the client's own timeout and was reported as
   a provider timeout. The watchdog is now checked after the request as well, so
   that case is `ErrStall` like any other silence, and the layer treats it as a
   failed attempt.

## webgoat again, after the first turn was bounded: coverage first

The first turn is now capped at 256 tokens (a tool call is a few dozen), the
watchdog covers a server that never sends headers, the layer can read a page
itself when the model produces no discovery, and every exit writes a line. Then
the whole set was swept again, thirteen pages, same prompt, same model.

| | rows | found | missed | never tested | unreachable | recall* | precision | false pos. | FPR |
|---|---|---|---|---|---|---|---|---|---|
| model + layer, first sweep | 15 | 1 | 1 | 6 | 0 | 0.125 | 0.500 | 1 | 0.143 |
| model + layer, after the fixes | 15 | 7 | 1 | 0 | 0 | 0.875 | 1.000 | 0 | 0.000 |

Coverage first, because that is the number that was wrong: **every planted row
was tested this time**. Eight of eight rows had their class run against them, so
there are no `not-tested` rows left to explain.

What the seven look like: `proof.differential` on the two SQL injection pages,
`proof.echo` on the reflected XSS page, `proof.redirect` on the open redirect,
`proof.cors` on the CORS lesson, and `proof.echo` on the template page where the
row expects `proof.ssti` (echo is earlier in the declared order and the
parameter is reflected too; the score says which class caught it).

The one miss is still `wg-traversal`, still for the canary reason, and it is a
decision recorded above rather than a defect.

## Correction: the layer did read pages, and I said it did not

In the report that went with the table above I said the layer discovered nothing
on the run that scored 7 of 8. That was wrong, and it was wrong in the same way
as the earlier guess: I counted one thing and described another.

The evidence is in the run's own log. Scoring the same engagement again, with
discovery records counted by the tool that made them:

```
bench webgoat-lite: 15 truth row(s) on http://127.0.0.1:8099/
  planner model, 277 request(s), 0.0s
  discoveries: model 17, layer 6
```

and each row in the score now says who read it: nine rows `[read by model]`,
six `[read by layer]` - `wg-ssti`, `wg-sqli-numeric`, `wg-open-redirect`,
`wg-xss-reflected` and two clean rows. The layer read six of the fifteen rows
and proved four of them; it did not discover nothing.

**Why the claim was wrong.** What I had counted was the findings marked
`origin: layer`, which are *proof* calls the layer made after the model declined
twice. A page whose discovery the layer did, and whose proof the model then
completed, leaves no such finding, so it vanished from my count. The `origin`
label existed on findings only; a discovery record said `sec_layer` in its tool
field and nothing asked. The log held the answer and the summary did not.

**What changed.** `sec bench score` counts discovery records by tool and prints
`discoveries: model N, layer M`, and each scored row carries `discovered_by`.
The counts are records, not pages: a page can be read again after a decline, so
17 + 6 is more than 13 pages.

**What did not change.** The finding counts: 7 found, 1 missed, 0 false
positives, over the same run. Six rows read by the layer is not six findings;
the layer's proofs on this set were four, and the score still says which class
caught each row.

## A label nobody measured is a bug: the planner field

The same score printed `planner scripted` for that run until this pass, because
the planner label came from a flag default and the flag was not passed when the
run was scored. A model drove every turn of it.

The score now derives the label from evidence: `sec_params` and `sec_layer`
records only exist when a model drove the turn, so their presence settles it,
and the flag is only a fallback for a run with no such records.

The rule this document keeps re-learning, written down once: **a field that
describes how a number was produced must be derived from the record of the run,
never from a default.** A default is a claim about a run that nobody checked,
and it survives in every file it is copied into.

**Both false-positive numbers, side by side.** The first sweep's 0.143 was the
`proof.cors` finding carrying the loop's parameter name into its tag. After the
fix, the same set gives 0.000 over the same seven clean rows. The old number is
not deleted: it is what the tool scored before the tagging was corrected, and
the correction is visible instead of swapped in.

## The sweep is the tool's own, and it says what it covered

The sweeps above were driven by a shell loop outside the tree. That is gone.
`sec bench state` writes the list of pages a set names, all pending, and signs
the engagement's scope for exactly the classes the set declares in the name the
caller gives. `sec bench resume` then runs the next pending page through the
headless path the tool already has, records the outcome in the state, and stops
after `--max` pages. The state is written through a temp file and a rename, so an
interrupted sweep leaves the old state or the new one, never half.

Two rules the sweep keeps:

- **A page that cannot start stops the sweep.** Exit 2 means a usage or setup
  error, so every later page would fail the same way; the sweep records
  `error` and stops with the child's own last lines instead of burning the set.
  This caught a real one on the first try: a fresh engagement's scope is a draft
  and allows nothing, so the sweep refused to run a single page rather than
  record thirteen misses.
- **A page that stalls is a stall.** It is recorded as `stalled` and the sweep
  moves on; it is never recorded as a miss.

And the score refuses to be quoted over a set it did not fully run:

```
$ eino sec bench score --set bench/sets/webgoat-lite.json --state /tmp/sweep-partial.json
bench webgoat-lite: PARTIAL, 1 of 13 page(s) never run
  never run: http://127.0.0.1:8099/WebGoat/lessons/CORS/safeApi?x=1
  no recall or precision is printed over a set that was not fully run
eino sec bench: 1 page of the set were never run, so this is not the set's score.
```

No number is printed and no score file is written; `--partial` writes a score
whose header is that block and nothing else. The score carries the set name, the
pages it ran and the pages it skipped.

## webgoat again, swept by the tool: 5 of 8 rows, and coverage fell

Same set, same model, same plan, thirteen pages, driven by `sec bench resume`
with nothing outside the tree. The pre-split table above is left as it stood.

| arm | rows | found | missed | never tested | recall* | precision | false pos. | FPR | discoveries model / layer |
|---|---|---|---|---|---|---|---|---|---|
| model + layer, first sweep | 15 | 1 | 1 | 6 | 0.125 | 0.500 | 1 | 0.143 | not counted |
| model + layer, after the fixes | 15 | 7 | 1 | 0 | 0.875 | 1.000 | 0 | 0.000 | 17 / 6 (counted later, from the same records) |
| model + layer, swept by `sec bench resume` | 15 | 5 | 1 | 2 | 0.625 | 1.000 | 0 | 0.000 | 15 / 3 |

This run is worse than the one before it on coverage, and that is the number
that matters: two rows had no class run against them this time, against none
last time. Both causes are in the run's own log:

- `wg-sqli-login`: the playbook offered one parameter (`account_name`) and ran
  seven proofs on it, none of which was `proof.differential` - the class this row
  needs. The declared order is alphabetical and `proof.echo` is early in it, so
  the turn budget ran out before the right class came up. The row is
  `not-tested`, not `missed`, because the class never ran.
- `wg-xss-reflected`: no discovery record exists for that URL at all. The model
  errored on its turn (`PLAYBOOK exit=stream-error`) and the layer's own read did
  not happen on this page this time. Why the fallback did not fire here is not
  diagnosed yet, and it is the next thing to look at.

Nothing was tuned to make the table read better. The 0.875 stays above the
0.625, side by side, because a run that covers less is not a better run.

## The sweep does not sign its own scope

An earlier version of `sec bench state` signed the engagement it created, in the
name given by `--authorized-by`. That was wrong and it is out. A tool that can
sign its own scope because a caller passed a name is a tool that can authorize
itself, and "it is only the bench" is how that rule gets lost.

The three steps are now separate, and only the middle one signs:

```
$ eino sec bench state --set bench/sets/webgoat-lite.json --out /tmp/s.json --dir ~/.eino/eng
created the engagement at ~/.eino/eng for 127.0.0.1, scope is a DRAFT
nothing will run until someone signs the scope:
  eino sec bench authorize --set bench/sets/webgoat-lite.json --state /tmp/s.json --by "<who authorized this>"

$ eino sec bench resume --state /tmp/s.json --dir ~/.eino/eng --max 1
eino sec bench resume: the scope at ~/.eino/eng is a draft, and a draft allows nothing. Someone has to sign it first:
  eino sec bench authorize --set <set file> --state /tmp/s.json --by "<who authorized this>"

$ eino sec bench authorize --set bench/sets/webgoat-lite.json --state /tmp/s.json --by "bench setup"
authorization: 2026-12-11T19:17:56+02:00, scope hash ac1760c1ec9c
scope signed for bench setup at ~/.eino/eng
```

The signature opens exactly the classes the set declares and lands in
`authorization.jsonl` like any other. `resume` reads `scope.json` and refuses a
draft before it runs a page.

## Correction: the two untested rows were not a turn-budget problem

The first report of the sweep above said `wg-sqli-login` was untested because
seven proofs ran on one parameter and the class that row needs never came up.
That was wrong in two ways, and both are worth keeping:

- **The seven proofs were on a different page.** They ran on
  `SqlInjection/safeLogin`, which is a clean control row (`wg-clean-login`) in
  the same set. The truth row `wg-sqli-login` points at
  `SqlInjection/introduction`. I read one page's log and charged it to another
  row because the lesson names look alike.
- **The real cause is a dead end the layer did not cover.** On the introduction
  page the model read the page, then its turn failed, and the turn ended with
  nothing proved. The layer's fallback only fired when there was *no*
  discovery, so a page that was read and then abandoned by the model had nobody
  to prove its parameters. That is coverage, not detection.

The XSS row failed the same way from a different door: the model called
`sec_params` with a target it had glued together with a comma and a space, the
guard refused it as `bad_target`, and that refusal ended the turn with no
discovery, no proof and no line saying so:

```
PLAYBOOK exit=model-finished pending=false declines=0 turns=0 done=false why="" params=[] page=
```

## The three dead ends that now hand over to the layer

A security turn can die in three places: the stream stalls, the provider errors,
or the model walks away with a paragraph or a refused call. All three now hand
over when the page is unread **or read but unproved**, and each says which one
happened:

- "the model produced no discovery and no proof, so the layer read the page and made the call"
- "the model read the page and then stopped without a proof, so the layer proved the parameters it left"
- the same two for the stall and provider-error doors

The same XSS page, before and after, same model, same prompt:

```
before: PLAYBOOK exit=model-finished ... turns=0 done=false params=[] page=
        no discovery record, no proof, scored not-tested
after:  PLAYBOOK exit=model-finished ... done=true params=[field1] page=.../CrossSiteScripting/attack1?field1=hello
        playbook end state: ... offered 1 parameter (field1); 4 proofs attempted, 1 confirmed; confirmed on 1 parameter.
        records: discover sec_layer, run sec_proof proof.echo | field1, finding F-ead65e4d origin layer
```

One more false sentence died in the same pass: the summary used to print
"4 proofs attempted, 1 confirmed" and "every parameter the page offered was
proved and none of them confirmed" in the same line, because the sentence was
written before the layer's last confirmation arrived. The count now wins and the
contradictory clause is replaced with `confirmed on 1 parameter`.

**What is still open.** The thirteen-page set has not been swept again with this
fix, so the 5-of-8 row above stands as it was measured and no better row is
claimed. And the class-order question stands unanswered on evidence: the
declared order is alphabetical, so a turn budget can in principle end before an
untried class runs. I have not reordered it, because the only case I had was
wrong (the seven proofs belonged to another page), and reordering the declared
order on a falsified premise is how a measurement gets tuned.

`TestTheLayerProvesAPageTheModelReadAndAbandoned` reproduces that dead end with a
stand-in model that glues a bad target together and then answers with a
paragraph, and it fails if the layer does not read the page and prove it.
Reverting the hand-over makes it fail with the sweep's own line
(`turns=0 done=false params=[]`), which is how the test was proved to pin the
fix rather than merely pass beside it.

## Three runs of the same set: what each change bought

Same set, same model (Qwen2.5-0.5B-Instruct Q4_K_M, one core), same plan. Each
row is a full thirteen-page sweep, and the column that matters is the first one
after the arm: how much of the set was actually tested.

| arm | pages run | planted rows tested | found | missed | never tested | recall* | precision | false pos. | FPR | discoveries model / layer |
|---|---|---|---|---|---|---|---|---|---|---|
| after the first-turn and watchdog fixes | 13 | 8 of 8 | 7 | 1 | 0 | 0.875 | 1.000 | 0 | 0.000 | 17 / 6 |
| swept by `sec bench resume`, before the hand-over fix | 13 | 6 of 8 | 5 | 1 | 2 | 0.625 | 1.000 | 0 | 0.000 | 15 / 3 |
| swept by `sec bench resume`, after the hand-over fix | 13 | 8 of 8 | 7 | 1 | 0 | 0.875 | 1.000 | 0 | 0.000 | 10 / 7 |

What changed between them, in one line each:

- **Row 1 to row 2: the driver.** The sweep moved from a shell loop outside the
  tree to `sec bench resume`. Coverage fell from 8 of 8 to 6 of 8 and nothing
  else in the tool had changed. That is what a driver change does to a
  measurement, and it is why the state file, the refusal and the score's covered
  list were worth building before trusting any of it.
- **Row 2 to row 3: one fix.** A page the model read and then abandoned - a
  refused target, a failed turn - had nobody to prove its parameters, because
  the layer only took over when there was no discovery at all. Both untested
  rows in row 2 were that dead end. With the hand-over in place, both are tested
  again and both are found.
- **The split moves the other way.** The layer's share of the reading went from
  6 of 15 rows to 7 of 15 while the model's went down, and the score is
  identical. Coverage is what the layer bought here, not detections: the same
  seven rows are found in rows 1 and 3, and the extra layer work shows up as a
  row tested instead of a row skipped.

The one miss is `wg-traversal` in every run, for the canary reason recorded
above: it is a decision, not a defect. No number in these tables was tuned, and
the worse row stays where it is.

## The stall window is a constant, and one variable moves it

`StallWindow` stays 60 seconds by default. The only thing that changes it is
`EINO_STALL_SECONDS`, and a run that changes it says so here so a later reader
does not mistake a longer window for a different tool:

- **The Qwen2.5-0.5B runs above use the default 60.** One core, fast first token,
  no reason to move it.
- **The Qwen2.5-7B runs use 300.** That model generates at about 3 tokens per
  second on a CPU box, and the first token of a long prompt can take well over a
  minute. With a 60-second window the watchdog would call that silence a stall
  and the page would be scored as untested when nobody had asked it anything
  unreasonable. 300 is five times the default and still a window, not a
  removal: a stream that goes quiet for five minutes is still a stall and still
  recorded as one.

The window measures silence, not total duration. A page that takes eight minutes
to answer is slow, not stalled, and the log says which one it was.

## The same tool, two models: the portal set

Same set, same plan, same tool, one difference: the model behind the planner.
The 7B runs use `EINO_STALL_SECONDS=300` (see above); nothing else changed.

| model | pages run | planted rows in scope | found | missed | never tested | unreachable | recall* | precision | false pos. | FPR | discoveries model / layer |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Qwen2.5-0.5B + layer | 6 | 4 | 3 | 1 | 0 | 1 | 0.750 | 1.000 | 0 | 0.000 | 13 / 0 |
| Qwen2.5-7B + layer | 6 | 4 | 2 | 0 | 2 | 1 | 0.500 | 1.000 | 0 | 0.000 | 5 / 0 |

What each model bought, in the terms the table is built on:

- **Found.** The 0.5B found three of the four rows in scope; the 7B found two.
  The 7B did not find anything the 0.5B could not.
- **Coverage.** The 7B read every page and proved a parameter on every page, but
  on two rows the class that row needs never ran (`proof.differential` on
  `pt-sqli-year`, `proof.traversal` on `pt-traversal-path`), so they are
  not-tested rather than missed. That is the opposite of the 0.5B's failure
  mode: the bigger model chose confidently and stopped, where the small one
  declined and left the layer to run the declared order.
- **The layer's share of the reading.** On this set, neither model needed the
  layer at all: both read every page themselves (`discoveries: model 13, layer
  0` for the 0.5B, `model 5, layer 0` for the 7B). The layer's contribution to
  the portal set is nothing for either, and the difference between the two rows
  is entirely the model's own choices.
- **False positives.** Zero for both, over the same two clean rows.

The one row neither model can find is `pt-traversal-path`, and that is the
canary decision recorded earlier, not a model difference: the class refuses for
want of a planted fixture, and no model changes that. `pt-unreachable` is the
row whose page does not answer; it is excluded from recall for both, by design.

The webgoat set for the 7B is still running, and no table for it goes in this
document until all thirteen pages are in.

## Coverage completion: proven with a stand-in model

The portal run with the 7B produced the finding this exists for: the model read
every page, proved a parameter on each, declared itself finished, and left the
class a row needed untried. The small model fails the other way, by declining and
handing over. So a plan that finishes on an unconfirmed parameter where a
declared class has never run now hands the rest of the declared order to the
layer:

- `Playbook.UntriedClasses(param, order)` - the declared classes the log holds
  no answer for, in the declared order. A class already answered never returns,
  whichever answer it gave.
- `Playbook.ConfirmedOn(param)` - a parameter that already confirmed is left
  alone, so a found row does not collect findings from the rest of the order.
- `Session.completeCoverage(ctx)` - runs at both exits where a plan declares
  itself finished, through the same `RunProof` path as everything else, with
  `OriginLayer`, the per-class guard check, the same stall and timeout handling,
  nothing stored when nothing confirms, and an event line that says what it is
  doing before it starts.

Two tests, and what each proves:

- `TestUntriedClassesAndConfirmedOn` pins the selection: an answered class never
  comes back, a confirmed parameter is skipped.
- `TestCoverageCompletionRunsTheClassesThePlanLeftUntried` is the stand-in model
  you asked for: it reads the page, proves `proof.cmdi` on `q`, confirms nothing
  and declares itself done. The run then proves at least two other declared
  classes on that parameter and never re-runs `proof.cmdi`. Removing the
  `completeCoverage` call makes it fail with `coverage completion ran 0 other
  class(es), want the declared order: map[proof.cmdi:1]`, which is how the test
  was proved to pin the wiring rather than pass beside it.

Two harness facts that cost an hour and will cost the next test the same unless
written down:

1. **`newFake` numbers requests from 1, not 0.** A stand-in script keyed on
   `case 0` never fires; the first turn gets the default branch. That is why the
   first version of this test looked like the model was ignoring `sec_params`.
2. **`s.emit` does not reach stderr in this harness.** Only the `PLAYBOOK exit=`
   lines are written to stderr directly, so an assertion on an event sentence
   captures nothing and fails for the wrong reason. Assert on the engagement
   records instead: the classes that ran are the evidence, not the sentence.

The webgoat and portal tables above are still what the tool did *without*
coverage completion. The re-runs with it get their own tables once the 7B
endpoint is back, since that is where the failure showed up.

## Arm: layer alone, model unreachable

This one is not a comparison row and must never be read as one. It is what the
tool did when the model was not there at all.

The local llama-server died part-way into a 0.5B portal run. Every one of the six
pages then exited `stream-error` with the same line in the log:

```
✗ local//tmp/qwen05.gguf · network · could not reach the endpoint
  (Post "http://127.0.0.1:8091/v1/chat/completions": dial tcp 127.0.0.1:8091:
  connect: connection refused)
```

| arm | pages run | rows in scope | found | missed | never tested | recall* | precision | false pos. | FPR | discoveries model / layer |
|---|---|---|---|---|---|---|---|---|---|---|
| layer alone, model unreachable | 6 | 4 | 3 | 1 | 0 | 0.750 | 1.000 | 0 | 0.000 | 0 / 5 |

Every read on every page was the layer's, and no coverage-completion line
appears anywhere in that log, because coverage completion needs a plan that
finished and no model was there to finish one. The three findings are the same
three the healthy 0.5B run found on the same set, with the same zero false
positives.

That is real evidence that the layer reads and proves without any model at all.
It also says something about the product worth knowing before any model decision:
on this set, the model's contribution over the layer alone is zero rows. It is
not evidence that a model is unnecessary - the layer cannot know which class
matters and runs the declared order instead - but it does bound how much of the
portal score the model is responsible for.

## The 0.5B dies on malformed tool JSON, and it is the model, not our parser

The local server went down during that run with repeated exceptions:

```
Failed to parse tool call arguments as JSON: [json.exception.parse_error.101]
```

That message is llama.cpp's own parser refusing the arguments the model
generated, before any response is sent. Our client never sees a body; it sees an
HTTP 500 and the playbook records a stream-error. The failure is upstream of
anything this tool parses.

Reproduced deliberately against the real two-tool schema (`sec_params` and
`sec_proof` with their real properties), same prompt, three consecutive samples
of Qwen2.5-0.5B-Instruct Q4_K_M on one core:

| sample | what came back |
|---|---|
| 1 | content "McCain. prove" plus one usable `sec_proof` call |
| 2 | `finish_reason: length`, the call written as **text** (`sec_proof` then the JSON) instead of in `tool_calls` |
| 3 | a garbled text blob with `<br>` and HTML in it, no call |

So one sample in three produced something a driver can use. The other two were
either prose that looks like a call or a truncated call written in the wrong
channel, and the server-side failures come from the same place: the model
sometimes emits JSON it cannot itself close.

**The measured fact, stated for the record:** a driver that emits usable tool
calls one time in three, and takes the serving stack down with malformed JSON
when it does not, is not a driver. That is not an impression from a bad run; it
is three samples, one prompt, and the server's own error line.

## A broken audit chain stops the run, and that is the point

Restarting a sweep on the same engagement after an unclean stop produced two
writers on one `runs.jsonl`, each with its own sequence counter. The next page
stopped with:

```
eino sec bench resume: the run could not start on .../portal/search?ref=INV-1001 (exit 2), so the sweep stopped:
eino: security profile: audit chain broken in ~/.eino/bench-eng-7b-portal2/runs.jsonl:
audit: line 3 has seq 2, expected 3 (a record was removed)
```

The chain was right: line 1 was the first launch's approval, line 2 the second
launch's approval, line 3 the second launch's first request, and seq 2 appeared
twice. The engagement was retired, not repaired. A tamper-evident log that stops
a run is worth more than any number in this document, and editing the log to
make the error go away would destroy the only property it has.

Two operational rules, learned the hard way:

1. **Kill the whole process group, not the parent.** Killing `sec bench resume`
   left its `eino run` child alive and writing.
2. **Never restart a sweep on the same engagement after an unclean stop.** Start
   a fresh one; the state file is what makes that cheap.

## Void: the 7B portal engagement, and why it is not a row

`bench-eng-7b-portal2` ran one page against the 7B and then the endpoint behind
the tunnel was swapped to a 3B at 20:58:10 mid-run. `bench-eng-7b-portal3` was
started after that swap and killed with zero pages. Neither is a 7B table, and
neither appears in this document as one: a row whose model changed underneath it
is not a measurement of anything.

The 7B's honest numbers here are the two run end to end on one model: the portal
set before coverage completion (2 of 4 rows, 0 false positives, discoveries model
5 / layer 0) and the webgoat set before the cors tag fix (3 of 8 found, 3 never
tested, 1 false positive from the tag). The 7B coverage-completion table waits
until the 7B is back and a set is run on it from first page to last on one model.

The lesson is the same one the sweep state exists for: an arm's name has to
include everything that could change between pages, and the model is the first
thing on that list.

## The 3B on the portal set: the same three rows, and no layer work at all

Same set, same plan, same tool, coverage completion in the build. Stall window
300 for the remote endpoint.

| model | pages run | rows in scope | found | missed | never tested | unreachable | recall* | precision | false pos. | FPR | discoveries model / layer |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Qwen2.5-0.5B + layer | 6 | 4 | 3 | 1 | 0 | 1 | 0.750 | 1.000 | 0 | 0.000 | 13 / 0 |
| Qwen2.5-7B + layer | 6 | 4 | 2 | 0 | 2 | 1 | 0.500 | 1.000 | 0 | 0.000 | 5 / 0 |
| Qwen2.5-3B + layer | 6 | 4 | 3 | 1 | 0 | 1 | 0.750 | 1.000 | 0 | 0.000 | 5 / 0 |

Per row, and who did the work:

| row | result | who |
|---|---|---|
| `pt-sqli-year` | detected, `proof.differential` | model |
| `pt-ssti-note` | detected, `proof.echo` (row expects `proof.ssti`) | model |
| `pt-xss-ref` | detected, `proof.echo` | model |
| `pt-traversal-path` | missed | model ran `proof.traversal`; the canary decision refused it |
| `pt-clean-id`, `pt-clean-status` | clean, no finding | model |
| `pt-unreachable` | excluded, page does not answer | - |

The layer completed nothing on this set: zero coverage-completion lines in the
log, because on every page the model ran the class that row needed itself. So
this is a model table with the feature present and unused, and it must not be
read as evidence that coverage completion works. The 7B, which stops after one
class, is the case it was built for, and that table is still owed.

## What system prompt each mode sends, and the answer to "two jobs at once"

The prompt inventory raised a fair question: the base prompt says the model is a
coding agent with `todo_write`, `apply_patch` and `run_tests`, and the security
profile adds an engagement prompt, so is the model being told two jobs?

**It is not, and it has not been since the profile was added.**
`Session.AttachSecurity` replaces the system message outright
(`internal/agent/agent.go:290-292`):

```go
if len(s.Msgs) > 0 && s.Msgs[0].Role == "system" {
    s.Msgs[0].Content = sec.SystemPrompt(e.Guard)
}
```

So the rule is:

| mode | system message | what is not sent |
|---|---|---|
| coding (no profile) | the base prompt at `agent.go:192-206`, plus the repo map appendix when the tree is large | - |
| security profile | `sec.SystemPrompt(Guard)` verbatim, `internal/sec/profile.go` | the base prompt, its coding rules, and the repo map appendix |

`TestSecurityProfileReplacesTheCodingPrompt` reads the messages the session would
send and pins it: before the profile the system message contains `todo_write` and
`apply_patch`; after `AttachSecurity` it contains neither, it equals
`sec.SystemPrompt(guard)` byte for byte, and there is no second system message.

The prompt inventory lists both prompts because it lists every prompt the tool
can send, grouped by who sends them. It does not say they are sent together, and
this section is the correction to that reading.

Two honest caveats:

- **The compaction digest is a second system message** (`agent.go:467`) and would
  travel in a security request if a session had compacted. A bench run does not
  compact, so no table here is affected; a long interactive engagement could be.
- **The layer's own messages are not prompts.** The coverage-completion line and
  the playbook end-state summary go to the operator, not the model.

Because the prompts were already split by mode, there is no before/after
measurement to make: changing nothing is the correct outcome. If a shared
mode-neutral core is wanted later (identity, language, brevity) with the mode
block owning the rules, that is a real change and gets its own before/after on
the same 3B portal set.

## The 3B on the webgoat set: 7 of 8, no layer work, and the cors tag fix holds

Same set, same plan, same tool, coverage completion in the build, stall window
300. Thirteen pages, all run, no stalls.

| model | pages run | planted tested | found | missed | never tested | recall* | precision | false pos. | FPR | discoveries model / layer |
|---|---|---|---|---|---|---|---|---|---|---|
| Qwen2.5-0.5B, after the hand-over fix | 13 | 8 of 8 | 7 | 1 | 0 | 0.875 | 1.000 | 0 | 0.000 | 10 / 7 |
| Qwen2.5-7B, before the cors tag fix | 13 | 5 of 8 | 3 | 2 | 3 | 0.375 | 0.750 | 1 | 0.143 | 14 / 0 |
| Qwen2.5-3B, with both fixes | 13 | 8 of 8 | 7 | 1 | 0 | 0.875 | 1.000 | 0 | 0.000 | 13 / 0 |

Per row, and who did the work - every row is the model's, because the layer was
never needed:

| row | result | who |
|---|---|---|
| `wg-cmdi` | detected, `proof.cmdi` | model |
| `wg-cors` | detected, `proof.cors`, no parameter tag | model |
| `wg-open-redirect` | detected, `proof.redirect` | model |
| `wg-sqli-login` | detected, `proof.differential` | model |
| `wg-sqli-numeric` | detected, `proof.differential` | model |
| `wg-ssti` | detected, `proof.echo` (row expects `proof.ssti`) | model |
| `wg-xss-reflected` | detected, `proof.echo` | model |
| `wg-traversal` | missed | model ran `proof.traversal`; canary decision refused it |
| seven clean rows | clean, no finding | model |

Zero coverage-completion lines: on every page the model ran the class the row
needed, so the feature had nothing to complete. This is the 0.5B's best result
with none of the layer work, and the `wg-cors` row is the cors tag fix working on
a real run: the finding carries no parameter, so it matches the vulnerable row
and not the clean row beside it.

**What this says about a default model.** On the two sets measured here the 3B
reaches the same recall as the 0.5B's best (0.875 webgoat, 0.750 portal) with
zero layer involvement on both, at roughly two minutes a page against the 7B's
four and the 0.5B's one and a half. The 7B is the only model that needed help and
the only one that produced a false positive. That is the evidence for making the
3B the default, and it is a statement about these two sets, not about models in
general.

## What the layer's role turned out to be

Two sets, three models, and one result that is worth more than any single row:
the 0.5B needed the layer on seven of fifteen webgoat rows and still reached
0.875, and the 3B reached the same 0.875 with the layer on zero rows. Same score,
fewer moving parts.

That changes what the layer is for. On a weak model it rescues the turn: it reads
the page and proves the parameter when the model declines. On a competent model
it has nothing to rescue and becomes something else - the thing that catches what
the model skips. The 7B is the case that shows the second job is real: it read
every page, proved one class, declared itself done and left three rows untested.
That is not a model that needs rescuing, it is a model that needs finishing, and
coverage completion is the part of the layer that does it.

Stated as a product claim with its evidence: the layer's value is not "it makes a
weak model work", it is "it makes coverage independent of how much the model
decides to do". The 0.5B row and the 3B row are the same score reached two
different ways, and the 7B row is what the second job looks like when it is
missing.

**The 7B webgoat row stays as measured.** Its single false positive is the cors
finding tagged with a parameter, fixed in `sec_proof` since, and the row needs a
re-run on the fixed binary to be scored honestly. It is not deleted and it is not
re-run quietly tonight: a bigger model scoring worse than a smaller one is the
most useful row in the table.

## Redaction: one function, three doors, and the tests that prove them

Gap 1 of the threat model was "no redaction before egress". It is closed, and the
shape matters as much as the coverage.

**One implementation.** `internal/redact.Redact(s)` is the only rule set. The sec
package's own `Redact` is now a wrapper that calls it, because it used to be a
second list of patterns, and two lists are two answers to "is this a secret",
with the older one winning only by being called last.

**Three doors, one per sink.** Every piece of text that leaves passes through
exactly one of them:

| sink | door | what it covers |
|---|---|---|
| the model | `Session.appendToolResult` | every tool result the model ever sees |
| the record | `Audit.AppendSeq` | every field of every line in `runs.jsonl` |
| the report | `RenderReport`, `RenderReportHTML` | the markdown and the HTML, on the way out |

**What replaces a secret.** A placeholder that keeps the shape: `Cookie:
[cookie redacted: 42 chars]`, `api_key=[query value redacted: 20 chars]`,
`[private key redacted: 118 chars]`. The kind and the size survive, so the model
still knows a header existed and how big it was. Deleting the text outright would
change what the tool reasons about: a proof looking for a cookie would find
nothing and report a false negative.

**The tests, and what each proves:**

- `TestEverySecretShapeIsRemoved` walks twelve planted shapes (cookie header,
  set-cookie, authorization, bearer, basic, query key, query token, JSON field,
  JWT, GitHub token, AWS key id, private key block) and fails if any survives.
- `TestThePlaceholderKeepsTheShape` fails if the header name is removed too, or
  if the placeholder does not say what and how much.
- `TestRedactionIsIdempotent` - the same text passes more than one door, so a
  second pass must change nothing.
- `TestOrdinaryTextSurvives` - a finding line comes out byte-identical.
- `TestSecretsNeverReachThePromptTheLogOrTheReport` - a page plants all four
  shapes, a turn crawls it and then proves with the key in the query string, and
  the test asserts none of the four appears in the request bodies the model
  received, in `runs.jsonl`, or in either report format. Reverting the report
  door makes it fail with `the query value reached the markdown report`.
- `TestTheRecordWritersRedact` - drives the three record writers directly, which
  is the only way to prove the record door rather than a whole turn.
- `TestEveryEgressDoorCallsRedaction` - reads the source of each door and fails if
  one stops calling redaction, and fails if `sec.Redact` stops delegating to the
  one implementation. A new door has to be added to that list.

**Two defects the tests found, both mine:**

1. Redacting in the writers *and* in `AppendSeq` ran the rules twice and mangled
   the placeholder into `api_key[credential redacted: 7 chars] value redacted: 20
   chars]`. Fixed by making `AppendSeq` the single record door and leaving the
   writers to build the line.
2. The credential rule swallowed the `=` of `api_key=`, so the placeholder
   replaced the separator instead of the value. Fixed by keeping the separator
   and refusing to start a value at a placeholder bracket.

**The limitation, stated rather than implied:** a bare secret with no structure -
an opaque word with no key, no prefix and no header - is not recognisable by
pattern and is not caught. Everything with a shape is. A secret that is only a
secret because of where it came from is a redaction job for the code that knows
where it came from, and none of the doors claims otherwise.

## The traversal canary: a write capability, and the row it changes

`wg-traversal` was the one planted row every model missed, and the reason was
never detection: the class had no fixture, so a page that echoes the path back
looks exactly like a page that read a file. Proving traversal needs a file on the
target that the page could not have produced. So the tool plants one.

That is a write on somebody else's machine, which is why it is a capability and
not a feature.

**Off by default, granted in the signature.** `canary_write` is a field in the
scope, inside the scope hash, so granting it is a scope change and the
authorization record says who granted it and when. `sec confirm --canary-write`
sets it; a scope without it refuses with its own code and the refusal lands in
`runs.jsonl` like every other:

```
$ eino sec canary plant --dir /tmp/eng-canary
eino sec canary plant: refused (canary_write_not_granted): this engagement's scope
does not grant canary_write: planting a file on a target is a capability, and this
signature did not name it
```

**Exactly one shape of write.** The path is `<tmp>/eino-canary/eino-canary-<12
hex>.txt`, derived by `internal/sec/canary.go`, checked against that pattern
before the write, opened with `O_EXCL` so an existing file is never overwritten,
and the content is `EINO-CANARY-<32 hex>`. The payload the proof sends is derived
from the target's depth, never typed by a model. `checkCanaryPath` is the only
place that decides whether a path is a canary path, and both the write and the
delete call it.

**Every plant and every cleanup is a line in the chain.** Path, size, reason and
the SHA-256 of the token; never the token. Verified on the run below: `grep -c`
for the token in `runs.jsonl` returns 0. A delete that fails is recorded as a
leftover and returned as an error, and the report says how many files were
planted, removed, and are still there.

**The on/off table.** Same page, same class, same target
(`/WebGoat/lessons/PathTraversal/view?file=readme.txt` on the local bench target):

| arm | outcome | requests | finding |
|---|---|---|---|
| capability granted, canary planted | **confirmed** | 3 | `F-7e3e5aaa` (high, confirmed) |
| same class, payload pointing at a file that is not there | `no_effect` | 3 | none |
| capability not granted | plant refused, `canary_write_not_granted` in the log | 0 | none |

The confirmed run says it in the proof record's own words: "the parameter file
read ../../../../../../../tmp/eino-canary/eino-canary-97b396f018b1.txt: the canary
token planted in that file came back in the page, twice, and the control without
our path did not contain it", with the replay command and the audit sequence.

**What this does not do yet.** The webgoat table above still shows
`wg-traversal` as missed, because a sweep does not plant a canary: the model would
have to call the plant step, and nothing wires that into the run yet. The row
changes when the sweep plants before the class runs, and that is the next change,
not a claim about tonight's table.

**The two classes that must never run are untouched.** `proof.dos` and
`proof.destroy` stay refused in code with no grant path, and
`TestTheRefusedClassesStayRefused` asserts they are still refused with the canary
capability granted.

## A note is not a measurement

The report has a section for the analyst's own words, and until tonight a note
the model wrote looked exactly like a note a person wrote. Both were "analyst
notes", both were plain text in the same list, and the only thing that separated
them was a prefix inside the log's detail field that nothing read back.

The mark is a field now, not a prefix: `Record.Origin` holds `model` or `human`,
`sec_note` writes `model`, `sec note` on the command line writes `human`, and
`NoteFromRecord` is the one function that turns a log line back into a note, so
the JSON reader (`Notes`) and both report doors (`RenderReport`,
`RenderReportHTML`) cannot disagree about who wrote what. The markdown report
prints `model note` or `human note` next to every note; the HTML report had no
notes section at all, which was worse than an unmarked one, so it has section 15
now with the same mark and a different border on the model's lines.

Why a field and not the prefix: the prefix sat where the service sits. A reader
parsing `[model note] [http] ...` back got `model note` as the *service*, and the
note's real service was gone. The first attempt at this fix was exactly that
prefix, and the test caught it because it read the note back instead of trusting
the line it had just written.

The test is `TestAModelNoteIsMarkedAsOne`, and it fails without the fix: with
`Origin` dropped in `NoteFromRecord` the reader reports `model false human true`,
both notes human. Reverted and re-run: once against the reader, once against the
report.

## Backup and restore: the copy that proves it landed

The threat model's last gap was "no recovery: nothing documents or tests what
happens when the directory is damaged". A backup nobody has restored is a
description, not a recovery, so this is a bundle format and a restore that checks
what it wrote.

**The bundle.** One gzipped tar: `manifest.json` first, then every regular file
in the engagement directory under `files/`. The manifest carries a SHA-256 and a
size per file, the record count and head the chain stood at, the scope's hash,
the engagement key's fingerprint, the number of findings, and the anchor as it
was at copy time. It carries `authz.key`, because a restored engagement that
cannot verify its own authorization record is not the engagement that was backed
up; the bundle is written `0600` and says so in its own note.

**What a backup refuses.** A chain that does not verify, and a log that is
shorter than its anchor. A bundle of a damaged engagement would restore the
damage with a clean bill of health attached, which is the one outcome a backup
must never produce.

**What a restore checks, in order.** Every file against the manifest hash; the
bundle's own `runs.jsonl` against the count and head the manifest claims; the
bundle against the anchor already at the destination; whether the destination is
live and `--force` was not given; and then, after writing, the chain is read back
off disk and verified again, and matched against the anchor. The last step is the
one that makes the report true: what it prints is what the directory holds, not
what it meant to write.

**The real run**, on a copy of the 3B webgoat engagement (539 records, 7
findings, five files):

| step | result |
|---|---|
| `sec anchor write` | record 539, head `76904ec7b080` |
| `sec backup` | 39,169 bytes, 539 records, 5 files, 7 findings, anchor recorded |
| wipe the directory, `sec restore` | 539 records, head `76904ec7b080`, anchor matches |
| `sec verify` after the restore | chain intact, scope binding intact, verdict agrees |
| `sec findings` after the restore | 7 findings, all with evidence, same severities |
| bundle with 5 records cut, manifest untouched | refused: "runs.jsonl in the bundle is not the file the manifest describes" |
| bundle with 5 records cut, **manifest rebuilt to match** | refused: "the bundle holds 534 records and the anchor says 539: 5 records are missing from the bundle's tail" |
| restore over a live directory without `--force` | refused, nothing written |
| restore into a path that has no anchor | lands, and says so: "the chain is internally consistent but nothing outside it says how long it was" |

The seventh row is the one worth keeping. A bundle that disagrees with itself is
easy; a bundle rebuilt to agree with itself is what an attacker produces, and the
only thing that catches it is a record kept outside the directory. That is the
anchor earning its place a second time.

**What this does not do.** A backup taken on a machine that has no anchor for
that engagement cannot detect a truncation that happened before the copy. It says
so in its own output instead of implying a check it did not run: a copy of a
shortened engagement made on a fresh path reports "no anchor for this
engagement yet". The receipt an operator keeps off the machine is still the only
check that survives someone who can write the whole home directory.

**Exercised tests.** `TestABundleRestoresTheEngagementItCopied` (chain length,
anchor match, both notes with their origins, the finding, the scope, the key
fingerprint), `TestARestoreRefusesABundleThatLostItsTail` (the rebuilt-manifest
case, and it asserts nothing landed), `TestABundleWithAnEditedRecordIsRefused`,
`TestARestoreWillNotOverwriteALiveEngagement`. Each of the three refusals was
reverted to prove the test pins it: dropping the anchor check, the `--force`
check and the file-hash check each turns exactly one test red.

## The canary on/off table, both arms, on the 0.5B

The earlier section said the webgoat table still showed `wg-traversal` as missed
because a sweep did not plant a canary. It does now: the plant lives in
`Eng.RunProof`, the one door the model's tool, the weak-model layer and the
command line all go through, so a sweep plants before the class runs.

Same set (`bench/sets/webgoat-lite.json`), same page
(`/WebGoat/lessons/PathTraversal/view?file=readme.txt`), same model
(Qwen2.5-0.5B-Instruct Q4_K_M on 127.0.0.1:8091, driven through
`sec bench resume`), same build. The only difference between the arms is the
capability in the signed scope.

| arm | wg-traversal row | raised | precision | recall* | FPR | chain |
|---|---|---|---|---|---|---|
| `--canary-write` granted | **detected**, by proof.traversal | 2 of 2 | 1.000 | 0.250 | 0.000 | 2 `canary_plant`, 2 `canary_cleanup` |
| capability absent | **not-tested** | 0 | n/a | 0.000 | 0.000 | 1 refusal, `canary_write_not_granted` |

The OFF arm's chain line, seq 38: "refused (canary_write_not_granted): this
engagement's scope does not grant canary_write: planting a file on a target is a
capability, and this signature did not name it". So the row does not silently
vanish when the capability is missing: it becomes a named refusal, and the score
says the class never ran rather than calling it a miss.

Both arms ran on the 0.5B and are labelled as the 0.5B. The 3B row for this set
is unchanged and still stands on its own run.

## The seed pair: crawl-only against crawl plus seeds, and the false positive rate that had no rows

A crawl cannot walk Juice Shop. The application is an SPA: the root answers 200, every
link it ships is a client-side route, and the crawl found one page with no input on it.
The first Actions run measured exactly that, and the number was 0 found, 0 missed, 7
never tested, 5 requests, 0.1 s. That is a true number about a crawl, not about the tool.

The fix is the one a pentester uses: start from URLs you already have. A proxy log, an API
spec, a route table. The set now carries a seed list, and each seed goes through the same
scope guard as a crawled link, is fetched once, and its requests are counted with the
crawl's. A seed the guard refuses stays in the refusal list.

The seeds come from the application's own route table, not from the truth file: every GET
route whose handler reads a query parameter (`routes/search.ts:21`, `routes/redirect.ts:14`,
`routes/securityQuestion.ts:13`, `routes/changePassword.ts:14-17`,
`routes/repeatNotification.ts:11`, `routes/currentUser.ts:54`), picked by shape, not by
whether it is vulnerable. A truth row whose URL matches a seed is marked `seeded` in the
score, so "found it" is never read as "crawled to it".

### A correction this measurement forced: the control rows were counted as positives

The truth file has five planted rows and two control rows, pages and parameters known to be
clean. `Positive()` was "this row names a class", and the control rows name the class that
must not fire there, so both controls were scored as positives. The consequences were
silent and both flattered the tool: the denominator of the false positive rate was zero, so
FPR printed 0.000 over no rows at all, and a finding raised on a control row was counted as
a detection.

`TruthRow` now carries `control: true`, and a control row is scored as a clean row even when
it names a class. The pair below is the first honest measurement of FPR on this target, and
it is worse than the one it replaces. It stays.

### The pair, same set, same target, same build, one thing different

| arm | detected | missed | never tested | seeded rows | precision | recall | recall* | FPR | requests | wall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| crawl only | 0 | 0 | 5 | 0 | n/a | n/a | 0.000 | 0.000 (0/2 clean rows raised) | 5 | 0.38 s |
| crawl + 6 seeds | 1 | 2 | 2 | 5 | 0.500 (1/2) | 0.333 (1/3) | 0.200 (1/5) | 0.500 (1/2 clean rows raised) | 156 | 7.88 s |

Measured 2026-12-11 23:14 EET on 127.0.0.1:3000 (Juice Shop v20.5.0), build from the tree at
that minute, `sec bench job --wall 10m --requests 400`, scripted planner.

What the pair says, in plain terms:

- Handing the tool the URL it needs is worth more than any amount of crawling this target.
  One of five planted rows was found with the seeds and none without.
- The same seeds let a wrong answer through: `proof.redirect` raised a finding on
  `/rest/products/search?q=apple`, a page that redirects on purpose and is clean for that
  class. That is a false positive on a control row, and it is the first one this arena has
  ever reported, because before this correction there was no row for it to be counted on.
- Two rows were never tested even with their pages seeded: `jc-basket-bola` and
  `jc-stored-xss-feedback` both need an authenticated session, and the set's account files
  are not in the tree. That is a named gap, not a miss.

The crawl-only row stays in the table and in the artifact. A number that moved keeps the row
it moved from.

### Correction: the 0.500 false positive rate was one finding counted twice

The row above is left as it was written, because it is what the measurement said at the
time. It was wrong, and here is how.

`jc-clean-search-redirect` sits on the same URL and parameter as the planted row
`jc-sqli-search` (`/rest/products/search?q=apple`). The scorer's clean-row branch matched any
finding on that URL and parameter without asking whether that finding had already answered
another row, so one finding, `F-93f8110d` from `proof.differential`, was claimed as a true
positive by the planted row and as a false positive by the control. `sf.used` was set at
`internal/sec/bench.go:467` and `:502` and never read in that branch.

Two fixes:

- a clean row now ignores a finding that already answered a planted row, because one finding
  is one answer;
- a clean row now matches only findings of the class it names, because a control row makes
  exactly one claim: this class must not fire here.

The corrected pair, same set, same target, same build, one thing different:

| arm | detected | missed | never tested | seeded rows | precision | recall | recall* | FPR | requests | wall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| crawl only | 0 | 0 | 5 | 0 | n/a | n/a | 0.000 | 0.000 (0 of 2 clean rows) | 5 | 0.07 s |
| crawl + 6 seeds | 1 | 2 | 2 | 5 | 1.000 (1/1) | 0.333 (1/3) | 0.200 (1/5) | 0.000 (0 of 2 clean rows) | 156 | 2.94 s |

The FPR is a rate over two rows that were actually scored as clean, which it never was before
tonight. Precision is 1.000 because one finding was raised and it was real.

### What the four unfound rows actually did, from the audit chain

- `jc-open-redirect`: payload sent, prover ran, no finding. Run 65, result "the answer was
  406 with no Location header, so it is not a redirect". The row is the problem, not the
  prover: `lib/insecurity.ts:136` allows a redirect when the URL *contains* an allowlisted
  string, so a bare offsite URL is refused with 406 by design. Verified against the running
  app on 2026-12-11: `?to=https://evil.example/` answers 406, and
  `?to=https://evil.example/?u=https://github.com/juice-shop/juice-shop` answers 302. The bug
  is real and this row cannot be scored until a row can carry its own payload for the prover
  to substitute, which is not built yet. The prover is not touched.
- `jc-user-enum`: payloads sent, 11 requests, "no context differentiated". The differential
  prover compares payload pairs, so it cannot see a valid-address-versus-bogus-address
  difference that is visible in the same chain (134 bytes for a known address, 2 bytes for a
  bogus one). Needs an enumeration prover shape.
- `jc-basket-bola`: nothing sent. The reachability check answers 401 and the set's account
  file is not in the tree. Named gap.
- `jc-stored-xss-feedback`: nothing sent and no discovery record. The endpoint takes a JSON
  body, and the parameter reader only looks at query parameters, so `comment` was never
  discovered. Needs body-parameter discovery.

## Spec-driven discovery: read what the target already published

A crawl cannot walk a single-page application, and no model fixes that: the links exist only
in JavaScript, so the tool reads one page and stops. What does fix it is the document many
services publish: an OpenAPI or Swagger description of their own endpoints and inputs.

`sec bench run` now looks for one at thirteen usual paths on the target's own origin, and uses
the first document that parses. Every candidate goes through the same scope check as a
crawled link, every request is recorded, and every row the document produces is marked
`spec_discovered` in the score next to the `seeded` rows, so "the tool knew where to look" is
never read as "the tool found it".

What a document may and may not do:

- it contributes paths, methods and the names of query parameters, and it reports how many
  body parameters it names;
- only GET endpoints become pages, because the provers send GET requests today and a POST
  endpoint counted as tested would be tested by the wrong method;
- it never marks anything vulnerable. Discovery is not a finding, and the score keeps the
  two apart.

### Juice Shop publishes no spec, and that is a fact about the target

Checked against the running app on 2026-12-11, all thirteen candidates, recorded in the run's
audit chain under `sec_spec`:

    spec: none found (no OpenAPI or Swagger document at the usual paths: /openapi.json (HTML,
    not a document), ... /.well-known/openapi.json (HTML, not a document))

Every path answers 200 with the SPA's HTML shell, which is why the body has to look like a
document before it is treated as one. The repository ships `swagger.yml`, but it describes the
NextGen B2B API and the running app answers `/b2b/v2/swagger.yml` with 401. So on the
head-to-head target the spec path adds nothing, and the seeds remain the only way in.

### Proven end to end on a target that does publish one

`bench/targets/atlas` (a local fixture, not in the tree) now serves `/openapi.json`. The same
bench run, on 2026-12-11:

    crawl: 1 page(s) read, 0 with input
    spec: atlas 1.0 at http://127.0.0.1:8097/openapi.json: 4 endpoint(s), 3 GET page(s) added, 1 body parameter(s) named
    spec: 1 body parameter(s) are named by the document and are not tested yet: body testing is not built
    page 1/4 http://127.0.0.1:8097
    page 2/4 http://127.0.0.1:8097/fetch?url=1
    page 3/4 http://127.0.0.1:8097/gql?query=1
    page 4/4 http://127.0.0.1:8097/timing?id=1

| set | spec rows | detected | missed | clean rows kept | precision | recall | FPR | requests | wall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| atlas (3 truth rows, all spec-discovered) | 3 | 1 | 1 | 1 of 1 | 1.000 | 0.500 | 0.000 | 20 | 0.63 s |

The crawl saw one page with no inputs. The document turned that into three pages with the
parameters the service itself named, and one of them (`/timing?id=`, `F-aada2e85`) was a real
planted bug. The SSRF row on `/fetch?url=` was tested and not found, and the control row stayed
clean.

The six unit tests for this are in `internal/sec/spec_test.go`: a JSON document, a YAML one,
an SPA shell that must not parse, a fetch that finds the document and records every attempt,
a candidate the scope refuses (no request may reach it), and the page URL that carries the
named parameters.

## Body parameters: a JSON endpoint is testable, and only a class that writes can test it

A parameter that lives in a request body is invisible to a crawler that only reads query
strings and form fields. The document closes that gap: a POST endpoint whose request body
names fields becomes a page whose parameters carry `where: body`, and the classes that send a
body test them.

The other half is the guard. A class that sends its payload in the query string pointed at a
body field would put the field name somewhere the endpoint never reads, and the run would
report a test that found nothing. So a body parameter is only tried by a class that writes one
(`proof.storedxss`, `proof.massassign`, `proof.cmdi`, `proof.xxe`), and the rest are skipped
there by name, not silently.

Measured on the atlas fixture, 2026-12-11, after `POST /comments` began reading the JSON
`comment` field its document names:

    spec: atlas 1.0 at http://127.0.0.1:8097/openapi.json: 4 endpoint(s), 4 page(s) added, 1 body parameter(s) named
    page 2/5 http://127.0.0.1:8097/comments (1 param(s))
      proof.headers          -            http://127.0.0.1:8097/comments -> nothing
      proof.storedxss        comment      http://127.0.0.1:8097/comments -> confirmed

| set | spec rows | detected | missed | clean rows kept | precision | recall | FPR | requests | wall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| atlas (4 truth rows, all spec-discovered) | 4 | 2 | 1 | 1 of 1 | 1.000 | 0.667 | 0.000 | 27 | 0.91 s |

The stored-XSS row (`F-aa607522`) was found through the body field the document named and
nothing else: no crawl reached `/comments`, and no seed pointed at it. The timing row was found
on `/timing?id=`. The SSRF row on `/fetch?url=` was tested and not found, and the control row
stayed clean.

Two tests cover the new shape: the write-class table (`WritesBody`) and the POST endpoint
carrying its body fields through the parser.

## proof.enum: an identity that exists, answered differently from one that does not

The differential prover compares payload pairs, so it structurally cannot see user enumeration:
nothing is broken by a quote or a parenthesis, and the page answers both halves of the pair the
same way. What enumeration looks like is a page that answers a real account differently from a
made-up one. That is a new prover shape, and it is a narrow claim:

- the known identity is the parameter's own value, supplied by the row or the operator. The
  class refuses to guess which address exists;
- the parameter name has to be an identity name (`email`, `mail`, `user`, `login`, `account`,
  `username`). Without that guard the class confirmed a *search box*: `/rest/products/search?q=apple`
  answers a real term with results and a made-up term with none, and the first version of this
  prover called that enumeration. That was a false-positive generator, it was caught in the same
  run that produced it, and the guard is the fix;
- two made-up identities are compared with each other. A page where the two made-up answers
  differ is reflecting whatever it was given, not telling accounts apart;
- the known answer is asked for twice before any claim. A page that mints a token per request
  answers differently every time, and that is noise;
- the budget is four requests: known, made-up, second made-up, repeat.

Measured on Juice Shop, 2026-12-11: `proof.enum` on `/rest/user/security-question?email=` recorded
`confirmed` at audit seq 136 — status 200 with 134 bytes for the address that exists and 200 with
2 bytes for the one that does not, page stable across the repeat. On the same run it refused
`q`, `to`, `current`, `new`, `repeat`, `challenge` and `callback` by name, and raised nothing.

### The pair, after the enumeration prover

| arm | detected | missed | never tested | seeded rows | precision | recall | recall* | FPR | requests | wall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| crawl only | 0 | 0 | 5 | 0 | n/a | n/a | 0.000 | 0.000 (0 of 2) | 18 | 0.30 s |
| crawl + 6 seeds | 2 | 1 | 2 | 5 | 1.000 (2/2) | 0.667 (2/3) | 0.400 (2/5) | 0.000 (0 of 2) | 173 | 2.60 s |

The crawl-only arm's request count went from 5 to 18 because the spec probe runs there too: it
spends thirteen requests finding out that this target publishes no document. That is the honest
cost of asking, and it is counted rather than hidden.

Four tests cover the prover: a real account confirmed against a made-up one, a page that answers
every identity alike, a search parameter refused by name, and no known identity refused.

### The same pair on a GitHub runner, with the shelf installed

Run 48880226793, head 363dfa0, 4 CPU / 15,700 MB / Go 1.26.11, Juice Shop v20.5.0 in Docker,
the shelf installed by `bench/arms/install-shelf.sh` (all eight tools: nmap, nikto, gobuster,
ffuf, sqlmap, whatweb from apt; nuclei and httpx by go install). The two score.json files are in
the run's artifact as `run/score.json` and `run-crawl-only/score.json`.

| arm | detected | missed | never tested | seeded rows | spec rows | precision | recall | recall* | FPR | requests | wall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| crawl only | 0 | 0 | 5 | 0 | 0 | n/a | 0.000 | 0.000 | 0.000 (0 of 2) | 18 | 0.159 s |
| crawl + 6 seeds | 2 | 1 | 2 | 5 | 0 | 1.000 (2/2) | 0.667 (2/3) | 0.400 (2/5) | 0.000 (0 of 2) | 173 | 1.784 s |

Every score column matches the local pair on the same build, which is what a harness has to do
before its numbers can be quoted. The wall clock does not: the runner does the seeded arm in
1.78 s where this box takes 2.60 s, so a wall column always carries the machine it was measured
on. `spec_rows` is zero on both arms because this target publishes no document; the spec probe
still spent its thirteen requests in the crawl-only arm, which is why that arm's request count
is 18 rather than 5.
