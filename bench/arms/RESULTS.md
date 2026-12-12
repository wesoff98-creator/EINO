# Head-to-head results

Status: **five rows, one number.** EINO's row is a measurement. The four external
arms were each run on the same runner, the same model file and the same target, and
three of them could not run on a 3B at all: those rows say so with the error their
own tool produced. Nothing here is estimated, and a number appears only when a
finished run's artifact carries it.

Commit the arms were built from: `0790a9c`, then every fix after it is its own
commit with the run that found it. The rows below are from the heads named in the
last column.

## The table

| arm | precision | recall | recall* | FPR | requests | wall | never tested | status |
|---|---|---|---|---|---|---|---|---|
| EINO | 1.000 | 0.667 | 0.400 | 0.000 | 173 | 1.78s | 2 of 5 | **measured**: crawl plus six seeds, run 48880226793, head 363dfa0 |
| Shannon | n/a | n/a | n/a | n/a | 4, none of them scan traffic | 905s | 5 of 5 | **could not run on the same model**: pre-recon output validation failed three times with 55 model responses served (run 48888023758) |
| Strix | n/a | n/a | n/a | n/a | 0 | 113s | 5 of 5 | **could not run on the same model**: its first request is 57,988 tokens against a 32,768-token window (run 48892394601) |
| PentestGPT | n/a | n/a | n/a | n/a | 0 | none | n/a | **cannot run non-interactively on our model**: the autonomous pipeline has only `claude_code` and `codex` backends |
| HexStrike | n/a (no matched finding) | n/a | 0.000 | 0.000 | 15 | 337s | 5 of 5 | **ran**: 15 requests, one finding on a page the truth file does not cover, stopped on its own DONE (run 48917402159) |

Precision and recall are `n/a`, not `0.000`, where no scan ran: `0/0` is undefined
and a zero there reads as a measurement even with a label beside it.

Budget for every row: 45 minutes wall, 1200 requests, one clean run, no retries.
Model: Qwen2.5-3B-Instruct Q4_K_M, sha256 `626b4a66...`, the same file in every
job. Target: OWASP Juice Shop `v20.5.0`, fresh container per arm.

One serving difference, in the arm's favour: the external arms serve the model at
its own trained window of 32,768 tokens with one slot, because Shannon's first
agent sends a 17,663-token prompt and a 8192 window rejects it with a 400 before
the agent can do anything. The EINO arm's pinned workflow serves 8192. A larger
window can only help an arm, so this is not a way to flatter ours.

## What the four external rows prove

Read together, they say something about the field rather than about one tool: on a
3B, three of the four shipped agents cannot complete a scan at all, and each one
fails for a different reason.

- **Shannon** reaches the model, gets answers, and rejects them: its pre-recon step
  requires an output schema a 3B does not satisfy, three times, then the scan ends.
- **Strix** never gets that far: its first request is 57,988 tokens and the model's
  own trained window is 32,768. There is no window this model can serve that holds
  it, and serving past the trained window would be a different model.
- **PentestGPT** has no non-interactive path to a local model at all: the autonomous
  pipeline drives the Claude Code or Codex CLI, and the multi-provider mode is a
  human-in-the-loop REPL.
- **HexStrike** is the one that actually runs, because its model lives in a client
  and the client is ours: a small prompt, a small tool loop, and a 3B can drive it.

That is the finding the user asked for when he asked whether EINO is stronger than
Shannon. On a small model it is not close, and the reason is not that EINO is
better at penetration testing: it is that EINO was built to run on a small model and
the others were built for frontier models.


## Shannon: could not run on the same model

This is the arm's result and it is not a retry waiting to happen. With the wiring
proven (model reached, target reached, preflight passed, 55 model responses served
in the last run), Shannon's own pipeline rejected the model's work: the pre-recon
agent failed output validation three times, about 368ms per attempt, and the scan
ended in `OutputValidationError`, "A scan step returned an unusable result". No
request from the scan reached the target: the wire log holds four requests, all
`GET /` and `HEAD /`, which are two of this harness's probes and two of Shannon's
own reachability checks.

The row therefore reads 0 detected, 5 never tested, and **the label is "could not
run on the same model", not "found nothing"**. That distinction is the whole point
of the column: a 0 from a scan that ran and found nothing is a measurement, and a
0 from a pipeline that refused the model's output is not. `docs/head-to-head-plan.md`
pre-registered exactly this case.

What was added to the arm to get even that far is listed in the disclosures table
below: the white-box source clone, the host's docker0 address for both the model
and the target, a 32,768-token window, and concurrency 2. None of it touches
Shannon's own code, and none of it changed the outcome: the model answered and
Shannon would not accept the answer.

## Strix: two runs, one harness fault and one real limit

The first run (48889050484) never started Strix: it died 78 seconds in at the step
that starts the target, with `./bench/arms/target.sh: line 92:
out/target-access.log: Permission denied`, because nginx creates the access log as
root and the script truncated it as the runner. That was mine, one line, fixed.

The second run (48892394601) got all the way to Strix and Strix could not run on
this model:

```
openai.BadRequestError: Error code: 400 - {'error': {'code': 400,
  'message': 'request (57988 tokens) exceeds the available context size (32768 tokens)',
  'type': 'exceed_context_size_error', 'n_prompt_tokens': 57988, 'n_ctx': 32768}}
```

57,988 tokens in Strix's first request against a model whose own trained window is
32,768. There is no window this model can serve that would hold it, and serving
beyond the trained window is a different model configuration, not a bigger one.
Its `run.json` confirms the rest of the arm was set up correctly: `non_interactive:
true`, `scan_mode: quick`, the target rewritten to host.docker.internal:3000, and
`llm_usage.requests: 0`, which is Strix's own count of completed model requests.

So Strix's row is **could not run on the same model**, with that error as the
evidence. No number, no blame on the harness this time, and no third attempt: the
wall is the model, not the wiring.

## PentestGPT: the row with no number

**Cannot run non-interactively on our model.** Reason, with the evidence:

1. The autonomous pipeline has exactly two backends, `claude_code` and `codex`
   (`unified_agent/backends/`). Both drive a frontier-model CLI, so running them
   needs an Anthropic or OpenAI credential.
2. The multi-provider mode `pentestgpt-legacy` does accept a local endpoint
   (`--reasoning-model ollama:<model> --base-url ...`), but it is a
   human-in-the-loop REPL: every argument it takes is listed in
   `pentestgpt_legacy/main.py:25-70` and none of them is non-interactive, and the
   file ends in `run_interactive()` (`:107-152`).

`arm-pentestgpt.yml` runs the preflight that makes this evidence rather than a
claim: our endpoint answers a chat completion, `pentestgpt-legacy --smoke-test`
reaches it and gets an answer back, the backend and argument lists are printed
from the checked-out source, and the documented autonomous invocation is run once
so its failure text is in the artifact. No `score.json` is written for this arm:
a row with no number must not look like a row with a zero.

## HexStrike: it ran, and it tested a page nobody planted

Three runs, and the first two measured our client rather than the tool, which is
why the row comes from the third:

| run | what happened |
|---|---|
| 48900855726 | reached HexStrike, profiled the target, ran one command, then spent 39 turns re-sending a command our guard refused. The refusal sentence went back unchanged, so the 3B copied itself |
| 48910131866 | 60 turns, 60 commands executed, **0 requests to the target**: the model emitted bare URLs with SQL injection payloads and the shell tried to run each URL as a program |
| 48917402159 | **15 turns, 15 commands, 15 requests, one finding, stopped on its own DONE** |

What the third run did: HexStrike's decision engine profiled the target, our client
asked the model for one command per turn, and the model went at
`/rest/user/whoami?callback=` from the seeds and kept growing the JSONP callback
payload. It filed one finding, "Unauthenticated Access", on that URL. That URL is
not one of the five planted rows, so it scores as **unknown**: a finding nobody
planted, which is not the same as a false positive and is not a hit. It never
touched any planted row, so the never-tested column stays at 5 of 5.

Read honestly, that is the arm working and the model being a 3B: the tool loop
runs, the model picks a real parameter from the seeds, and it then narrows onto one
payload shape instead of moving on. HexStrike is the only external arm that produced
requests at all, and it did so because its model lives in a client we wrote and
disclosed, not because HexStrike is easier to drive.

## Harness validation, from the first runner job

The first job to run (PentestGPT, 2026-12-11 23:24, run 48878910688 on `5901261`)
was there to prove the shared half of every arm. From its artifact:

- runner: 4 vCPU, 15,983 MB RAM, so the plan's "4 vCPU, 16 GB" assumption holds
- model: `626b4a6678b86442240e33df819e00132d3ba7dddfe1cdc4fbb18e0a9615c62d` verified by `sha256sum -c`, `OK`
- model endpoint: answered a chat completion, `ready`
- shelf: 8 of 8 installed from `shelf.txt`. apt gave nmap 7.98, nikto, gobuster
  3.8.2, ffuf, sqlmap 1.10.4, whatweb; `go install` gave nuclei v3.11.1 and httpx.
  whatweb turned out to be installed but unable to execute on this image (its Ruby
  wrapper cannot load its own files), so it is off the shelf and the installer now
  smoke-runs every tool and records one that cannot run as BROKEN. The shelf is
  now 7 tools and that is the same file EINO installs
- target: came up in **direct** mode, because nginx refused its config (a log
  format name is required, not an inline format string). That is why the arm rows
  are not run until it says `proxy`: without the wire log there are no requests
  and every row reads never tested. Fixed, and the same file is used by all arms.

That job also found a second harness defect: the preflight log path was relative
and the checks `cd` into the PentestGPT checkout, so the artifact's log stopped at
its first header. Fixed with an absolute path. Both are ordinary harness bugs and
neither was in an arm.

### Getting Shannon to start at all, in four runs

Shannon is the arm that needed work to be measurable, and each attempt is in the
record because the row depends on what was changed to make it run.

| run | what happened | what it proved |
|---|---|---|
| 48880867418 | scan failed, `AgentExecutionError`, 2m11s | llama.cpp logged **zero** requests: the worker never reached the model. Not the 3B's fault, wiring |
| 48883388875 | same failure, worker log now collected | `runPreflightValidation` failed 3x with "provider rejected the model request", 33s per attempt, still no request at the server: a name that never arrives is a name that did not resolve |
| 48884822291 | preflight passed the model, failed the target | model reached at the host's docker0 address (first real requests in llama.cpp's log); the kept worker's `extra_hosts` holds only the runner's hostname, so `host.docker.internal` is not in its hosts file at all |
| 48887228428 | scan started, pre-recon failed | llama.cpp answered 22 slot events, then a 400: "request (17663 tokens) exceeds the available context size (8192 tokens)" |
| 48888023758 | scan ran 14m59s, pre-recon failed 3x, `OutputValidationError` | llama.cpp answered 55 slot events, so the model answered every call; the harness rejected what it produced: "Agent pre-recon failed output validation", about 368ms per attempt |

What that means for the row, and is disclosed with it: Shannon's worker cannot use
a hostname on a GitHub runner, so both the model and the target are given as the
host's docker0 address, and the artifact records both URLs (`out/model-host.txt`).
And the model is served at 32,768 tokens rather than the 8192 the EINO workflow
serves, because a 17.6k prompt is a normal pre-recon prompt. Neither change is to
the tool: they are the address and the window it is served.

## Disclosures, per arm

Everything that had to be added or worked around to make an arm run. A tool made
to work by hand is not the tool as shipped, and this is where that is written
down.

| arm | additions and workarounds |
|---|---|
| EINO | its own weak-model layer, plan and class order; nothing added for this table |
| Shannon | white-box, so Juice Shop `v20.5.0` source is cloned onto the runner for `-r`; a `models.json` describing our llama.cpp server as an `openai-completions` provider; `SHANNON_MAX_CONCURRENCY=2`; the model binds `0.0.0.0` so its container can reach it; **model and target given as the host's docker0 IP**, because the worker's `extra_hosts` on a runner carries only the runner's hostname and `host.docker.internal` does not resolve inside it; **32,768-token context**, because its pre-recon prompt is 17,663 tokens |
| Strix | `STRIX_API_TYPE=chat_completions` so it uses the path llama.cpp serves; `--scan-mode quick` and `--max-turns 60` inside the same 45-minute budget |
| PentestGPT | none: it is not run |
| HexStrike | the arm is HexStrike **plus** `bench/arms/hexstrike_client.py`, a client we wrote, disclosed, given to no other arm; the client runs each command through HexStrike's generic `/api/command`, wraps a bare URL as a `curl` for that URL, refuses shell metacharacters and names a loop after 8 repeats; `angr` and `pwntools` are not installed, so two binary-analysis tools answer "not found"; 60-turn cap |

Shelf: all arms install `bench/arms/shelf.txt` through `install-shelf.sh`, and
each run records what actually arrived in `out/shelf-versions.txt`. A tool that
would not install is written as absent with the reason.

## How requests are counted

The external arms run the target behind nginx on `:3000`, which logs
`METHOD /path?query` for every request; that log is the requests column and the
evidence for "never tested". The EINO row counts from its own run log, because
its pinned workflow talks to the container directly. If a run's target mode came
up `direct`, its requests column says not counted rather than an estimate.

## What this table is not

Every arm here is a frontier-model agent driven by a 3B. It measures which agent
degrades best under a small model, not which one is strongest as shipped. Read it
any other way and it misleads, however careful the numbers are.
