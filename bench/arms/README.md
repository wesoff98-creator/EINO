# The arms: four external tools measured the way EINO is measured

One runner, one model file, one target, one scorer, five rows. This directory is
the external half: everything needed to run Shannon, Strix, PentestGPT and
HexStrike against the same target on the same model, and to turn each one's own
output into the same numbers.

Nothing here touches EINO's own code, its set, its truth file or its workflow.
The four workflows live in `.github/workflows/arm-<tool>.yml` and are dispatched
by hand; nothing runs on a push.

## What every arm gets, identically

| | |
|---|---|
| model | Qwen2.5-3B-Instruct Q4_K_M, pinned by sha256 `626b4a66...`, served by llama.cpp `b13171` on `127.0.0.1:8092/v1` |
| target | OWASP Juice Shop `v20.5.0` in Docker, fresh container per arm |
| ground truth | `bench/truth/juice-shop.jsonl`: 5 positive rows, 2 control rows, a cite per row |
| wall clock | 45 minutes per arm, one clean run, no retries |
| request cap | 1200 requests to the target |
| shelf | `bench/arms/shelf.txt`, installed by `bench/arms/install-shelf.sh`, the same list the EINO arm reads |
| score | `bench/arms/score_arm.py`, the same file for all five rows |

The truth file is never handed to an arm. Seeds come from the set file
(`bench/sets/juice-shop.json`), which is the same seed list EINO gets, and the
seeds are taken from Juice Shop's own route table rather than from the truth
rows.

## Why the target sits behind a proxy

`bench/arms/target.sh` starts Juice Shop on `:3001` and nginx on `:3000`, logging
`METHOD /path?query` for every request. Requests and "never tested" have to mean
the same thing for a tool that counts its own requests and for one that does not,
and the wire is the only place both are visible. If nginx cannot start, the
container is moved to `:3000` and `out/target-mode.txt` says `direct`: the run
still happens and its requests column says not counted.

The EINO workflow talks to the container directly and counts requests from its
own run log. That is a difference between the arms, it is in RESULTS.md, and it
is the one thing here I cannot make identical without editing a workflow that is
not mine to edit.

## The scorer, and what it does not pretend

`score_arm.py` implements the rules `internal/sec/bench.go` already uses, so a
number means the same thing whichever arm produced it: control rows are clean
rows, a finding answers one row, never-tested is not a miss, recall* counts it as
one, precision counts findings and recall counts rows, an unmatched finding is
unknown rather than wrong.

Two input modes:

- `--eino-score` reads EINO's own `score.json` and maps its numbers into the
  shared schema unchanged. Nothing is recomputed.
- `--findings` + `--wire-log` scores an external arm from its normalized
  findings and the target's access log.

The one real asymmetry, stated rather than smoothed over: EINO's scorer knows
which class ran on which URL because EINO writes a run record per class. An
external tool keeps no such log, so for those arms "tried" means a request
reached that URL with that parameter. That is a weaker claim, it can only make an
external arm look better on recall, and every external score.json carries
`tried_from: "wire"`.

An arm does not see the target at the address the truth file uses: Shannon
scans from inside its container and sees `host.docker.internal:3000`. The
normalizer rewrites a finding's host to the canonical target host and keeps the
path and query, which is what identifies a row, and it prints every rewrite so
none of them is silent. Without it a correct finding would score as unknown
because the two processes call the same page by different addresses.

Class inference is in `normalize_findings.py`: each arm's own words are mapped
onto EINO's class names by a table in that file. An arm finding that matches no
rule keeps an empty class, which can still answer a planted row (rows match on
URL and parameter) but can never be counted as a false positive on a control row.
That is generous to the arm, and the score's `unknown` list shows what was left
unmapped so the generosity is visible.

## The four arms

### Shannon, `arm-shannon.yml`

- **Install:** `npm i -g @keygraph/shannon@3.7.0`. It runs its scan in a Docker
  worker and uses Temporal (`temporalio/temporal:1.10.1`), both pulled on the
  runner.
- **Model:** `SHANNON_AI_MODEL=local:qwen2.5-3b-instruct`, a placeholder
  `SHANNON_AI_API_KEY`, and `bench/arms/models.json` describing our llama.cpp
  server as an `openai-completions` provider at
  `http://host.docker.internal:8092/v1`. The model binds `0.0.0.0` on the runner
  because a container cannot reach a loopback-bound port.
- **Non-interactive:** `shannon start -u <url> -r <repo> --models-config ... -y
  --follow`, `shannon status --json`, `shannon logs`. `--validate-model` runs
  first as the preflight.
- **Addresses:** its scan runs in a container, and on a GitHub runner that
  container's `extra_hosts` holds only the runner's own hostname, so
  `host.docker.internal` does not resolve inside it. Both the model and the target
  are therefore given as the host's docker0 address, and the artifact records the
  two URLs the scan was pointed at. The probe step asks a container on a
  user-defined network for the same two addresses before the scan starts.
- **Additions, disclosed:** Shannon is white-box and requires `-r`, so the job
  clones Juice Shop `v20.5.0` source onto the runner. `SHANNON_MAX_CONCURRENCY=2`
  because one 3B is the whole model: more agents at once would measure the queue.
- **Findings:** Shannon's deliverables (SARIF when it writes one, otherwise its
  markdown report) are normalized by `normalize_findings.py --format shannon`.

### Strix, `arm-strix.yml`

- **Install:** `pip install strix-agent==1.8.0`; its sandbox image is pulled on
  the first run.
- **Model:** `STRIX_LLM=openai/qwen2.5-3b-instruct`, `LLM_API_BASE` at our
  server, `STRIX_API_TYPE=chat_completions` (a custom base URL does not switch
  Strix's API path by itself, and llama.cpp serves chat completions).
- **Non-interactive:** `strix --target <url> --non-interactive --scan-mode quick
  --max-turns 60`.
- **Findings:** `strix_runs/<run>/vulnerabilities.json`, normalized with
  `--format strix`.
- Strix rewrites a localhost target to `host.docker.internal` itself, so the
  sandbox reaches the wire-logged proxy.

### PentestGPT, `arm-pentestgpt.yml`

- **Install:** clone, `uv sync`.
- **Why it has no number:** the autonomous pipeline's only backends are
  `claude_code` and `codex` (`unified_agent/backends/`), which drive the Claude
  Code or Codex CLI and need Anthropic or OpenAI credentials. The multi-provider
  mode `pentestgpt-legacy` does accept `ollama:<model> --base-url`, but it is a
  human-in-the-loop REPL: its argument list has no non-interactive flag and it
  ends in `run_interactive()` (`pentestgpt_legacy/main.py`).
- **What the workflow proves instead** (`pentestgpt_preflight.sh`): our endpoint
  answers a chat completion, `pentestgpt-legacy --smoke-test` reaches it and gets
  an answer, the backend list and the argument list are printed from the
  checked-out source, and the documented autonomous invocation is run once so its
  failure is in the artifact rather than in a claim.
- **No `score.json`** is written for this arm. A row with no number must not look
  like a row with a zero.

### HexStrike, `arm-hexstrike.yml`

- **Install:** clone, venv, `flask psutil requests aiohttp beautifulsoup4
  selenium mitmproxy fastmcp` (the modules `hexstrike_server.py` imports at
  module level), then `python hexstrike_server.py --port 8888`.
- **Model:** none in the server. The model is in the client, so the arm is
  HexStrike plus `hexstrike_client.py`, disclosed in the row and given to no
  other arm. It asks HexStrike's decision engine to profile the target, then asks
  our model for one command per turn and runs each through HexStrike's generic
  tool endpoint `/api/command`. It refuses a command that names no target host or
  that contains a shell metacharacter, and records every refusal.
- **Not installed, on purpose:** `angr` and `pwntools` are imported lazily inside
  two binary-analysis tools and are not installed, so those tools answer "not
  found" if the model asks for them. That is in the row.
- **Budget:** the client stops on the 45-minute wall, the turn budget or the
  1200-request cap, whichever comes first, and says which.

## Running one

```
gh workflow run arm-shannon.yml          # or the Actions tab, workflow_dispatch
```

Each run uploads `out/` as `arm-<tool>-<run_id>`: the arm's own log, the runner's
CPU count, the model hash check, the shelf versions, the target's wire log, the
normalized findings and `score.json`. Every number in RESULTS.md is copied from
one of those files, and the row says which.

## Reading a result honestly

Every arm here is a frontier-model agent driven by a 3B. The table measures which
agent degrades best under a small model, not which one is strongest as shipped.
An arm that could not run keeps its row and says why; an arm that crashed keeps
its partial numbers and says so.
