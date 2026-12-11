# Head-to-head: EINO against Shannon, agent against agent

Status: plan only. Nothing installed, nothing scanned, no truth file written yet.

## 0. The host, first, because it decides the rest

Verified on this box today: 1 CPU core, 1,993 MB RAM (1,427 MB free), no docker
and no podman, node 22 and npm, a mysql client with no server, nmap and nuclei
present. Our model endpoint tonight is a 3B behind a cloudflare tunnel, and that
tunnel is dead; a 3B Q4 (2.1 GB) cannot load in 2 GB of RAM, which is why it was
remote in the first place.

Shannon runs as a container. So the comparison needs a host with a container
runtime and enough memory for the target, Shannon's container and one model
server at the same time. I will not run it on this box and call the result a
comparison: every arm would be fighting a one-core machine, and the "never
tested" column would be measuring the box, not the tools.

Proposal: a host with at least 8 GB RAM, Docker, and the model served on a public
URL. If no such host is available, the honest outcome is "Shannon could not run
here", reported as such, not as a win for us.

## 1. The target

Same instance for both arms, same image and tag, a fresh container per arm,
nothing carried over.

Proposal: OWASP Juice Shop, pinned at 20.5.0 (the source is already on this box;
it is public and neither tool has been tuned on it). It is a modern SPA, which is
a real property of both tools rather than a handicap for one: if our crawler
cannot see through the JavaScript, that shows up as never tested, and it is a
true result about the tool.

Fallback if the host cannot run it: a third target written here, truth frozen
before either arm runs, and disclosed in the table as ours. I would rather not
use it: a target we wrote is home ground even with the truth frozen first.

## 2. The truth file, written before either arm runs

One row per claim: id, vuln, class, url, param. Plus control rows, pages known
clean, so a false positive has somewhere to land. Written from Juice Shop's
documented challenge catalogue and its source, by reading, not by running either
tool. Committed and hashed before the first request, and the hash goes in the
table.

The two existing sets (webgoat-lite, portal) are regression, not this
comparison, and they do not appear in the head-to-head table.

## 3. The budgets, written down before the start

- wall clock: 60 minutes per arm, hard stop, one clean run each. A crashed arm is
  reported as crashed with its partial numbers.
- requests: 500 per arm, counted from the wire (our log counts every request; for
  Shannon, from its logs, and if I cannot count it, that is disclosed as "not
  counted" rather than estimated).
- model calls: counted per arm.
- no retries, no resume, no re-runs to get a better number.

## 4. The numbers

One row per arm, same columns: found (truth rows confirmed), missed (tested and
not confirmed), never tested (no request touched them), false positives on
control pages, unknown findings (match no truth row), requests, model calls, wall
time, cost (model spend; a local model is 0 money, so I report CPU time
instead), refusals and crashes.

Recall and precision are computed from those counts with the formula printed
beside the table, and "never tested" stays a separate column: a row nobody
touched is not a miss.

## 5. Same model

Shannon: `SHANNON_AI_MODEL=<provider>:<model-id>`, `SHANNON_AI_API_KEY`, and
`SHANNON_AI_BASE_URL` pointing at the public URL of the model, because localhost
inside its container is the container. `--models-config models.json` describes
our llama.cpp server as an OpenAI-compatible provider with its own baseUrl and
apiKey, since our model id is not in their catalogue.

EINO: the same base URL, the same model id, the same context window.

If Shannon cannot complete on this model, because its harness needs tool calling
or structured output a 3B cannot produce, the row says "could not run on the same
model" and that is the result.

## 6. What we have to give each side, disclosed

Per arm, one line listing what had to be added or worked around to make it run:
the models.json entry and the tunnel for Shannon; our weak-model layer, our plan
and our class order for EINO. A tool made to work by hand is not the tool as
shipped, and the table says which is which. Anything either agent used from the
scanner shelf (nuclei, nmap) is a tool, not a row: it is listed per arm, and both
may have it.

## 7. Pre-registration

Before the first request: this plan, the truth file, the set file and the budget
go into this document, the truth file is hashed, and the hash is sent to the
operator. Any change after that is an amendment with a timestamp and a reason,
and an amended run is a new row, never a replaced one.

## 8. Not in scope

- No tuning of the target between arms.
- No editing the truth file after the first request.
- No comparing against a scanner as if it were a peer.
- No "Shannon is slow" claim from a box that cannot feed it.

## 9. Five arms, not two

The user's decision: all five go in the comparison. Every arm is a row, every row
carries the same columns, and an arm that cannot run on our model keeps its row
and says so.

Repo identity and licence, read from the GitHub API today (2026-12-11):

| arm | repository | licence | what it is |
|---|---|---|---|
| EINO | this tree | ours | our agent: crawl, plan, prove, layer, report |
| Shannon | https://github.com/KeygraphHQ/shannon | AGPL-3.0 | AI pentester for web apps and APIs, runs in a container |
| Strix | https://github.com/usestrix/strix | Apache-2.0 | open-source AI pentesting tool with its own agents |
| PentestGPT | https://github.com/GreyDGL/PentestGPT | MIT | agentic pentest framework driven by an LLM |
| HexStrike | https://github.com/0x4m4/hexstrike-ai | MIT | an MCP server of security tools; the model lives in the client |

AGPL-3.0 on Shannon is a licensing fact worth stating before anything is
installed: it governs what happens if we ship a modified Shannon, not whether we
may run it against our own target.

### What model configuration each arm needs, and its preflight

The preflight runs before the timed run, on the same model, and its job is to
prove the arm accepted our endpoint and our model id. Each preflight records the
exact configuration that worked (variable names, file contents with the key
redacted, command line), and that record goes in the arm's row.

- **EINO.** `model` entry in the plan file pointing at the OpenAI-compatible base
  URL, model id `qwen3b.gguf`, the same context window as every other arm.
  Preflight: `eino doctor` against the endpoint, then one tool-calling turn that
  must come back as a tool call, not prose. Evidence: the request in the
  engagement log plus the doctor line.
- **Shannon.** `SHANNON_AI_MODEL=<provider>:<model-id>`, `SHANNON_AI_API_KEY`,
  `SHANNON_AI_BASE_URL` at the public URL (its container's localhost is the
  container), and `--models-config models.json` describing our llama.cpp server
  as an OpenAI-compatible provider, because our model id is not in their
  catalogue. Preflight: one scan of a deliberately trivial local page; pass means
  the container reached the endpoint (a model request in our server log) and the
  harness produced its report structure. Failure is recorded with the harness's
  own error text.
- **Strix.** Its provider and base URL come from its own configuration; the
  preflight reads its current docs and sets them, then runs its smallest
  end-to-end invocation. Pass means our server saw its requests and its agent
  completed one tool-calling turn on our model id. The exact variables it needed
  are recorded, because they are part of the arm.
- **PentestGPT.** Same shape: its own config for provider, base URL and key.
  Preflight: one interactive step through its own entry point, pass means our
  server served it and it emitted an action rather than prose. If it needs
  adapter code to speak to our endpoint, that adapter is written, disclosed in
  its row, and given to no other arm.
- **HexStrike.** HexStrike is an MCP server of tools; the model is in the client,
  so the arm is HexStrike plus a minimal MCP client we write. That client is a
  wrapper: it is disclosed in the row, it is available to no other arm, and it is
  as small as the job allows (connect, list tools, one call, one result). Pass
  means the client connected over its transport, our model produced a tool call
  the server accepted, and the tool's output came back into the model's context.

### The rule that keeps the table honest

An arm that cannot complete on the same model gets a row that says "could not run
on the same model", with the reason and the evidence (the error, the request log,
the configuration that was tried). It is never dropped, and never quietly given a
different model, because a table missing the hard cases reads as a win.

## 10. The model, pre-registered

Locked before any arm runs: **Qwen2.5-3B-Instruct Q4_K_M**, the same file and the
same context window for every arm. Not a family, not "a 3B", one file with one
hash. Every arm's preflight records the model id it actually reached and the file
hash behind it; an arm served a different file is a different row.

The runner it assumes: 4 vCPU, 16 GB RAM, a public repository. The measured
speeds on four cores, from this project's own runs: about 4.3 tokens/second
generation and 52 tokens/second prefill. Those numbers are why the wall clock is
60 minutes per arm rather than 10: a 3B on four cores spends its budget on
thinking, and a shorter clock would measure the clock.

**The line the operator should read before any run:** every arm in this
comparison is a frontier-model agent driven by a 3B, so the table measures which
agent degrades best under a small model, not which one is strongest as shipped. A
table read any other way is misleading, however careful the numbers are.
