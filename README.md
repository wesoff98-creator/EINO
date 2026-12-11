# EINO

One static Go binary with two jobs: a terminal security agent for pentests you
are authorised to run (`eino sec`), and a coding agent with a TUI built for a
phone keyboard and a model layer that keeps working when a free model runs out.

EINO does not sell or grant tokens. You bring your own providers. What it adds
is the part those providers leave to you: pick a model per task, order the
providers, and when one hits its quota, move to the next one **with the whole
conversation intact** so the work continues instead of restarting.

```
✦ EINO  v0.1.0  ·  ~/project          ● omniroute  ● freellmapi  omniroute · llama-3.3-70b:free
────────────────────────────────────────────────────────────────────────────────────────────
  fix the retry loop so a cancelled context stops it, then run the tests
  ⚙ read_file  internal/retry/client.go                            ✓ 12ms
  ✎ edit_file  internal/retry/client.go                       +7 −1   ← a apply / r reject
  ↻ omniroute/auto → freellmapi/auto  ·  429 daily quota exhausted
    carried 8 messages, tool calls and results included
```

## Install

Needs Go 1.21+ to build. The result is one file with no runtime dependencies.

```sh
git clone <this repo> eino && cd eino
go build -o eino .            # laptop
GOOS=linux GOARCH=arm64 go build -o eino .   # Termux on a phone
./eino
```

On Termux, put the binary in `$PREFIX/bin` and run `eino` from any project.

## Providers

EINO talks to any OpenAI-compatible endpoint. The two defaults are the
aggregators this was built around:

| name | default endpoint | notes |
|---|---|---|
| `omniroute` | `http://127.0.0.1:20128/v1` | pools many free tiers behind one endpoint, has its own combos/fallback |
| `freellmapi` | `http://127.0.0.1:3001/v1` | scores models by speed and reliability |

```sh
eino provider add --name omniroute --url http://127.0.0.1:20128/v1 --key sk-...
eino doctor          # probe every provider, show quota if the gateway reports it
eino connect         # the provider screen: detection, model counts, remaining quota
eino models          # list what each provider exposes
```

Config lives in `~/.eino/config.json` (or `$EINO_HOME/config.json`), mode 0600
because it can hold keys.

Quota is read from `/v1/quota` when a gateway exposes it, else from
`x-ratelimit-*` response headers, else shown as "not reported". EINO never
invents a quota number.

## Routing and fallback

Each task class has an ordered chain in the config:

```json
"routes": {
  "small_edit":     ["omniroute/auto", "freellmapi/auto"],
  "long_reasoning": ["freellmapi/auto", "omniroute/auto"],
  "tool_heavy":     ["omniroute/auto", "freellmapi/auto"],
  "chat":           ["omniroute/auto", "freellmapi/auto"]
}
```

The task class comes from the prompt (keywords plus length), and the UI prints
the decision and the reason, so a wrong pick is visible instead of silent.

When a model answers 429/402 or a quota-shaped error, EINO parks it for the
cooldown the gateway asked for, emits the `↻` notice, and re-sends the **same
message list** to the next model in the chain. That list includes the assistant
tool calls and the tool results, so the new model sees exactly what the old one
did. `provider/auto` resolves to that provider's configured `model`.

## Tools

| tool | approval | notes |
|---|---|---|
| `read_file` | no | numbered lines, offset/limit |
| `write_file` | yes | diff preview, creates parent dirs |
| `edit_file` | yes | exact unique `old_string` → `new_string`, diff preview |
| `run_shell` | yes | `bash -lc` in the project root, streamed output, process-group kill on timeout |
| `search` | no | regex over the tree, skips `.git`, `node_modules`, `vendor`… |
| `list_dir` | no | |

Approvals are keyboard-only: `a` apply, `r` reject, `e` open the file in
`$EDITOR`. `--yes` or `"auto_approve": ["run_shell"]` skips the prompt for the
tools you name.

## Keys

```
enter        send
alt+enter    newline
esc          cancel the run
ctrl+c       quit
ctrl+l       clear the screen
/connect     provider screen
/model       show the routes
/cost        tokens per model
/help        keys
```

## Demo mode (no accounts, no network)

`eino mockgw` is a local OpenAI-compatible gateway that plays a scripted model
and enforces a quota, so the whole loop can be run and captured offline.

```sh
eino demo --dir /tmp/eino-demo --home /tmp/eino-home
eino mockgw --port 20128 --kind omniroute --fail-after 3 &
eino mockgw --port 3001  --kind freellmapi &
cd /tmp/eino-demo && EINO_HOME=/tmp/eino-home eino
```

The demo project is a small Go module with a real bug (a retry loop that sleeps
through its backoff). The scripted model reads the file, proposes the edit,
runs `go test`, hits its quota, and the next provider finishes the answer. Every
tool output in the demo is real.

## What is not done

- No session persistence: closing the TUI loses the conversation.
- No MCP, no sub-agents, no image input.
- Context compaction is a fixed truncation of old tool output, not a summary.
- `e` opens `$EDITOR` but does not re-read the edited hunk for approval.
- Only tested against the local mock gateway; no real OmniRoute or FreeLLMAPI
  instance was available in this environment.
- Windows is untested.
