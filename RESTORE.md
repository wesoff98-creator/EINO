# EINO - restore note

Written 10 Dec 2026, when the project was paused. Short on purpose: how to
rebuild exactly what was last verified, and where the work stood.

## What this is

Go source for EINO v0.1.0, a terminal coding agent. Module
`github.com/ghost0/eino`, Go 1.26.6. One static binary, a Bubble Tea / Lip
Gloss / Glamour TUI sized for a phone keyboard. Talks to any OpenAI-compatible
endpoint, routes a model per task class, and falls back to the next provider on
quota with the whole conversation carried over.

Layout: `main.go` (CLI), `internal/{tui,agent,gateway,config,tools,router,diff,checkpoint,repomap,mockgw}`,
`third_party/termenv` (vendored fork, see its PATCH.md), `scripts/`.

## Last verified build

Built 7 Dec 2026 18:35 EET from exactly this tree. Re-checked 10 Dec 2026: the
commands below reproduce all three binaries byte for byte from the archive.

| target | bytes | sha256 |
|---|---|---|
| linux/arm64 (Termux, the phone) | 15728802 | `544824eddfcf535cdfca1694abe298206c664d3b3685cc3104d4d20a440bf99c` |
| linux/arm (armv7) | 15925410 | `aa5baa497567426bdca2f298f64f96ecfe716097c6941d2af13c42b705959466` |
| linux/amd64 | 16785570 | `719f2355709044dc5fb71ca0b8d0490ab902cab598d6fc28138ec6d2ac2f1e60` |

```sh
cd eino
CGO_ENABLED=0 GOOS=linux GOARCH=arm64         go build -trimpath -ldflags="-s -w" -o eino-linux-arm64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7   go build -trimpath -ldflags="-s -w" -o eino-linux-armv7 .
CGO_ENABLED=0 GOOS=linux GOARCH=amd64         go build -trimpath -ldflags="-s -w" -o eino-linux-amd64 .
```

No cgo, so the output is fully static (no dynamic interpreter). Checks run on
the same tree: `go vet ./...` clean, `go test ./...` passes in every package.

## Restore

1. `tar xzf eino-src-20261207.tar.gz && cd eino`
2. Build with the commands above. Dependencies are pinned in `go.mod`/`go.sum`;
   the first build needs the module cache or network. `third_party/termenv` is
   a fork wired in with a `replace` directive - keep it or the build fails.
   It exists because upstream hard-codes a 5s terminal colour query timeout;
   the fork sets 150ms so startup does not stall on a terminal that ignores it.
3. There are no keys or credentials in this archive. Runtime state lives in
   `$EINO_HOME` (default `~/.eino`): `config.json` (0600) and
   `keys/<provider>.key`. Re-create providers with
   `eino provider add --name X --url https://.../v1 --key ...` or the in-app
   `/connect` screen (`r` rescan, `a` add).
4. `./eino` in a project directory, `./eino doctor` to probe providers,
   `./eino models` to list the ids a provider actually serves.

## State at pause

Working and covered by tests: TUI at the 52x30 baseline, provider add/connect
with real routing, per-task model routes, quota fallback with full conversation
carry, sessions and resume, checkpoints with undo/diff approval, tool policy,
repomap, subagents, todos, `eino doctor`.

Fixed last: adding a provider now points every task route at it and saves a real
model id taken from that provider's `/models` instead of `"auto"`; a
`<provider>/auto` route resolves to the probed id at request time; the running
session's provider pool is rebuilt after an add, so a new provider works without
a restart.

Known gaps:

- Connect screen: with three or more providers listed plus the "added ..." note,
  at 30 rows the footer hint (`r rescan · a add · q back`) can be pushed off the
  bottom. The intended fix was to also print the `a` hint in the screen's
  section header.
- Live-network proof is thin. The last end-to-end proof of the add-provider flow
  used a stub OpenAI-compatible endpoint on localhost, not a real provider. The
  Groq key used in earlier runs was treated as compromised and removed, so a real
  run needs a fresh key.
- There is no git history in this tree; the archive is the only copy of the
  source.

Not in the archive: the built binary, `__pycache__`, and everything under
`~/.eino` (config, keys, sessions, checkpoints).
