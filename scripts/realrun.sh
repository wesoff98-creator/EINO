#!/usr/bin/env bash
# One command to run EINO against a real OpenAI-compatible endpoint on the demo
# project: checks the key, resets the project, runs a named session, shows it.
#
#   scripts/realrun.sh                                  # groq / gpt-oss-120b
#   PROVIDER=openrouter MODEL=scaledown/toolcall:free scripts/realrun.sh
#   BASE_URL=http://127.0.0.1:20199/v1 SKIP_CHECK=1 scripts/realrun.sh   # mock
set -uo pipefail

PROVIDER="${PROVIDER:-groq}"
MODEL="${MODEL:-openai/gpt-oss-120b}"
SESSION="${SESSION:-demo1}"
case "$PROVIDER" in
  groq)       BASE_URL="${BASE_URL:-https://api.groq.com/openai/v1}" ;;
  openrouter) BASE_URL="${BASE_URL:-https://openrouter.ai/api/v1}" ;;
  *)          BASE_URL="${BASE_URL:-https://api.groq.com/openai/v1}" ;;
esac
EINO_HOME="${EINO_HOME:-$HOME/.eino}"
BIN="${BIN:-$HOME/eino/eino}"
DEMO="${DEMO:-$HOME/eino-demo}"
export EINO_HOME

say() { printf '\033[2m%s\033[0m\n' "$*"; }

if [ "${SKIP_CHECK:-0}" != "1" ]; then
  say "checking $PROVIDER at $BASE_URL with $MODEL"
  "$BIN" provider add --name "$PROVIDER" --url "$BASE_URL" --model "$MODEL" >/dev/null
  # every route goes to the provider under test, so a dead provider elsewhere
  # cannot muddy the run
  python3 - "$PROVIDER" <<'PY'
import json, os, sys
p = os.path.join(os.environ["EINO_HOME"], "config.json")
cfg = json.load(open(p))
prov = sys.argv[1]
for k in ("chat", "long_reasoning", "small_edit", "tool_heavy"):
    cfg.setdefault("routes", {})[k] = [prov + "/auto"]
json.dump(cfg, open(p, "w"), indent=2)
PY
  CHECK=$("$BIN" doctor 2>&1)
  # only this provider's block counts: another provider's dead key must not
  # decide whether this run starts
  BLOCK=$(printf '%s\n' "$CHECK" | awk -v p="$PROVIDER" '$0 ~ "^"p"[ \t]" {on=1; next} /^[A-Za-z0-9_.-]+[ \t]+http/ {on=0} on')
  if printf '%s' "$BLOCK" | grep -q 'auth: 401'; then
    printf '\033[31mkey rejected:\033[0m %s\n' "$(printf '%s' "$BLOCK" | grep 'auth: 401' | sed 's/^ *└ //')"
    echo "Fix: put a working key in $EINO_HOME/keys/$PROVIDER.key (mode 0600), then re-run."
    exit 2
  fi
  if printf '%s' "$BLOCK" | grep -q 'auth: 404'; then
    printf '\033[31mmodel not available:\033[0m %s\n' "$(printf '%s' "$BLOCK" | grep 'auth: 404' | sed 's/^ *└ //')"
    echo "Fix: pick a model this key can reach (eino models)."
    exit 2
  fi
  printf '%s' "$BLOCK" | grep -q 'ok ' || { printf '%s\n' "$CHECK"; exit 2; }
fi

git -C "$DEMO" checkout -q -- . 2>/dev/null
say "demo reset; failing tests now: $(cd "$DEMO" && go test ./... 2>&1 | grep -c '^--- FAIL')"

say "provider $PROVIDER · model $MODEL · session $SESSION"
"$BIN" run --root "$DEMO" --yes --session "$SESSION" \
  "The tests in this project fail. Read the code, find the root cause, fix it, and run the tests to prove the fix."

echo
say "session:"
"$BIN" sessions
echo
say "tests after the run:"
(cd "$DEMO" && go test ./... 2>&1 | tail -5)
