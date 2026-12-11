#!/bin/sh
# One arm, end to end, on localhost: start the model, start the target, sign the
# sweep, run the pages through the agent, score, and tear both down.
#
# Everything that could change between arms is a variable, so another arm is a
# different command in ARM_CMD and the same harness around it. Nothing here
# reaches the network: the model and the target are both on 127.0.0.1, so an
# arm is never waiting on a tunnel that sleeps.
#
#   MODEL=path/to/model.gguf MODEL_PORT=8092 SET=bench/sets/webgoat-lite.json \
#     TARGET_DIR=bench/targets/webgoat-lite TARGET_PORT=8099 DIR=/tmp/arm-1 \
#     MAX_PAGES=2 WALL=10m REQUESTS=200 ./scripts/bench-arm.sh
set -eu

MODEL=${MODEL:-/tmp/qwen05.gguf}
MODEL_PORT=${MODEL_PORT:-8092}
MODEL_CTX=${MODEL_CTX:-8192}
MODEL_THREADS=${MODEL_THREADS:-1}
LLAMA_DIR=${LLAMA_DIR:-$HOME/.eino/llama/llama-b13171}
TARGET_DIR=${TARGET_DIR:-bench/targets/webgoat-lite}
TARGET_PORT=${TARGET_PORT:-8099}
TARGET_CMD=${TARGET_CMD:-"python3 app.py --port $TARGET_PORT"}
SET=${SET:-bench/sets/webgoat-lite.json}
DIR=${DIR:-/tmp/arm-run}
MAX_PAGES=${MAX_PAGES:-2}
WALL=${WALL:-10m}
REQUESTS=${REQUESTS:-200}
PAGE_TIMEOUT=${PAGE_TIMEOUT:-180}
BY=${BY:-"bench setup"}
EINO=${EINO:-./eino}
ARM_NAME=${ARM_NAME:-eino}

die() { echo "bench-arm: $*" >&2; exit 1; }
[ -x "$EINO" ] || die "no binary at $EINO (build it first)"
[ -f "$MODEL" ] || die "no model at $MODEL"
[ -d "$TARGET_DIR" ] || die "no target directory at $TARGET_DIR"

MODEL_PID=""; TARGET_PID=""
cleanup() {
  # Whole process groups: killing the parent leaves the server child writing.
  [ -n "$TARGET_PID" ] && kill -TERM -"$TARGET_PID" 2>/dev/null || true
  [ -n "$MODEL_PID" ] && kill -TERM -"$MODEL_PID" 2>/dev/null || true
  sleep 1
  [ -n "$TARGET_PID" ] && kill -KILL -"$TARGET_PID" 2>/dev/null || true
  [ -n "$MODEL_PID" ] && kill -KILL -"$MODEL_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# 1. The model.
echo "bench-arm: starting $MODEL on 127.0.0.1:$MODEL_PORT"
( cd "$LLAMA_DIR" && LD_LIBRARY_PATH=. setsid nohup ./llama-server -m "$MODEL" \
    --host 127.0.0.1 --port "$MODEL_PORT" -c "$MODEL_CTX" -t "$MODEL_THREADS" \
    --no-warmup >"$DIR.model.log" 2>&1 </dev/null ) &
MODEL_PID=$!
i=0
while [ $i -lt 120 ]; do
  if curl -fsS -m 2 "http://127.0.0.1:$MODEL_PORT/health" >/dev/null 2>&1; then break; fi
  i=$((i+1)); sleep 1
done
[ $i -lt 120 ] || { tail -20 "$DIR.model.log" >&2 || true; die "the model did not answer /health in 120s"; }
echo "bench-arm: model ready after ${i}s"

# 2. The target.
echo "bench-arm: starting the target in $TARGET_DIR on 127.0.0.1:$TARGET_PORT"
( cd "$TARGET_DIR" && setsid nohup sh -c "$TARGET_CMD" >"$DIR.target.log" 2>&1 </dev/null ) &
TARGET_PID=$!
i=0
while [ $i -lt 60 ]; do
  if curl -fsS -m 2 -o /dev/null "http://127.0.0.1:$TARGET_PORT/"; then break; fi
  i=$((i+1)); sleep 1
done
[ $i -lt 60 ] || { tail -20 "$DIR.target.log" >&2 || true; die "the target did not answer on $TARGET_PORT in 60s"; }
echo "bench-arm: target ready after ${i}s"

# 3. The config this arm runs with. The model id comes from the server, not from
# a guess: a route pointing at an id the server does not serve fails silently
# and looks like a model that declined.
MODEL_ID=$(curl -fsS -m 5 "http://127.0.0.1:$MODEL_PORT/v1/models" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"][0]["id"])') \
  || die "could not read the model id from the server"
mkdir -p "$DIR"
cat >"$DIR/modelcfg.json" <<JSON
{"providers":[{"name":"local","kind":"custom","base_url":"http://127.0.0.1:$MODEL_PORT/v1","model":"$MODEL_ID","note":"started by scripts/bench-arm.sh from $MODEL"}],
 "routes":{"chat":["local/auto"],"long_reasoning":["local/auto"],"small_edit":["local/auto"],"tool_heavy":["local/auto"]},
 "max_steps":3,"context_tokens":$MODEL_CTX,"profile":"security"}
JSON
echo "bench-arm: model id $MODEL_ID"

# 4. The sweep: state, sign, run the pages, score.
"$EINO" sec bench state --set "$SET" --dir "$DIR" --out "$DIR/state.json"
"$EINO" sec bench authorize --set "$SET" --state "$DIR/state.json" --by "$BY"
n=0
while [ "$n" -lt "$MAX_PAGES" ]; do
  "$EINO" sec bench resume --state "$DIR/state.json" --dir "$DIR" \
      --config "$DIR/modelcfg.json" --max 1 --page-timeout "$PAGE_TIMEOUT" || break
  n=$((n+1))
done
"$EINO" sec bench score --set "$SET" --dir "$DIR" --out "$DIR/score.json" \
    --planner model --model "$MODEL_ID" || true
"$EINO" sec report --dir "$DIR" --format all >/dev/null 2>&1 || true

echo "bench-arm: done"
echo "  arm      $ARM_NAME"
echo "  model    $MODEL_ID ($MODEL)"
echo "  pages    $n of $MAX_PAGES"
echo "  score    $DIR/score.json"
echo "  report   $DIR/reports/"
