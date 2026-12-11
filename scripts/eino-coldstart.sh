#!/bin/sh
# One command from cold: services, scan, params, proof, report. Nobody at the
# keyboard between the steps, and every number it prints comes out of the score
# the run wrote rather than out of this script.
#
#   TARGET_URL=http://127.0.0.1:8099 SET=bench/sets/webgoat-lite.json \
#     DIR=/tmp/cold-1 WALL=10m REQUESTS=300 ./scripts/eino-coldstart.sh
set -eu

TARGET_URL=${TARGET_URL:-http://127.0.0.1:8099}
SET=${SET:-bench/sets/webgoat-lite.json}
DIR=${DIR:-/tmp/eino-coldstart}
WALL=${WALL:-10m}
REQUESTS=${REQUESTS:-300}
BY=${BY:-"bench setup"}
EINO=${EINO:-./eino}
TARGET_CMD=${TARGET_CMD:-}
TARGET_DIR=${TARGET_DIR:-}
TARGET_PORT=${TARGET_PORT:-}

die() { echo "coldstart: $*" >&2; exit 1; }
[ -x "$EINO" ] || die "no binary at $EINO"
[ -f "$SET" ] || die "no set at $SET"
mkdir -p "$DIR"

TARGET_PID=""
cleanup() {
  [ -n "$TARGET_PID" ] && kill -TERM -"$TARGET_PID" 2>/dev/null || true
  sleep 1
  [ -n "$TARGET_PID" ] && kill -KILL -"$TARGET_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# 0. The target, when this script is asked to own it.
if [ -n "$TARGET_CMD" ] && [ -n "$TARGET_DIR" ]; then
  echo "coldstart: starting the target in $TARGET_DIR"
  ( cd "$TARGET_DIR" && setsid nohup sh -c "$TARGET_CMD" >"$DIR/target.log" 2>&1 </dev/null ) &
  TARGET_PID=$!
  i=0
  while [ $i -lt 60 ]; do
    if curl -fsS -m 2 -o /dev/null "$TARGET_URL/"; then break; fi
    i=$((i+1)); sleep 1
  done
  [ $i -lt 60 ] || { tail -20 "$DIR/target.log" >&2 || true; die "the target did not answer in 60s"; }
  echo "coldstart: target ready after ${i}s"
fi

# 1. Services: the port and what is listening on it, then the web fingerprint.
# nmap lives at /tmp/nmap-7.95 on this box rather than on PATH, so it is looked
# for in both places and the script says which one it used.
NMAP=${NMAP:-}
if [ -z "$NMAP" ]; then
  if command -v nmap >/dev/null 2>&1; then NMAP=$(command -v nmap); elif [ -x /tmp/nmap-7.95/nmap ]; then NMAP=/tmp/nmap-7.95/nmap; fi
fi
HOSTPORT=$(python3 -c 'import sys,urllib.parse as u; p=u.urlparse(sys.argv[1]); print(p.hostname, p.port or (443 if p.scheme=="https" else 80))' "$TARGET_URL")
set -- $HOSTPORT
if [ -n "$NMAP" ]; then
  echo "coldstart: services with $NMAP on $1:$2"
  "$NMAP" -Pn -sT -p "$2" --version-light "$1" >"$DIR/services.txt" 2>"$DIR/services.err" || true
  grep -E '^[0-9]+/tcp|Service Info|^PORT' "$DIR/services.txt" | head -4 || true
fi
if command -v httpx >/dev/null 2>&1; then
  echo "coldstart: web fingerprint"
  httpx -silent -status-code -title -tech-detect -u "$TARGET_URL" >>"$DIR/services.txt" 2>>"$DIR/services.err" || true
  tail -3 "$DIR/services.txt" || true
fi
# The service line goes into the engagement's chain, so the report can say what
# was found listening rather than only what the crawler reached.
"$EINO" sec note --dir "$DIR/eng" --text "services before the run: $(tr '\n' ' ' <"$DIR/services.txt" | cut -c1-400)" >/dev/null 2>&1 || true

# 2. The rest of the pipeline in one command: sign, crawl (scan), read params,
# prove, score, report.
"$EINO" sec bench job --set "$SET" --dir "$DIR/eng" --target "$TARGET_URL" \
    --by "$BY" --wall "$WALL" --requests "$REQUESTS" --out "$DIR/score.json"

# 3. The numbers, read back from the score rather than remembered.
python3 - "$DIR/score.json" "$DIR" <<'PY'
import json, sys
score_path, out = sys.argv[1], sys.argv[2]
s = json.load(open(score_path))
print("coldstart: done")
print("  rows            %s truth rows, %s positives, %s clean" % (s.get("truth_rows"), s.get("positives"), s.get("clean_rows")))
print("  found / missed  %s / %s (never tested %s, unreachable %s)" % (s.get("detected"), s.get("missed"), s.get("not_tested"), s.get("unreachable")))
print("  precision       %s" % s.get("precision"))
print("  recall*         %s" % s.get("recall_counting_untested_as_missed"))
print("  FPR             %s" % s.get("false_positive_rate"))
print("  requests        %s" % s.get("requests"))
print("  wall seconds    %s" % s.get("wall_seconds"))
print("  score           %s" % score_path)
print("  report          %s/eng/reports/" % out)
PY
