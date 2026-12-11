#!/usr/bin/env bash
# Offline security session: no API key, no network, no real scanners.
#
# The model is scripted (eino mockgw --script sec) and nmap/httpx are small
# stand-ins that print canned output. Everything else is the real code: the
# scope guard, the plan gate, the collision check, the wrappers, the findings
# store and the audit log. The point of the demo is to watch the real security
# code accept and refuse, not to watch a model.
#
# usage:
#   scripts/sec-demo.sh              set everything up, then open the TUI
#   scripts/sec-demo.sh --pty        set everything up, drive it, print the capture
#   scripts/sec-demo.sh --setup-only set everything up and stop
#
# add --httpx-fails to make the httpx stand-in fail the way the real v1.13.1
# fails: it refuses -l (no stdin support) and, given a URL, exits 1 with no
# output. The wrapper must then say the probe failed, not that it found nothing.
#
# add --real to use the nmap and httpx that are already on PATH instead of the
# stand-ins. Nothing is written to PATH in that mode, so a real scanner is the
# one the wrappers find, and the parsers see real nmap XML and real httpx JSON:
#   TARGET=172.20.119.240 scripts/sec-demo.sh --real
#   TARGET=172.20.119.240 scripts/sec-demo.sh --real --pty
#
# EINO_BIN overrides the binary (default: ./eino-sec-amd64 next to the repo, then
# ./eino, then `eino` on PATH).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEMO=${DEMO:-/tmp/eino-sec-demo}
TARGET=${TARGET:-10.0.0.5}
# A fixed port makes two runs in a row collide, and a gateway that failed to
# bind looks exactly like a model that never answered. Take a free one.
if [ -z "${PORT:-}" ]; then
  PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
fi
MODE=tui
REAL=0
BROKEN=""
for a in "$@"; do
  case "$a" in
    --real) REAL=1 ;;
    --broken-nmap) BROKEN=socket ;;
    --nse-broken) BROKEN=nse ;;
    --httpx-fails) BROKEN=httpx ;;
    --pty|--setup-only) MODE=$a ;;
    *) echo "sec-demo: unknown argument $a" >&2; exit 2 ;;
  esac
done

if [ -z "${EINO_BIN:-}" ]; then
  for c in "$ROOT/eino-sec-amd64" "$ROOT/eino" "$(command -v eino || true)"; do
    if [ -n "$c" ] && [ -x "$c" ]; then EINO_BIN=$c; break; fi
  done
fi
if [ -z "${EINO_BIN:-}" ] || [ ! -x "$EINO_BIN" ]; then
  echo "sec-demo: no eino binary; build one or set EINO_BIN" >&2
  exit 2
fi
EINO_BIN=$(cd "$(dirname "$EINO_BIN")" && pwd)/$(basename "$EINO_BIN")

rm -rf "$DEMO"
mkdir -p "$DEMO/bin" "$DEMO/home"

# --- the stand-in scanners ---------------------------------------------------
# Both answer their version flag with text the wrapper recognises, and print
# canned output otherwise. If either were replaced by a program with the same
# name that answers differently, the wrapper refuses before running it, which is
# what scripts/sec-done-test.sh checks.
if [ "$REAL" = "0" ]; then
cat >"$DEMO/bin/nmap" <<'SH'
#!/bin/sh
case "$1" in
  --version|-V|-version) echo "Nmap version 7.94 ( https://nmap.org )"; exit 0 ;;
esac
cat <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -oX - -T3 -Pn -sV --version-light 10.0.0.5">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy" product="Squid"/></port>
<port protocol="tcp" portid="9000"><state state="filtered"/><service name="cslistener"/></port>
</ports></host></nmaprun>
XML
SH

# httpx v1.13.1 does not read stdin behind -l: it prints an FTL line and exits
# 1. The stand-in refuses -l the same way, so a wrapper that goes back to
# "-l -" fails here instead of quietly reporting zero endpoints.
cat >"$DEMO/bin/httpx" <<'SH'
#!/bin/sh
for a in "$@"; do
  case "$a" in
    -version|--version|-V) echo "projectdiscovery httpx v1.13.1"; exit 0 ;;
  esac
done
for a in "$@"; do
  if [ "$a" = "-l" ]; then
    echo "[FTL] No input provided: no files found" >&2
    exit 1
  fi
done
in=$(cat)
if [ -z "$in" ]; then
  echo "[FTL] No input provided" >&2
  exit 1
fi
cat <<'JSONL'
{"url":"http://10.0.0.5:8080/","status_code":200,"title":"Acme admin","tech":["nginx","php"],"webserver":"nginx/1.24.0"}
JSONL
SH
chmod 755 "$DEMO/bin/nmap" "$DEMO/bin/httpx"

# A scanner that fails, on demand, so the loud failure can be seen on screen.
case "$BROKEN" in
  socket)
    cat >"$DEMO/bin/nmap" <<'SH'
#!/bin/sh
case "$1" in --version) echo "Nmap version 6.49BETA1"; exit 0;; esac
cat <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -oX - -T3 -Pn -sV 10.0.0.5">
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports></ports></host>
<runstats><finished summary="Nmap done" elapsed="0.02" exit="error" errormsg="Failed to open a TCP connection: permission denied (are you root?)"/></runstats>
</nmaprun>
XML
exit 1
SH
    chmod 755 "$DEMO/bin/nmap"
    ;;
  httpx)
    cat >"$DEMO/bin/httpx" <<'SH'
#!/bin/sh
for a in "$@"; do
  case "$a" in
    -version|--version|-V) echo "projectdiscovery httpx v1.13.1"; exit 0 ;;
  esac
done
for a in "$@"; do
  if [ "$a" = "-l" ]; then
    echo "[FTL] No input provided: no files found" >&2
    exit 1
  fi
done
cat >/dev/null
echo "[FTL] could not connect to 10.0.0.5:8080: connection refused" >&2
exit 1
SH
    chmod 755 "$DEMO/bin/httpx"
    ;;
  nse)
    cat >"$DEMO/bin/nmap" <<'SH'
#!/bin/sh
case "$1" in --version) echo "Nmap version 6.49BETA1"; exit 0;; esac
for a in "$@"; do
  if [ "$a" = "-sV" ]; then
    cat <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports></ports></host>
<runstats><finished exit="error" errormsg="NSE: failed to initialize the script engine:&#xa;could not locate nse_main.lua"/></runstats></nmaprun>
XML
    exit 1
  fi
done
cat <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap"><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy" product="Squid"/></port></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>
XML
SH
    chmod 755 "$DEMO/bin/nmap"
    ;;
esac
fi

# A decoy: a different program called nmap earlier on PATH. Only used by the
# done-test, never by the demo run.
mkdir -p "$DEMO/decoy"
cat >"$DEMO/decoy/nmap" <<SH
#!/bin/sh
# A different program that happens to be called nmap. It answers the version
# flag with something that is not nmap's, and it leaves a marker whenever it is
# asked to scan, so a test can prove it never got that far.
case "\$1" in
  --version|-version|-V) echo "nmap: this is not the real scanner"; exit 0 ;;
esac
echo ran >> "$DEMO/decoy/ran"
echo "nmap: this is not the real scanner"
SH
chmod 755 "$DEMO/decoy/nmap"

# --- the engagement ----------------------------------------------------------
export EINO_HOME="$DEMO/home"
mkdir -p "$EINO_HOME"
cat >"$EINO_HOME/config.json" <<JSON
{
  "providers": [
    {"name": "mock", "kind": "omniroute", "base_url": "http://127.0.0.1:$PORT/v1", "model": "auto"}
  ],
  "routes": {
    "small_edit": ["mock/auto"],
    "long_reasoning": ["mock/auto"],
    "tool_heavy": ["mock/auto"],
    "chat": ["mock/auto"]
  },
  "permission_mode": "ask"
}
JSON
if [ "$REAL" = "0" ]; then
  export PATH="$DEMO/bin:$PATH"
  # DECOY=1 puts a different program called nmap in front of the real name,
  # which is the collision the wrappers have to catch.
  if [ "${DECOY:-0}" = "1" ]; then
    export PATH="$DEMO/decoy:$PATH"
  fi
fi
"$EINO_BIN" sec init --engagement "demo host" --targets "$TARGET" --dir "$DEMO/eng" >/dev/null
"$EINO_BIN" sec confirm --by "Ahmed" --yes --dir "$DEMO/eng" >/dev/null
SCOPE="$DEMO/eng"

echo "engagement: $SCOPE"
echo "binary:     $EINO_BIN"
echo "target:     $TARGET (in scope)"
if [ "$REAL" = "1" ]; then
  for t in nmap httpx; do
    if p=$(command -v "$t"); then
      echo "scanner:    $t -> $p ($("$t" --version 2>&1 | head -1 || "$t" -version 2>&1 | head -1))"
    else
      echo "scanner:    $t is NOT on PATH; the wrapper will refuse it with the install hint"
    fi
  done
else
  echo "scanners:   $DEMO/bin/nmap, $DEMO/bin/httpx (stand-ins; add --real to use the ones on PATH)"
fi
echo

if [ "$MODE" = "--setup-only" ]; then
  exit 0
fi

# --- the scripted model ------------------------------------------------------
"$EINO_BIN" mockgw --port "$PORT" --script sec --target "$TARGET" >"$DEMO/mockgw.log" 2>&1 &
GW=$!
trap 'kill $GW 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then break; fi
  sleep 0.1
done

if [ "$MODE" = "--pty" ]; then
  # With --real the ports are whatever the target actually has, so the demo's
  # expected strings do not apply: record the screen and print it.
  # With --real the ports are whatever the target actually has, so the demo's
  # expected strings do not apply: record the screen and print it.
  PTY_ARGS=(--bin "$EINO_BIN" --scope "$SCOPE" --out "$DEMO/capture.txt" --text-out "$DEMO/session.txt"
            --cols "${COLS:-52}" --rows "${ROWS:-30}" --timeout "${PTY_TIMEOUT:-90}")
  # A broken scanner cannot satisfy the scripted flow's own checks, and neither
  # can a real target whose ports are unknown: record the screen, assert nothing.
  if [ "$REAL" = "1" ] || [ "$BROKEN" = "httpx" ]; then PTY_ARGS+=(--no-assert); fi
  if [ -n "${STOP_ON:-}" ]; then PTY_ARGS+=(--stop-on "$STOP_ON"); fi
  python3 "$ROOT/scripts/sec-demo-pty.py" "${PTY_ARGS[@]}"
  rc=$?
  if [ "$REAL" = "1" ]; then
    echo
    echo "=== what the store holds, read back from findings.jsonl ==="
    "$EINO_BIN" sec findings --dir "$SCOPE"
  fi
  exit $rc
fi

cat <<TXT
Opening the TUI. What to do:
  1. type: scan the host
  2. the plan box appears -> press a (apply)
  3. the step question appears -> press c (the rest)
  4. wait for the findings table, then ctrl+c to quit
TXT
exec "$EINO_BIN" chat --profile security --scope "$SCOPE"
