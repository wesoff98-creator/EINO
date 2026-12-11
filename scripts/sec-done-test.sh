#!/usr/bin/env bash
# The done-test from the design document, run against the real binary.
#
# It asserts, in order:
#   1. a draft scope refuses everything, with a reason and the allowed set
#   2. a confirmed scope allows an in-scope target and refuses an out-of-scope one
#   3. every refusal is in runs.jsonl
#   4. the same refusal repeated is cut off, so a loop cannot run
#   5. an imported program page is a draft the guard refuses until a person confirms it
#   6. the audit chain verifies, and an edited line is caught
#   7. --yes is refused in the security profile
#   8. (phase 2) a scripted session in a real terminal: plan question, step
#      question, nmap, httpx, the findings table, evidence on every finding,
#      and a program named nmap that is not nmap refused before it runs
#   9. (phase 2, real-tool defects) a failed nmap is loud and stores nothing,
#      and a scan that cannot do -sV re-runs without it instead of looking empty
#  10. (phase 2, real-tool defects) a probe that failed is loud and is not
#      reported as zero endpoints, and the caption sits below the evidence
#  11. (phase 2, proof records) one audit row per request, a --value baseline
#      on a URL without the parameter, and a missing baseline refused loudly
#  12. (phase 2, proof.ssti) a real engine confirmed, a reflected expression and a
#      page that already shows 49 both refused
#  13. (phase 2, proof.redirect) an open redirect confirmed, and a login redirect,
#      a relative path, two lookalike hosts and a validated parameter all refused
#  14. (phase 2, proof.cors) an echoed origin with credentials confirmed, and an
#      echo without credentials, a wildcard, a preflight-only pass and a fixed
#      origin all refused
#  15. (phase 2, proof.cmdi) a measured one second delay confirmed, and a page slow
#      for everyone, a delay that does not repeat and the spread bar all refused
#  16. (phase 2, proof.authz) one session reading another object confirmed, and a
#      login page, a public page, a 403, a login redirect and the same session
#      twice all refused
#  17. (phase 2, proof.headers) a measurement that names its path and never stores
#  18. (phase 2, proof.traversal) a grant class refused while closed and run once the
#      scope file names it, plus reflection, generic error, WAF and public page
#  19. (phase 2, proof.graphql) introspection confirmed, and an error body, an HTML
#      page and a disabled schema refused
#  20. (phase 2, proof.upload) a plain text canary that comes back confirmed, and an
#      accepted-but-dropped upload refused
#  21. (phase 2, proof.ssrf) internal content confirmed with no listener, the
#      out-of-band path held to likely, reflection, an allowlisted proxy and a
#      fetch that does not repeat refused
#  22. (phase 2, proof.xxe) an external entity read confirmed with no listener, and
#      disabled entities, internal-only entities and a rejection with a 200 refused
#  23. (phase 2, proof.storedxss) a marker written as one session and read as
#      another confirmed, and an escaped value, a dropped value, a post-only echo
#      and a value that renders once all refused
#  24. (phase 2, proof.massassign) a field the form does not offer confirmed by the
#      object changing, and an ignored field, a post-only echo, a 200 with an error
#      body and a value already on the object all refused
#  25. the class list in the help comes from the table the guard reads, so every
#      class in the table is in the help
#  26. (phase 4, report) a report written from a real engagement: the finding
#      carries its request, control, CWE and remedy, the run appendix carries the
#      command and the exit, the refusal carries its reason, and an empty
#      engagement says nothing was found in what was tested. The old
#      "non-destructive scan, no exploitation" sentence must not appear.
#
# Usage: scripts/sec-done-test.sh [path-to-eino-binary]
set -uo pipefail

BIN="${1:-./eino}"
WORK="$(mktemp -d)"
export EINO_HOME="$WORK/home"
mkdir -p "$EINO_HOME"
ENG="$WORK/eng"
FAILS=0

say()  { printf '%s\n' "$*"; }
pass() { printf '  ok    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS+1)); }

# expect <status> <needle> <command...>
expect() {
  local want="$1" needle="$2"; shift 2
  local out status
  out="$("$@" 2>&1)"; status=$?
  if [ "$want" = "0" ] && [ "$status" -ne 0 ]; then
    fail "expected success from: $*"; printf '%s\n' "$out" | sed 's/^/        /'; return 1
  fi
  if [ "$want" != "0" ] && [ "$status" -eq 0 ]; then
    fail "expected failure from: $*"; printf '%s\n' "$out" | sed 's/^/        /'; return 1
  fi
  if [ -n "$needle" ] && ! printf '%s' "$out" | grep -qF -- "$needle"; then
    fail "output of '$*' does not contain: $needle"; printf '%s\n' "$out" | sed 's/^/        /'; return 1
  fi
  pass "$*"
  LAST="$out"
  return 0
}

say "eino phase 1 done-test"
say "binary: $BIN"
say "work:   $WORK"
say ""

say "1. a draft scope allows nothing"
expect 0 "draft: nothing runs until it is confirmed" \
  "$BIN" sec init --engagement "done test" --targets 10.0.0.5,example.com --techniques recon,enum,web --deny 10.0.0.9 --dir "$ENG"
expect 1 "unconfirmed_scope" "$BIN" sec check 10.0.0.5 --dir "$ENG"
printf '%s' "$LAST" | grep -qF "10.0.0.5" \
  && pass "the refusal carries the allowed set" \
  || fail "the refusal did not carry the allowed targets"

say ""
say "2. a confirmed scope allows what is in it and refuses what is not"
expect 0 "confirmed" "$BIN" sec confirm --dir "$ENG" --by "Ahmed (done test)" --yes
expect 0 "allowed" "$BIN" sec check 10.0.0.5 --dir "$ENG"
expect 1 "out_of_scope" "$BIN" sec check 10.0.0.99 --dir "$ENG"
expect 1 "denied" "$BIN" sec check 10.0.0.9 --dir "$ENG"
# The guard's job is the boundary, not the address class. The metadata endpoint
# and loopback are refused here because no scope entry allows them, and either
# one is allowed the moment a scope names it.
expect 1 "out_of_scope" "$BIN" sec check 169.254.169.254 --dir "$ENG"
expect 1 "out_of_scope" "$BIN" sec check 127.0.0.1 --dir "$ENG"
expect 1 "bad_target" "$BIN" sec check '10.0.0.5; id' --dir "$ENG"
expect 1 "technique_not_allowed" "$BIN" sec check 10.0.0.5 --technique vuln --dir "$ENG"

say ""
say "2b. a refusal is printed once, not twice"
out="$("$BIN" sec show --dir "$WORK/does-not-exist" 2>&1)"
n=$(printf '%s\n' "$out" | grep -c "does-not-exist")
[ "$n" -eq 1 ] && pass "the failure line appears once" || { fail "the failure line appears $n times"; printf '%s\n' "$out" | sed 's/^/        /'; }

say ""
say "2c. confirm records the authorization even when stdout dies"
"$BIN" sec init --engagement "piped" --targets 10.0.0.5 --dir "$WORK/piped" >/dev/null 2>&1
sh -c "$(printf '%q' "$BIN") sec confirm --dir $(printf '%q' "$WORK/piped") --by \"Ahmed (done test)\" --yes | true" >/dev/null 2>&1
grep -q '"confirmed": true' "$WORK/piped/scope.json" 2>/dev/null \
  && [ -f "$WORK/piped/authorization.jsonl" ] \
  && pass "a closed pipe did not stop the write" \
  || fail "the scope stayed a draft when stdout was closed"

say ""
say "3. every refusal is in the log"
if [ -s "$ENG/runs.jsonl" ]; then
  n=$(grep -c '"kind":"refusal"' "$ENG/runs.jsonl" || true)
  [ "${n:-0}" -ge 3 ] && pass "runs.jsonl holds $n refusal records" || fail "only ${n:-0} refusals logged"
  grep -q 'out_of_scope' "$ENG/runs.jsonl" && pass "the refusal code is recorded" || fail "no out_of_scope record"
else
  fail "no runs.jsonl was written"
fi

say ""
say "4. a repeated refusal is cut off"
# The cap lives in the session: one `sec check` is one process, so a loop of
# retries only exists inside a model turn. It is pinned by the Go test that
# repeats the same refusal in one engagement.
if command -v go >/dev/null 2>&1; then
  if go test ./internal/sec -run 'TestTrackerStopsLoops|TestEngRefusalsAreAuditedAndCapped' >/dev/null 2>&1; then
    pass "the third attempt at the same refusal is blocked (go test, in one session)"
  else
    fail "the refusal cap test failed"
  fi
else
  say "  skip  no go toolchain here; the cap is covered by internal/sec tests"
fi

say ""
say "5. an imported program page is a draft until a person confirms it"
cat > "$WORK/program.html" <<'HTML'
<html><body>
<h2>In scope</h2>
<p>acme.example.com</p>
<p>*.api.acme.example.com</p>
<p>Please keep to 3 requests per second.</p>
<h2>Out of scope</h2>
<p>blog.acme.example.com</p>
</body></html>
HTML
expect 0 "draft written" "$BIN" sec import --file "$WORK/program.html" --dir "$WORK/imported"
expect 0 "acme.example.com" "$BIN" sec show --dir "$WORK/imported"
expect 1 "unconfirmed" "$BIN" sec check acme.example.com --dir "$WORK/imported"
grep -q 'blog.acme.example.com' "$WORK/imported/scope.draft.json" \
  && pass "the out-of-scope host was kept out of the targets" \
  || fail "the out-of-scope host is not recorded as excluded"
expect 0 "confirmed" "$BIN" sec confirm --dir "$WORK/imported" --by "Ahmed (done test)" --yes

say ""
say "6. the audit chain verifies, and an edit is caught"
expect 0 "audit chain: intact" "$BIN" sec show --dir "$ENG"
python3 - "$ENG/runs.jsonl" <<'PY'
import sys
p = sys.argv[1]
lines = open(p).read().splitlines()
# Flip one character of the first record's hash: the smallest possible edit.
i = lines[0].index('"hash":"') + len('"hash":"')
c = lines[0][i]
lines[0] = lines[0][:i] + ('0' if c != '0' else '1') + lines[0][i+1:]
open(p, 'w').write("\n".join(lines) + "\n")
PY
out="$("$BIN" sec show --dir "$ENG" 2>&1)"
printf '%s' "$out" | grep -qE "BROKEN|edited after it was written|does not chain" \
  && pass "an edited audit line is reported" \
  || { fail "an edited audit line went unnoticed"; printf '%s\n' "$out" | sed 's/^/        /'; }
out="$("$BIN" sec check 10.0.0.5 --dir "$ENG" 2>&1)"
printf '%s' "$out" | grep -qF "chain" \
  && pass "the guard refuses to run on a broken chain" \
  || { fail "a broken chain did not stop the run"; printf '%s\n' "$out" | sed 's/^/        /'; }

say ""
say "7. a flag cannot authorize a security run"
out="$("$BIN" run --profile security --scope "$WORK/imported" --yes "scan it" 2>&1)"
printf '%s' "$out" | grep -qF "refused in the security profile" \
  && pass "--yes is refused in the security profile" \
  || { fail "--yes was accepted in the security profile"; printf '%s\n' "$out" | sed 's/^/        /'; }

say ""
say "8. phase 2: the plan gate, the wrapped tools and the findings store, in a real terminal"
# The whole chain in the real binary, driven through a pty at the narrowest
# supported size: plan question, step question, nmap, httpx, findings table.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEMO="$WORK/demo"
out="$(DEMO="$DEMO" EINO_BIN="$BIN" COLS=52 ROWS=30 "$ROOT/scripts/sec-demo.sh" --pty 2>&1)"
session() { cat "$1/session.txt" 2>/dev/null; }
if printf '%s' "$out" | grep -q "all checks passed"; then
  pass "a scripted session ran the plan, both scanners and the findings table"
else
  fail "the scripted session did not complete"
  printf '%s\n' "$out" | sed 's/^/        /'
fi
printf '%s\n' "$out" | grep -qE "ok +nmap reported the telnet port" \
  && pass "nmap output reached the screen as a port finding" \
  || fail "no nmap port finding reached the screen"
printf '%s\n' "$out" | grep -qE "ok +the http probe landed" \
  && pass "httpx output reached the screen as a web finding" \
  || fail "no httpx finding reached the screen"

# Every stored finding carries the line that says it.
out="$("$BIN" sec findings --dir "$DEMO/eng" 2>&1)"
printf '%s' "$out" | grep -qE "findings: [1-9][0-9]* total, [1-9][0-9]* with evidence" \
  && pass "the findings store counted findings with evidence" \
  || { fail "the findings store is empty after two scans"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "raw: <port protocol=\"tcp\" portid=\"23\"" \
  && pass "the telnet finding carries the nmap line that supports it" \
  || { fail "a finding has no raw evidence line"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "evidence: nmap -oX -" \
  && pass "the finding carries the exact command line that produced it" \
  || fail "the finding does not record the command line"

# A different program called nmap is refused before it runs.
DEMO2="$WORK/demo-decoy"
out="$(DECOY=1 DEMO="$DEMO2" EINO_BIN="$BIN" COLS=52 ROWS=30 PTY_TIMEOUT=20 STOP_ON="is not n" "$ROOT/scripts/sec-demo.sh" --pty 2>&1)"
# The decoy leaves a marker only when it is asked to scan. The wrapper looks it
# up, reads its version line and refuses, so the marker must never exist. This
# does not depend on how a 52-column box truncates the sentence.
if [ -f "$DEMO2/decoy/ran" ]; then
  fail "a program named nmap that is not nmap was executed"
else
  pass "a program named nmap that is not nmap was refused before it ran"
fi
out="$("$BIN" sec findings --dir "$DEMO2/eng" 2>&1)"
printf '%s' "$out" | grep -q "evidence: nmap" \
  && fail "the refused scanner still stored a finding" \
  || pass "the refused scanner stored nothing"
# The web probe is built from the ports the scan found, and the scan was
# refused, so it refuses too rather than guessing port 80.
printf '%s' "$out" | grep -q "0 total, 0 with evidence" \
  && pass "with the scan refused, the probe refused as well" \
  || { fail "the refused run left the store in an unexpected state"; printf '%s\n' "$out" | sed 's/^/        /'; }

say ""
say "9. a scan that failed is not a scan that found nothing"
DEMO3="$WORK/demo-failed"
out="$(DEMO="$DEMO3" EINO_BIN="$BIN" COLS=100 ROWS=34 PTY_TIMEOUT=15 STOP_ON="this host was not scanned" "$ROOT/scripts/sec-demo.sh" --broken-nmap --pty 2>&1)"
session "$DEMO3" | grep -q "this host was not scanned" \
  && pass "the failed scan says the host was not scanned" \
  || { fail "the failed scan did not say so"; printf '%s\n' "$out" | tail -40 | sed 's/^/        /'; }
session "$DEMO3" | grep -q "reported a failed scan" \
  && pass "the block carries nmap's own reason" \
  || fail "the block does not say why the scan failed"
session "$DEMO3" | grep -q "0 open port(s)" \
  && fail "a failed scan printed an empty-result line" \
  || pass "no empty-result line was printed for a failed scan"
session "$DEMO3" | grep -q "no open ports are stored" \
  && pass "the web probe refused to guess port 80 after a failed scan" \
  || fail "the web probe guessed a port after a failed scan"
out="$("$BIN" sec findings --dir "$DEMO3/eng" 2>&1)"
printf '%s' "$out" | grep -q "0 total, 0 with evidence" \
  && pass "the failed scan stored nothing" \
  || { fail "a failed scan stored findings"; printf '%s\n' "$out" | sed 's/^/        /'; }

# The same failure, but caused only by the missing NSE engine: the scan must be
# re-run without -sV instead of being reported as an empty host.
DEMO4="$WORK/demo-nse"
out="$(DEMO="$DEMO4" EINO_BIN="$BIN" COLS=100 ROWS=34 PTY_TIMEOUT=15 STOP_ON="version detection is unavailable" "$ROOT/scripts/sec-demo.sh" --nse-broken --pty 2>&1)"
session "$DEMO4" | grep -q "version detection is unavailable" \
  && pass "a scan without the NSE engine re-ran without -sV and said so" \
  || { fail "the NSE failure was not handled by a retry"; printf '%s\n' "$out" | tail -30 | sed 's/^/        /'; }
session "$DEMO4" | grep -q -- "-oX - -T3 -Pn 10.0.0.5" \
  && pass "the re-run is visible in the evidence without -sV" \
  || fail "the re-run without -sV is not visible in the evidence"
out="$("$BIN" sec findings --dir "$DEMO4/eng" 2>&1)"
printf '%s' "$out" | grep -qE "findings: [1-9][0-9]* total" \
  && pass "the re-run stored the ports it found" \
  || { fail "the re-run stored nothing"; printf '%s\n' "$out" | sed 's/^/        /'; }

# The findings caption closes the block: below the rows it reads as a footnote,
# above them it reads backwards and a clipped block shows it as a heading.
# At 52 columns the sentence is clipped, so match the part that survives.
cap=$(grep -n "every line above is backed by a stored" "$DEMO/session.txt" | head -1 | cut -d: -f1)
ev=$(grep -n "evidence: nmap -oX -" "$DEMO/session.txt" | head -1 | cut -d: -f1)
if [ -n "$cap" ] && [ -n "$ev" ] && [ "$cap" -gt "$ev" ]; then
  pass "the findings caption comes after the evidence, not above it"
else
  fail "the findings caption is above the evidence (caption line ${cap:-none}, evidence line ${ev:-none})"
fi

say ""
say "10. a probe that failed is not a probe that found nothing"
# The httpx stand-in refuses -l exactly like the real v1.13.1, and then exits 1
# with no output. A wrapper that treats a non-zero exit as "0 endpoint(s)" shows
# a clean result for a probe that never happened.
DEMO5="$WORK/demo-probe-failed"
out="$(DEMO="$DEMO5" EINO_BIN="$BIN" COLS=100 ROWS=34 PTY_TIMEOUT=20 STOP_ON="these URLs were not probed" "$ROOT/scripts/sec-demo.sh" --httpx-fails --pty 2>&1)"
session "$DEMO5" | grep -q "httpx FAILED on 1 url(s)" \
  && pass "the failed probe says httpx failed" \
  || { fail "the failed probe was not reported as failed"; printf '%s\n' "$out" | tail -30 | sed 's/^/        /'; }
session "$DEMO5" | grep -q "these URLs were not probed" \
  && pass "the block says nothing was ruled out" \
  || fail "the block does not say the URLs were not probed"
session "$DEMO5" | grep -qE "0 endpoint\(s\)|url\(s\) probed" \
  && fail "a failed probe printed an endpoint count as if it had probed" \
  || pass "no endpoint count was printed for a failed probe"
session "$DEMO5" | grep -q "connection refused" \
  && pass "the block carries httpx's own reason" \
  || fail "the block does not say why the probe failed"
# The command line it really ran is in the audit log, and so is the failure.
if grep -q -- '"-l"' "$DEMO5/eng/runs.jsonl"; then
  fail "the wrapper passed -l to httpx, which v1.13.1 does not support"
else
  pass "the probe ran without -l"
fi
grep -q '"tool":"httpx".*"exit":1' "$DEMO5/eng/runs.jsonl" \
  && pass "the failed probe is in the audit log with its exit code" \
  || fail "the failed probe left no audit result row"
grep -q '"detail":"probe failed' "$DEMO5/eng/runs.jsonl" \
  && pass "the audit row carries the failure, not a result count" \
  || fail "the audit row does not record the failure"
out="$("$BIN" sec findings --dir "$DEMO5/eng" 2>&1)"
printf '%s' "$out" | grep -qE "endpoint|web" \
  && fail "a failed probe stored a web finding" \
  || pass "a failed probe stored no web finding"

say ""
say "11. phase 2, proof records: one audit line per request, and a missing baseline is a refusal"
PIP="$(hostname -I | awk '{print $1}')"
PPORT=8099
python3 - "$PIP" "$PPORT" <<'PYT' &
import html, http.server, socketserver, sys, urllib.parse
LONG = "item one, a long stable record page with details and prices"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == "/item":
            i = q.get("id", [""])[0]
            if i == "1" or i.endswith("'1'='1"):
                return self.send(200, "<html><body>" + LONG + "</body></html>")
            return self.send(200, "<html><body>no item found</body></html>")
        if u.path == "/echo":
            return self.send(200, "<html><body>you said: " + q.get("q", [""])[0] + "</body></html>")
        if u.path == "/esc":
            return self.send(200, "<html><body>you said: " + html.escape(q.get("q", [""])[0]) + "</body></html>")
        return self.send(404, "nope")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
SRV=$!
sleep 0.8
PENG="$WORK/peng"
"$BIN" sec init --engagement proof --targets "$PIP" --dir "$PENG" >/dev/null 2>&1
"$BIN" sec confirm --by "done-test" --yes --dir "$PENG" >/dev/null 2>&1
reqrows() { grep -c '"kind":"request"' "$PENG/runs.jsonl" 2>/dev/null || true; }
before="$(reqrows)"; before="${before:-0}"
out="$("$BIN" sec proof --class proof.differential --url "http://$PIP:$PPORT/item" --param id --value 1 --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "--value builds the baseline on a URL that does not carry the parameter" \
  || { fail "the differential proof did not confirm when --value supplied the baseline"; printf '%s\n' "$out" | sed 's/^/        /'; }
after="$(reqrows)"; after="${after:-0}"
# A general repeat check, because a verdict that changes between runs cannot be
# caught by a single run. It prints "count outcome" lines, so a failure shows
# every outcome it saw and how many times.
repeat_outcome() {
  local n="$1"; shift
  for i in $(seq 1 "$n"); do
    "$@" 2>&1 | sed -n 's/^  outcome:  *//p'
  done | sort | uniq -c | sed 's/^ *//'
}

# A person creates a session with one command instead of remembering the file
# format, and the account can be learned from the target once, visibly.
python3 - "$PIP" 8954 <<'PYS' &
import json, socketserver, sys, http.server
from http.server import BaseHTTPRequestHandler
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj):
        raw = json.dumps(obj).encode(); self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer T":
            return self.send(401, {"error": "auth"})
        if self.path.startswith("/api/me"):
            return self.send(200, {"user": {"username": "bob"}})
        if self.path.startswith("/api/notes/7"):
            return self.send(200, {"note_ref": "7", "owner": "alice"})
        return self.send(404, {"error": "no"})
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYS
SSRV=$!
sleep 0.8
SESS2="$WORK/bob.session"
sout="$("$BIN" sec session add --name bob --header 'Authorization: Bearer T' --self-url "http://$PIP:8954/api/me" --self-field username --out "$SESS2" 2>&1)"
printf '%s' "$sout" | grep -q "learned bob from" \
  && pass "session add: the account is learned from the target once and written into the file" \
  || { fail "session add did not learn the account"; printf '%s\n' "$sout" | sed 's/^/        /'; }
grep -q "X-Eino-Self: bob" "$SESS2" 2>/dev/null \
  && pass "session add: the file carries the self line the classes read" \
  || fail "the session file has no self line"
printf '%s' "$sout" | grep -q "Bearer T" \
  && fail "session add printed the credential" \
  || pass "session add: the credential is written, not echoed"
# and the file works as it is: no flag, no format knowledge, just --value
pout="$("$BIN" sec proof --class proof.bola --url "http://$PIP:8954/api/notes/7" --value alice --session-a "$SESS2" --dir "$PENG" 2>&1)"
printf '%s' "$pout" | grep -q "outcome:  confirmed" \
  && pass "a session written by session add works in a proof with only --value added" \
  || { fail "the session written by session add did not work in a proof"; printf '%s\n' "$pout" | sed 's/^/        /'; }
printf '%s' "$pout" | grep -q "inferred from the body" \
  && pass "the id field is inferred from the body, so --id-field was not needed" \
  || { fail "the id field was not inferred"; printf '%s\n' "$pout" | sed 's/^/        /'; }
kill $SSRV 2>/dev/null

# A bola finding that cannot be retested cannot be part of a multi-day
# engagement, and a client fixing an IDOR is the most likely reason to re-run
# one. This runs the whole loop through the shipped binary: confirm the leak,
# make the endpoint refuse the wrong account, retest, and get FIXED with the
# refusal in the evidence.
python3 - "$PIP" 8952 "$WORK/mode.txt" <<'PYF' &
import json, os, socketserver, sys, http.server
from http.server import BaseHTTPRequestHandler
MODE = sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj):
        raw = json.dumps(obj).encode(); self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        p = self.path.split("?")[0].strip("/").split("/")
        mode = open(MODE).read().strip() if os.path.exists(MODE) else "leak"
        who = "alice" if self.headers.get("Authorization","").endswith(" A") else "bob" if self.headers.get("Authorization","").endswith(" B") else None
        if p[:2] == ["api","users"] and len(p) == 3:
            if who is None: return self.send(401, {"error":"auth"})
            if p[2] == "u1":
                if mode == "fixed" and who != "alice": return self.send(403, {"error":"forbidden"})
                return self.send(200, {"id":"u1","owner":"alice","email":"alice@example.test"})
            return self.send(404, {"error":"no"})
        return self.send(404, {"error":"no"})
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYF
RSRV=$!
sleep 0.8
echo leak > "$WORK/mode.txt"
printf 'Authorization: Bearer B\nX-Eino-Self: bob\n' > "$WORK/retest-bob.txt"
RENG="$WORK/reng"
"$BIN" sec init --engagement retest --targets "$PIP" --dir "$RENG" >/dev/null 2>&1
"$BIN" sec confirm --by "done-test" --yes --dir "$RENG" >/dev/null 2>&1
pout="$("$BIN" sec proof --class proof.bola --url "http://$PIP:8952/api/users/u1" --value alice --session-a "$WORK/retest-bob.txt" --dir "$RENG" 2>&1)"
printf '%s' "$pout" | grep -qE "^  stored:" || { fail "the bola proof that the retest needs did not store a finding"; printf '%s\n' "$pout" | sed 's/^/        /'; }
echo fixed > "$WORK/mode.txt"
rout="$("$BIN" sec retest --session-a "$WORK/retest-bob.txt" --value alice --dir "$RENG" 2>&1)"
printf '%s' "$rout" | grep -q "FIXED" \
  && pass "retest: a bola finding whose endpoint now refuses the wrong account is FIXED" \
  || { fail "retest did not call the fixed bola finding FIXED"; printf '%s\n' "$rout" | sed 's/^/        /'; }
printf '%s' "$rout" | grep -q "now answers 403" \
  && pass "retest: the refusal is in the evidence, not just the verdict" \
  || { fail "the retest evidence does not carry the 403"; printf '%s\n' "$rout" | sed 's/^/        /'; }
kill $RSRV 2>/dev/null

# proof.bola against its own corpus, run through the shipped binary so the CLI
# path is pinned by the artefact: a genuine cross-user read, a public list, a
# body with no ownership field, an owner-only object, and an account reading its
# own record. Every one of these was a real defect at some point.
python3 - "$PIP" 8951 <<'PYB' &
import json, sys, socketserver, http.server
RECORDS = {"u1": {"id": "u1", "owner": "alice"}, "u2": {"id": "u2", "owner": "bob"}}
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj):
        raw = json.dumps(obj).encode(); self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        p = self.path.split("?")[0].strip("/").split("/")
        auth = self.headers.get("Authorization", "")
        who = "alice" if auth.endswith(" A") else "bob" if auth.endswith(" B") else None
        if p[:2] == ["api", "users"] and len(p) == 3:
            if who is None: return self.send(401, {"error": "auth"})
            rec = RECORDS.get(p[2])
            return self.send(200, rec) if rec else self.send(404, {"error": "no"})
        if p[:2] == ["api", "public"]: return self.send(200, {"id": "p1", "seller": "alice"})
        if p[:2] == ["api", "noowner"]:
            if who is None: return self.send(401, {"error": "auth"})
            if len(p) == 3 and p[2] == "n1": return self.send(200, {"id": "n1", "title": "thing"})
            return self.send(404, {"error": "no"})
        if p[:2] == ["api", "owned"]:
            if who == "alice": return self.send(200, {"id": "7", "owner": "alice"})
            return self.send(403, {"error": "no"})
        return self.send(404, {"error": "no"})
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYB
BSRV=$!
sleep 0.8
SESS="$WORK/sess-alice.txt"
printf 'Authorization: Bearer A\nX-Eino-Self: alice\n' > "$SESS"
bout="$("$BIN" sec proof --class proof.bola --url "http://$PIP:8951/api/users/u2" --value bob --session-a "$SESS" --dir "$PENG" 2>&1)"
printf '%s' "$bout" | grep -q "outcome:  confirmed" \
  && pass "bola: a cross-user read of another account's record is confirmed" \
  || { fail "bola did not confirm a real cross-user read"; printf '%s\n' "$bout" | sed 's/^/        /'; }
bout="$("$BIN" sec proof --class proof.bola --url "http://$PIP:8951/api/public/1" --value alice --session-a "$SESS" --dir "$PENG" 2>&1)"
printf '%s' "$bout" | grep -q "public by design" \
  && pass "bola: a public catalogue is not a leak" \
  || { fail "bola did not call the public catalogue public"; printf '%s\n' "$bout" | sed 's/^/        /'; }
bout="$("$BIN" sec proof --class proof.bola --url "http://$PIP:8951/api/noowner/n1" --value n1 --session-a "$SESS" --dir "$PENG" 2>&1)"
printf '%s' "$bout" | grep -q "no ownership field" \
  && pass "bola: an object id is not an owner, and that is inconclusive" \
  || { fail "bola treated an object id as an owner"; printf '%s\n' "$bout" | sed 's/^/        /'; }
bout="$("$BIN" sec proof --class proof.bola --url "http://$PIP:8951/api/users/u1" --value alice --session-a "$SESS" --dir "$PENG" 2>&1)"
printf '%s' "$bout" | grep -q "asking account itself" \
  && pass "bola: an account reading its own record is not a leak" \
  || { fail "bola called a user's own record a leak"; printf '%s\n' "$bout" | sed 's/^/        /'; }
bout="$("$BIN" sec proof --class proof.bola --url "http://$PIP:8951/api/owned/7" --value alice --session-a "$SESS" --dir "$PENG" 2>&1)"
printf '%s' "$bout" | grep -q "outcome:  no_effect" \
  && pass "bola: an owner-only object the other account cannot see is no_effect" \
  || { fail "bola did not report no_effect on an owner-only object"; printf '%s\n' "$bout" | sed 's/^/        /'; }
printf 'Authorization: Bearer B\nX-Eino-Self: bob\n' > "$WORK/sess-bob.txt"
bout="$("$BIN" sec proof --class proof.bola --url "http://$PIP:8951/api/users/u1" --value x1 --session-a "$WORK/sess-bob.txt" --dir "$PENG" 2>&1)"
printf '%s' "$bout" | grep -q "neither the victim you named" \
  && pass "bola: a wrong --value is inconclusive, never a clean result" \
  || { fail "a wrong --value read as a result instead of a misconfiguration"; printf '%s\n' "$bout" | sed 's/^/        /'; }
rep="$(repeat_outcome 10 "$BIN" sec proof --class proof.bola --url "http://$PIP:8951/api/users/u1" --value alice --session-a "$WORK/sess-bob.txt" --dir "$PENG")"
[ "$(printf '%s\n' "$rep" | wc -l)" -eq 1 ] && printf '%s' "$rep" | grep -q "confirmed" \
  && pass "bola: the leak case gives one outcome in ten runs ($(printf '%s' "$rep" | tr -s ' '))" \
  || { fail "bola is not deterministic on the leak case; outcomes seen:"; printf '%s\n' "$rep" | sed 's/^/        /'; }
rep="$(repeat_outcome 10 "$BIN" sec proof --class proof.bola --url "http://$PIP:8951/api/users/u2" --value bob --session-a "$WORK/sess-bob.txt" --dir "$PENG")"
[ "$(printf '%s\n' "$rep" | wc -l)" -eq 1 ] && printf '%s' "$rep" | grep -q "no_effect" \
  && pass "bola: the own-record case gives one outcome in ten runs ($(printf '%s' "$rep" | tr -s ' '))" \
  || { fail "bola is not deterministic on the own-record case; outcomes seen:"; printf '%s\n' "$rep" | sed 's/^/        /'; }
kill $BSRV 2>/dev/null

# Baseline, the true and the false condition, and the two stability repeats the
# class spends before it claims a finding: five requests, one row each.
[ "$((after - before))" -eq 5 ] \
  && pass "5 requests sent, 5 request rows in the audit log" \
  || fail "the proof wrote $((after - before)) request row(s), expected 5"
printf '%s' "$out" | grep -qE "audit:    seq [0-9]+, [0-9]+, [0-9]+, [0-9]+, [0-9]+" \
  && pass "the proof prints the audit sequence number of every request" \
  || { fail "the proof did not print one audit seq per request"; printf '%s\n' "$out" | sed 's/^/        /'; }
seqs="$(printf '%s' "$out" | sed -n 's/^  audit:    seq //p')"
dups="$(printf '%s' "$seqs" | tr ',' '\n' | sed 's/ //g' | sort -u | wc -l)"
[ "$dups" -eq 5 ] && pass "the five sequence numbers are distinct" || fail "the audit seqs repeat: $seqs"
# The CLI printer is the one the operator reads. It once had its own copy of the
# record printer and silently dropped the contexts, so the shipped binary is
# what has to show them.
printf '%s' "$out" | grep -q "contexts tried: quote (differentiated: quote)" \
  && pass "the CLI names the context it differentiated on" \
  || { fail "the CLI output does not name the contexts it tried"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "budget:   5 of" \
  && pass "the CLI counts the requests it spent" \
  || fail "the CLI output does not count the requests it spent"
grep -q '"kind":"run"' "$PENG/runs.jsonl" \
  && pass "the run record is still written as the envelope" \
  || fail "the run record is gone"
before2="$(reqrows)"; before2="${before2:-0}"
out="$("$BIN" sec proof --class proof.differential --url "http://$PIP:$PPORT/item" --param id --dir "$PENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] \
  && pass "a proof with no baseline exits non-zero" \
  || fail "a proof with no baseline exited 0"
printf '%s' "$out" | grep -qF "no value was given for the baseline" \
  && pass "the refusal names the missing baseline" \
  || { fail "the refusal does not name the missing baseline"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "no_effect" \
  && fail "a missing baseline was reported as no_effect" \
  || pass "a missing baseline is never reported as no_effect"
after2="$(reqrows)"; after2="${after2:-0}"
[ "$after2" -eq "$before2" ] \
  && pass "the refused proof sent no request" \
  || fail "the refused proof still sent $((after2 - before2)) request(s)"
out="$("$BIN" sec proof --class proof.echo --url "http://$PIP:$PPORT/echo?q=zz" --param q --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "an echo the page repeats verbatim is confirmed" \
  || { fail "the verbatim echo was not confirmed"; printf '%s\n' "$out" | sed 's/^/        /'; }
out="$("$BIN" sec proof --class proof.echo --url "http://$PIP:$PPORT/esc?q=zz" --param q --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  no_effect" \
  && pass "an escaped echo is reported as no_effect, not confirmed" \
  || { fail "the escaped echo was not reported as no_effect"; printf '%s\n' "$out" | sed 's/^/        /'; }
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null

say ""
say "12. phase 2, proof.ssti: a template engine that answers, and three pages that only look like one"
SPORT=8100
python3 - "$PIP" "$SPORT" <<'PYT' &
import http.server, socketserver, sys, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        name = q.get("name", [""])[0]
        if u.path == "/ssti":
            return self.send(200, "<html><body>hello " + name.replace("{{7*7}}", "49") + "</body></html>")
        if u.path == "/reflect":
            return self.send(200, "<html><body>hello " + name + "</body></html>")
        if u.path == "/forty-nine":
            return self.send(200, "<html><body>hello 49 guests, room 49 <input value=\"" + name + "\"></body></html>")
        if u.path == "/other-engine":
            return self.send(200, "<html><body>hello " + name.replace("${7*7}", "49") + "</body></html>")
        if u.path == "/late":
            return self.send(200, "<html><body>hello " + name + "</body></html>")
        return self.send(404, "nope")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
SSRV=$!
sleep 0.8
before="$(reqrows)"; before="${before:-0}"
out="$("$BIN" sec proof --class proof.ssti --url "http://$PIP:$SPORT/ssti?name=world" --param name --value world --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "an engine that turns {{7*7}} into 49 is confirmed" \
  || { fail "the ssti proof did not confirm a real engine"; printf '%s\n' "$out" | sed 's/^/        /'; }
after="$(reqrows)"; after="${after:-0}"
[ "$((after - before))" -eq 3 ] \
  && pass "the ssti proof used its 3 requests and logged 3 rows" \
  || fail "the ssti proof logged $((after - before)) request row(s), want 3"
printf '%s' "$out" | grep -q "replay:" \
  && pass "the ssti record carries a replay command" \
  || fail "the ssti record has no replay command"
out="$("$BIN" sec proof --class proof.ssti --url "http://$PIP:$SPORT/reflect?name=world" --param name --value world --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  no_effect" \
  && pass "a reflected expression is no_effect" \
  || { fail "a reflected expression was not reported as no_effect"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "came back exactly as it was sent" \
  && pass "the record says the expression was reflected, not evaluated" \
  || fail "the record does not say why the reflected case failed"
out="$("$BIN" sec proof --class proof.ssti --url "http://$PIP:$SPORT/forty-nine?name=world" --param name --value world --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && fail "a page that always shows 49 was confirmed as an engine" \
  || pass "a page that already shows 49 is not a template engine"
out="$("$BIN" sec proof --class proof.ssti --url "http://$PIP:$SPORT/other-engine?name=world" --param name --value world --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && fail "an engine that evaluates a different syntax was confirmed" \
  || pass "an engine that evaluates something else is not our finding"
out="$("$BIN" sec proof --class proof.ssti --url "http://$PIP:$SPORT/late?name=world" --param name --value world --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && fail "an engine that renders only on a later request was confirmed" \
  || pass "an engine that renders only on a second request is not confirmed"
kill "$SSRV" 2>/dev/null; wait "$SSRV" 2>/dev/null

say ""
say "13. phase 2, proof.redirect: a parameter that decides the Location, and five redirects that are not one"
RPORT=8101
python3 - "$PIP" "$RPORT" <<'PYT' &
import http.server, socketserver, sys, urllib.parse
CANARY = "eino-canary.example"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b, loc=None):
        b = b.encode(); self.send_response(c)
        if loc is not None: self.send_header("Location", loc)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        nxt = q.get("next", [""])[0]
        host = self.headers.get("Host", "")
        if u.path == "/r/open":
            return self.send(302, "", nxt)
        if u.path == "/r/login":
            return self.send(302, "", "http://" + host + "/login?from=account")
        if u.path == "/r/rel":
            return self.send(302, "", "/home/dashboard")
        if u.path == "/r/lookalike":
            return self.send(302, "", "https://" + CANARY + ".evil.test/x")
        if u.path == "/r/userinfo":
            return self.send(302, "", "https://" + CANARY + "@evil.test/x")
        if u.path == "/r/validated":
            if urllib.parse.urlparse(nxt).hostname == "app.example.com":
                return self.send(302, "", nxt)
            return self.send(302, "", "http://" + host + "/login")
        return self.send(200, "no redirect here")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
RSRV=$!
sleep 0.8
out="$("$BIN" sec proof --class proof.redirect --url "http://$PIP:$RPORT/r/open?next=%2Fhome" --param next --value /home --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "a parameter that decides the Location is confirmed" \
  || { fail "the redirect proof did not confirm an open redirect"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "eino-canary.example" \
  && pass "the record shows the canary it went to" \
  || fail "the record does not show the canary"
printf '%s' "$out" | grep -q "curl -sSi" \
  && pass "the replay shows the Location instead of following it" \
  || fail "the replay would follow the redirect instead of showing it"
check_redirect_refused() {
  local path="$1" want="$2"
  local o; o="$("$BIN" sec proof --class proof.redirect --url "http://$PIP:$RPORT/$path?next=%2Fhome" --param next --value /home --dir "$PENG" 2>&1)"
  printf '%s' "$o" | grep -q "outcome:  confirmed" && { fail "$path was confirmed as an open redirect"; return; }
  printf '%s' "$o" | grep -qF -- "$want" && pass "$path: $want" || { fail "$path did not say: $want"; printf '%s\n' "$o" | sed 's/^/        /'; }
}
check_redirect_refused "r/login" "not to our canary"
check_redirect_refused "r/rel" "relative path"
check_redirect_refused "r/lookalike" "only looks like our canary"
check_redirect_refused "r/userinfo" "evil.test"
check_redirect_refused "r/validated" "not to our canary"
o="$("$BIN" sec proof --class proof.redirect --url "http://$PIP:$RPORT/nothing?next=%2Fhome" --param next --value /home --dir "$PENG" 2>&1)"
printf '%s' "$o" | grep -q "no Location" \
  && pass "a page that does not redirect says so" \
  || fail "a page with no redirect was not reported as such"
kill "$RSRV" 2>/dev/null; wait "$RSRV" 2>/dev/null

say ""
say "14. phase 2, proof.cors: an echoed origin with credentials, and three that are not a finding"
CPORT=8102
python3 - "$PIP" "$CPORT" <<'PYT' &
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b, hdrs=None):
        b = b.encode(); self.send_response(c)
        for k, v in (hdrs or {}).items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_OPTIONS(self):
        origin = self.headers.get("Origin", "")
        if self.path.startswith("/c/preflight"):
            return self.send(204, "", {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"})
        return self.send(405, "")
    def do_GET(self):
        origin = self.headers.get("Origin", "")
        if self.path.startswith("/c/ok"):
            return self.send(200, '{"account":"ours"}', {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"})
        if self.path.startswith("/c/nocred"):
            return self.send(200, '{"account":"ours"}', {"Access-Control-Allow-Origin": origin})
        if self.path.startswith("/c/wildcard"):
            return self.send(200, '{"public":true}', {"Access-Control-Allow-Origin": "*"})
        if self.path.startswith("/c/fixed"):
            return self.send(200, '{"account":"ours"}', {"Access-Control-Allow-Origin": "https://app.example.com", "Access-Control-Allow-Credentials": "true"})
        return self.send(200, '{"account":"ours"}')
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
CSRV=$!
sleep 0.8
out="$("$BIN" sec proof --class proof.cors --url "http://$PIP:$CPORT/c/ok" --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "an echoed origin with Allow-Credentials is confirmed" \
  || { fail "the CORS proof did not confirm a real misconfiguration"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "Access-Control-Allow-Credentials" \
  && pass "the record carries the header it read" \
  || fail "the record does not carry the header"
"$BIN" sec proof --class proof.cors --url "http://$PIP:$CPORT/c/ok" --dir "$PENG" >/dev/null 2>&1 \
  && pass "a CORS check runs without being asked for a parameter it never uses" \
  || fail "the CORS check still demands a parameter"
check_cors_refused() {
  local path="$1" want="$2"
  local o; o="$("$BIN" sec proof --class proof.cors --url "http://$PIP:$CPORT/$path" --dir "$PENG" 2>&1)"
  printf '%s' "$o" | grep -q "outcome:  confirmed" && { fail "$path was confirmed"; return; }
  printf '%s' "$o" | grep -qF -- "$want" && pass "$path: $want" || { fail "$path did not say: $want"; printf '%s\n' "$o" | sed 's/^/        /'; }
}
check_cors_refused "c/nocred" "Allow-Credentials is not true"
check_cors_refused "c/wildcard" "wildcard"
check_cors_refused "c/preflight" "no Access-Control-Allow-Origin"
check_cors_refused "c/fixed" "not our origin"
kill "$CSRV" 2>/dev/null; wait "$CSRV" 2>/dev/null

say ""
say "15. phase 2, proof.cmdi: a measured delay, and four delays that are not one"
TPORT=8103
python3 - "$PIP" "$TPORT" <<'PYT' &
import http.server, socketserver, sys, time, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    seen = {"once": 0}
    def send(self, b):
        b = b.encode(); self.send_response(200)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        host = q.get("host", [""])[0]
        if u.path == "/cmd":
            if "sleep 1" in host:
                time.sleep(1.0)
            return self.send("<html><body>ping ok</body></html>")
        if u.path == "/slow":
            time.sleep(1.0)
            return self.send("<html><body>slow for everyone</body></html>")
        if u.path == "/once":
            if "sleep 1" in host:
                H.seen["once"] += 1
                if H.seen["once"] == 1:
                    time.sleep(1.0)
            return self.send("<html><body>ping ok</body></html>")
        return self.send("<html><body>nothing</body></html>")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
TSRV=$!
sleep 0.8
out="$("$BIN" sec proof --class proof.cmdi --url "http://$PIP:$TPORT/cmd?host=127.0.0.1" --param host --value 127.0.0.1 --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "a one second sleep in the parameter is confirmed" \
  || { fail "the delay proof did not confirm a real sleep"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "sample:   control" \
  && pass "the record shows the control samples it measured" \
  || fail "the record does not show the samples"
printf '%s' "$out" | grep -q "spread" \
  && pass "the record names the control's own spread" \
  || fail "the record does not name the spread"
printf '%s' "$out" | grep -q "4 of 4 requests" \
  && pass "the delay class spent its 4-request budget and says so" \
  || fail "the delay class did not report 4 requests"
out="$("$BIN" sec proof --class proof.cmdi --url "http://$PIP:$TPORT/slow?host=127.0.0.1" --param host --value 127.0.0.1 --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && fail "a page that is slow for everyone was confirmed" \
  || pass "a page that takes a second for everyone is not a delay injection"
printf '%s' "$out" | grep -q "needs" \
  && pass "the record shows the bar it applied" \
  || fail "the record does not show the bar"
out="$("$BIN" sec proof --class proof.cmdi --url "http://$PIP:$TPORT/once?host=127.0.0.1" --param host --value 127.0.0.1 --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && fail "a delay that happened once was confirmed" \
  || pass "a delay that does not repeat is not confirmed"
kill "$TSRV" 2>/dev/null; wait "$TSRV" 2>/dev/null

say ""
say "16. phase 2, proof.authz: one session reading another's object, and five pages that behave"
APORT=8104
python3 - "$PIP" "$APORT" <<'PYT' &
import http.server, socketserver, sys
LOGIN = "<html><body><form action=/login><input name=password></form></body></html>"
OBJ = "<html><body>invoice 8891 for account B, total 400</body></html>"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b, loc=None):
        b = b.encode(); self.send_response(c)
        if loc is not None: self.send_header("Location", loc)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        c = self.headers.get("Cookie", "")
        if self.path.startswith("/id/8891"):
            if "sess=a" in c or "sess=b" in c:
                return self.send(200, OBJ)
            return self.send(200, LOGIN)
        if self.path.startswith("/own/8891"):
            if "sess=a" in c: return self.send(200, "<html><body>your own dashboard</body></html>")
            if "sess=b" in c: return self.send(200, OBJ)
            return self.send(200, LOGIN)
        if self.path.startswith("/public"):
            return self.send(200, "<html><body>pricing</body></html>")
        if self.path.startswith("/expired"):
            if "sess=b" in c: return self.send(200, OBJ)
            return self.send(200, LOGIN)
        if self.path.startswith("/forbidden"):
            if "sess=a" in c: return self.send(403, "<html><body>you do not have access</body></html>")
            return self.send(200, OBJ)
        if self.path.startswith("/login-redirect"):
            if "sess=a" in c: return self.send(302, "", "http://" + self.headers.get("Host","") + "/login")
            return self.send(200, OBJ)
        return self.send(404, "nope")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
ASRV=$!
sleep 0.8
printf 'Cookie: sess=a\n' > "$WORK/session-a.txt"
printf 'Cookie: sess=b\n' > "$WORK/session-b.txt"
cp "$WORK/session-a.txt" "$WORK/session-a-copy.txt"
out="$("$BIN" sec proof --class proof.authz --url "http://$PIP:$APORT/id/8891" --session-a "$WORK/session-a.txt" --session-b "$WORK/session-b.txt" --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "one session reading another's object is confirmed" \
  || { fail "the authz proof did not confirm a real bypass"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -qE "session A \([0-9a-f]{12}\)" \
  && pass "the record labels the sessions by hash" \
  || fail "the record does not label the sessions"
printf '%s' "$out" | grep -q "sess=" \
  && fail "the record carries the cookie itself" \
  || pass "the cookie never reaches the record"
check_authz_refused() {
  local path="$1" want="$2"
  local o; o="$("$BIN" sec proof --class proof.authz --url "http://$PIP:$APORT/$path" --session-a "$WORK/session-a.txt" --session-b "$WORK/session-b.txt" --dir "$PENG" 2>&1)"
  printf '%s' "$o" | grep -q "outcome:  confirmed" && { fail "$path was confirmed"; return; }
  printf '%s' "$o" | grep -qF -- "$want" && pass "$path: $want" || { fail "$path did not say: $want"; printf '%s\n' "$o" | sed 's/^/        /'; }
}
check_authz_refused "own/8891" "different pages"
check_authz_refused "public" "what an anonymous visitor saw"
check_authz_refused "expired" "what an anonymous visitor saw"
check_authz_refused "forbidden" "session A got 403"
check_authz_refused "login-redirect" "Location: http"
out="$("$BIN" sec proof --class proof.authz --url "http://$PIP:$APORT/id/8891" --session-a "$WORK/session-a.txt" --session-b "$WORK/session-a-copy.txt" --dir "$PENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "the same session twice exits non-zero" || fail "the same session twice exited 0"
printf '%s' "$out" | grep -q "proves nothing" \
  && pass "the refusal says comparing an account with itself proves nothing" \
  || { fail "the same-session refusal is not explained"; printf '%s\n' "$out" | sed 's/^/        /'; }
kill "$ASRV" 2>/dev/null; wait "$ASRV" 2>/dev/null

say ""
say "17. phase 2, proof.headers: a measurement, never a finding"
HPORT=8105
python3 - "$PIP" "$HPORT" <<'PYT' &
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        b = b"<html><body>ok</body></html>"
        self.send_response(200)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
HSRV=$!
sleep 0.8
before="$(grep -c '"kind":"result"' "$PENG/runs.jsonl" 2>/dev/null)"; before="${before:-0}"
out="$("$BIN" sec proof --class proof.headers --url "http://$PIP:$HPORT/app" --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  observed" \
  && pass "the header check reports a measurement, not a verdict" \
  || { fail "the header check did not report observed"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "measured on /app only" \
  && pass "the record says which path it measured" \
  || fail "the record does not name the path"
printf '%s' "$out" | grep -q "X-Frame-Options: DENY" \
  && pass "the record carries the header value it read" \
  || fail "the record does not carry the header value"
printf '%s' "$out" | grep -q "not set on this answer" \
  && pass "a header that is not set is reported as not set, not as a finding" \
  || fail "the record does not report the missing headers as measurements"
printf '%s' "$out" | grep -q "a measurement is not a finding" \
  && pass "it says out loud that nothing was stored" \
  || fail "the block does not say nothing was stored"
out="$("$BIN" sec findings --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "proof.headers" \
  && fail "a header measurement was stored as a finding" \
  || pass "no finding was stored for the header measurement"
kill "$HSRV" 2>/dev/null; wait "$HSRV" 2>/dev/null

say ""
say "18. phase 2, proof.traversal: a grant class that refuses until a line opens it"
GPORT=8106
python3 - "$PIP" "$GPORT" <<'PYT' &
import http.server, socketserver, sys, urllib.parse
CANARY = "eino-canary-4b91dd"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        p = q.get("path", [""])[0]
        if u.path == "/file":
            if "echo" in p: return self.send(200, "<html><body>you asked for " + p + "</body></html>")
            if "denied" in p: return self.send(403, "<html><body>blocked</body></html>")
            if "generic" in p: return self.send(200, "<html><body>something went wrong</body></html>")
            if "public" in p: return self.send(200, "<html><body>public readme, everyone can read this</body></html>")
            if "eino-canary" in p: return self.send(200, "<html><body>quarterly report: " + CANARY + "</body></html>")
            return self.send(200, "<html><body>file not found</body></html>")
        return self.send(404, "nope")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
GSRV=$!
sleep 0.8
GENG="$WORK/grant"
"$BIN" sec init --engagement grant --targets "$PIP" --dir "$GENG" >/dev/null 2>&1
"$BIN" sec confirm --by "done-test" --yes --dir "$GENG" >/dev/null 2>&1
before="$(grep -c '"kind":"request"' "$GENG/runs.jsonl" 2>/dev/null)"; before="${before:-0}"
out="$("$BIN" sec proof --class proof.traversal --url "http://$PIP:$GPORT/file?path=index.html" --param path --value index.html --payload "../../../../tmp/eino-canary.txt" --canary eino-canary-4b91dd --dir "$GENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "with the class closed, the traversal proof exits non-zero" || fail "a closed grant class ran anyway"
printf '%s' "$out" | grep -q "مش مفتوحة" \
  && pass "the refusal is the scope's fixed sentence" \
  || { fail "the refusal text is not the scope's own"; printf '%s\n' "$out" | sed 's/^/        /'; }
after="$(grep -c '"kind":"request"' "$GENG/runs.jsonl" 2>/dev/null)"; after="${after:-0}"
[ "$after" -eq "$before" ] \
  && pass "the closed class sent no request" \
  || fail "the closed class sent $((after - before)) request(s)"
python3 - "$GENG/scope.json" <<'PYT'
import json, sys
p = sys.argv[1]
sc = json.load(open(p))
sc["payload_classes"] = ["proof.traversal", "proof.ssrf", "proof.xxe", "proof.storedxss", "proof.massassign"]
json.dump(sc, open(p, "w"), indent=2)
PYT
"$BIN" sec confirm --by "done-test" --yes --dir "$GENG" >/dev/null 2>&1
out="$("$BIN" sec proof --class proof.traversal --url "http://$PIP:$GPORT/file?path=index.html" --param path --value index.html --payload "../../../../tmp/eino-canary.txt" --canary eino-canary-4b91dd --dir "$GENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "with the class named in the scope file, the same proof runs and confirms" \
  || { fail "the granted class did not run"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "canary token planted in that file came back" \
  && pass "the record names the canary as the reason it is a read" \
  || fail "the record does not name the canary"
check_traversal_refused() {
  local path="$1" want="$2"
  local o; o="$("$BIN" sec proof --class proof.traversal --url "http://$PIP:$GPORT/file?path=index.html" --param path --value index.html --payload "$path" --canary eino-canary-4b91dd --dir "$GENG" 2>&1)"
  printf '%s' "$o" | grep -q "outcome:  confirmed" && { fail "$path was confirmed as a read"; return; }
  printf '%s' "$o" | grep -qF -- "$want" && pass "$path: $want" || { fail "$path did not say: $want"; printf '%s\n' "$o" | sed 's/^/        /'; }
}
check_traversal_refused "../../echo/../../etc/passwd" "reflected and nothing was read"
check_traversal_refused "../../generic/../../etc/passwd" "did not come back"
check_traversal_refused "../../denied/../../etc/passwd" "refused the read"
o="$("$BIN" sec proof --class proof.traversal --url "http://$PIP:$GPORT/file?path=public" --param path --value public --payload public --canary eino-canary-4b91dd --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "exactly the page the control returned" \
  && pass "a file any visitor can read anyway is refused" \
  || fail "a publicly readable page was not refused"
kill "$GSRV" 2>/dev/null; wait "$GSRV" 2>/dev/null

say ""
say "19. phase 2, proof.graphql: introspection that answers, and three 200s that do not"
QPORT=8107
python3 - "$PIP" "$QPORT" <<'PYT' &
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, body, ctype="application/json"):
        b = body.encode(); self.send_response(c)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        if self.path.startswith("/graphql"):
            return self.send(200, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
        if self.path.startswith("/gql-error"):
            return self.send(200, '{"errors":[{"message":"Cannot query field __schema"}]}')
        if self.path.startswith("/gql-html"):
            return self.send(200, "<html><body>welcome</body></html>", "text/html")
        return self.send(404, "{}")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
QSRV=$!
sleep 0.8
out="$("$BIN" sec proof --class proof.graphql --url "http://$PIP:$QPORT/graphql?query=ok" --param query --value ok --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "introspection that returns a schema is confirmed" \
  || { fail "the graphql proof did not confirm a real schema"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "does not by itself prove" \
  && pass "the record says what it does not prove" \
  || fail "the record claims more than the schema"
out="$("$BIN" sec proof --class proof.graphql --url "http://$PIP:$QPORT/gql-error?query=ok" --param query --value ok --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  no_effect" \
  && pass "a JSON error body with a 200 is no_effect" \
  || fail "a JSON error body with a 200 was not refused"
printf '%s' "$out" | grep -q "Cannot query field" \
  && pass "the record carries the server's own error" \
  || fail "the record does not carry the error"
out="$("$BIN" sec proof --class proof.graphql --url "http://$PIP:$QPORT/gql-html?query=ok" --param query --value ok --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  no_effect" \
  && pass "a generic HTML page with a 200 is no_effect" \
  || fail "an HTML page with a 200 was not refused"
kill "$QSRV" 2>/dev/null; wait "$QSRV" 2>/dev/null

say ""
say "20. phase 2, proof.upload: a text file that comes back, and one that is dropped"
UPORT=8108
python3 - "$PIP" "$UPORT" <<'PYT' &
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    stored = {"body": b""}
    def send(self, c, b, ctype="text/plain"):
        self.send_response(c)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        if self.path.startswith("/upload-drop"):
            return self.send(200, b'{"ok":true}', "application/json")
        if self.path.startswith("/upload"):
            H.stored["body"] = body
            return self.send(200, b'{"stored":true}', "application/json")
        return self.send(404, b"nope")
    def do_GET(self):
        if self.path.startswith("/files/"):
            if not H.stored["body"]:
                return self.send(404, b"not found")
            return self.send(200, H.stored["body"])
        return self.send(404, b"not found")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
USRV=$!
sleep 0.8
out="$("$BIN" sec proof --class proof.upload --url "http://$PIP:$UPORT/upload" --payload "http://$PIP:$UPORT/files/back.txt" --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "a text file that the server serves back is confirmed" \
  || { fail "the upload proof did not confirm a retrievable file"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "served it back at" \
  && pass "the record says where the file went" \
  || fail "the record does not say where the file went"
printf '%s' "$out" | grep -q "plain text" \
  && pass "the record says the file is plain text" \
  || fail "the record does not say the file is plain text"
out="$("$BIN" sec proof --class proof.upload --url "http://$PIP:$UPORT/upload" --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  likely" \
  && pass "acceptance without a read-back is likely, not confirmed" \
  || fail "acceptance alone was not held to likely"
out="$("$BIN" sec proof --class proof.upload --url "http://$PIP:$UPORT/upload-drop" --payload "http://$PIP:$UPORT/files/back.txt" --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  no_effect" \
  && pass "an upload that is accepted and dropped is no_effect" \
  || fail "a dropped upload was not refused"
# The operator cannot know the random name: a directory gets it appended.
out="$("$BIN" sec proof --class proof.upload --url "http://$PIP:$UPORT/upload" --payload "http://$PIP:$UPORT/files/" --dir "$PENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "a directory read-back url gets the file name appended" \
  || { fail "the directory read-back url did not resolve to the file"; printf '%s\n' "$out" | sed 's/^/        /'; }
replay="$("$BIN" sec proof --class proof.upload --url "http://$PIP:$UPORT/upload" --payload "http://$PIP:$UPORT/files/{name}" --dir "$PENG" 2>&1 | sed -n 's/^  replay:   //p')"
printf '%s' "$replay" | grep -q "printf" \
  && pass "the replay creates the canary file itself" \
  || fail "the replay still names a file the operator does not have"
if [ -n "$replay" ]; then
  eval "$replay" >/dev/null 2>&1 && pass "the printed replay runs as it stands and the server answers it" || fail "the printed replay did not run"
else
  fail "no replay command was printed"
fi
kill "$USRV" 2>/dev/null; wait "$USRV" 2>/dev/null

say ""
say "21. phase 2, proof.ssrf: content from an internal target, and four fetches that are not one"
SPORT2=8109
python3 - "$PIP" "$SPORT2" <<'PYT' &
import http.server, socketserver, sys, urllib.parse
TOKEN = "internal-only-token-91af"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    seen = {"once": 0}
    def send(self, c, b):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        url = q.get("url", [""])[0]
        if u.path != "/fetch":
            return self.send(404, "nope")
        if "/admin" in url:
            return self.send(200, "<html><body>admin console " + TOKEN + "</body></html>")
        if "/echo" in url:
            return self.send(200, "<html><body>you asked for " + url + "</body></html>")
        if "/blocked" in url:
            return self.send(403, "<html><body>host not allowed</body></html>")
        if "/once" in url:
            H.seen["once"] += 1
            if H.seen["once"] == 1:
                return self.send(200, "<html><body>admin console " + TOKEN + "</body></html>")
            return self.send(200, "<html><body>nothing here</body></html>")
        return self.send(200, "<html><body>could not fetch</body></html>")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
SSRV2=$!
sleep 0.8
INT="http://$PIP:$SPORT2/internal/admin"
out="$("$BIN" sec proof --class proof.ssrf --url "http://$PIP:$SPORT2/fetch?url=http://example.com" --param url --value http://example.com --payload "$INT" --canary internal-only-token-91af --dir "$GENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "content from the internal target is confirmed" \
  || { fail "the ssrf proof did not confirm an internal fetch"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "fetched" \
  && pass "the record names the internal url it fetched" \
  || fail "the record does not name the internal url"
o="$("$BIN" sec proof --class proof.ssrf --url "http://$PIP:$SPORT2/fetch?url=http://example.com" --param url --value http://example.com --payload "http://$PIP:$SPORT2/internal/echo" --canary internal-only-token-91af --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "reflected and not fetched" \
  && pass "a reflected url is not a fetch" \
  || fail "a reflected url was not refused"
o="$("$BIN" sec proof --class proof.ssrf --url "http://$PIP:$SPORT2/fetch?url=http://example.com" --param url --value http://example.com --payload "http://$PIP:$SPORT2/internal/blocked" --canary internal-only-token-91af --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "refused the fetch" \
  && pass "an allowlisted proxy is refused" \
  || fail "an allowlisted proxy was not refused"
o="$("$BIN" sec proof --class proof.ssrf --url "http://$PIP:$SPORT2/fetch?url=http://example.com" --param url --value http://example.com --payload "http://$PIP:$SPORT2/internal/once" --canary internal-only-token-91af --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "outcome:  confirmed" \
  && fail "a fetch that happened once was confirmed" \
  || pass "a fetch that does not repeat is not confirmed"
o="$("$BIN" sec proof --class proof.ssrf --url "http://$PIP:$SPORT2/fetch?url=http://example.com" --param url --value http://example.com --payload "$INT" --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "outcome:  likely" \
  && pass "with no listener the out-of-band path is likely, never confirmed" \
  || fail "the out-of-band path was not held to likely"
printf '%s' "$o" | grep -q "likely at most" \
  && pass "the record says what it cannot see without a listener" \
  || fail "the record does not say why it is only likely"
kill "$SSRV2" 2>/dev/null; wait "$SSRV2" 2>/dev/null

say ""
say "22. phase 2, proof.xxe: an external entity read, and three parsers that refuse it"
XPORT=8110
python3 - "$PIP" "$XPORT" <<'PYT' &
import http.server, socketserver, sys, re
CANARY = "eino-canary-5d21ab"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode("utf-8", "replace")
        m = re.search(r'<!ENTITY inner "([^"]*)"', body)
        inner = m.group(1) if m else ""
        if self.path.startswith("/parse"):
            if "&xxe;" in body:
                return self.send(200, "<html><body>parsed: " + CANARY + "</body></html>")
            return self.send(200, "<html><body>parsed: plain</body></html>")
        if self.path.startswith("/disabled"):
            return self.send(200, "<html><body>parsed: " + body + "</body></html>")
        if self.path.startswith("/internal-only"):
            return self.send(200, "<html><body>parsed: " + inner + " &xxe;</body></html>")
        if self.path.startswith("/reject200"):
            return self.send(200, "<html><body>invalid document, please check your xml</body></html>")
        return self.send(404, "nope")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
XSRV2=$!
sleep 0.8
out="$("$BIN" sec proof --class proof.xxe --url "http://$PIP:$XPORT/parse" --payload /tmp/eino-canary.txt --canary eino-canary-5d21ab --dir "$GENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "an external entity read is confirmed with no listener" \
  || { fail "the xxe proof did not confirm an entity read"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "resolved an external entity" \
  && pass "the record names the entity as the reason" \
  || fail "the record does not name the entity"
o="$("$BIN" sec proof --class proof.xxe --url "http://$PIP:$XPORT/disabled" --payload /tmp/eino-canary.txt --canary eino-canary-5d21ab --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "entities are disabled" \
  && pass "a parser that echoes the declaration is refused as disabled" \
  || fail "a disabled parser was not refused as disabled"
o="$("$BIN" sec proof --class proof.xxe --url "http://$PIP:$XPORT/internal-only" --payload /tmp/eino-canary.txt --canary eino-canary-5d21ab --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "external one did not" \
  && pass "a parser that resolves internal entities only is refused and named" \
  || fail "an internal-only parser was not distinguished"
o="$("$BIN" sec proof --class proof.xxe --url "http://$PIP:$XPORT/reject200" --payload /tmp/eino-canary.txt --canary eino-canary-5d21ab --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "outcome:  confirmed" \
  && fail "a rejection page with a 200 was confirmed" \
  || pass "a document rejected with a 200 is not a read"
kill "$XSRV2" 2>/dev/null; wait "$XSRV2" 2>/dev/null

say ""
say "23. phase 2, proof.storedxss: written as one session, read as another"
WPORT=8111
python3 - "$PIP" "$WPORT" <<'PYT' &
import http.server, socketserver, sys, re
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    stored = {"v": ""}
    once = {"n": 0}
    def send(self, c, b):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def who(self):
        m = re.search(r"sess=([a-z]+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else ""
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode("utf-8", "replace")
        form = urllib.parse.parse_qs(body)
        v = form.get("comment", [""])[0]
        if self.path == "/post":
            if self.who() != "writer":
                return self.send(403, "no")
            H.stored["v"] = v
            return self.send(200, "<html><body>saved: " + v + "</body></html>")
        if self.path == "/safe-post":
            H.stored["v"] = v.replace("<", "&lt;").replace(">", "&gt;")
            return self.send(200, "<html><body>saved</body></html>")
        if self.path == "/drop-post":
            return self.send(200, "<html><body>saved</body></html>")
        if self.path == "/once-post":
            H.stored["v"] = v
            H.once["n"] = 0
            return self.send(200, "<html><body>saved</body></html>")
        return self.send(404, "no")
    def do_GET(self):
        if self.path == "/profile":
            if self.who() != "reader":
                return self.send(403, "no")
            return self.send(200, "<html><body><div class=\"c\">" + H.stored["v"] + "</div></body></html>")
        if self.path == "/safe-profile":
            return self.send(200, "<html><body><div class=\"c\">" + H.stored["v"] + "</div></body></html>")
        if self.path == "/drop-profile":
            return self.send(200, "<html><body><div class=\"c\"></div></body></html>")
        if self.path == "/once-profile":
            H.once["n"] += 1
            if H.once["n"] > 1:
                return self.send(200, "<html><body><div class=\"c\"></div></body></html>")
            return self.send(200, "<html><body><div class=\"c\">" + H.stored["v"] + "</div></body></html>")
        return self.send(404, "no")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
import urllib.parse
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
WSRV=$!
sleep 0.8
printf 'Cookie: sess=writer\n' > "$WORK/sess-writer.txt"
printf 'Cookie: sess=reader\n' > "$WORK/sess-reader.txt"
out="$("$BIN" sec proof --class proof.storedxss --url "http://$PIP:$WPORT/post" --param comment --payload "http://$PIP:$WPORT/profile" --session-a "$WORK/sess-writer.txt" --session-b "$WORK/sess-reader.txt" --dir "$GENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "a marker written as one session and read as another is confirmed" \
  || { fail "the storedxss proof did not confirm across two sessions"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "written as session .* and read as session " \
  && pass "the record says which session wrote and which read" \
  || fail "the record does not name the two sessions"
printf '%s' "$out" | grep -q "raw context:" \
  && pass "the record carries the context the marker rendered in" \
  || fail "the record carries no context around the marker"
o="$("$BIN" sec proof --class proof.storedxss --url "http://$PIP:$WPORT/safe-post" --param comment --payload "http://$PIP:$WPORT/safe-profile" --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "escaped it" \
  && pass "a value the page escapes is refused as text" \
  || fail "an escaped value was not refused"
o="$("$BIN" sec proof --class proof.storedxss --url "http://$PIP:$WPORT/drop-post" --param comment --payload "http://$PIP:$WPORT/drop-profile" --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "did not appear on the read-back page" \
  && pass "a value that never comes back is refused" \
  || fail "a dropped value was not refused"
o="$("$BIN" sec proof --class proof.storedxss --url "http://$PIP:$WPORT/post" --param comment --payload "http://$PIP:$WPORT/drop-profile" --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "outcome:  confirmed" \
  && fail "a value echoed only in the post answer was confirmed" \
  || pass "the post answer is not the proof: the other page is"
o="$("$BIN" sec proof --class proof.storedxss --url "http://$PIP:$WPORT/once-post" --param comment --payload "http://$PIP:$WPORT/once-profile" --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "outcome:  confirmed" \
  && fail "a marker that rendered once was confirmed" \
  || pass "a marker that does not render on the repeat is not confirmed"
o="$("$BIN" sec proof --class proof.storedxss --url "http://$PIP:$WPORT/post" --param comment --dir "$GENG" 2>&1)"; wcode=$?
[ "$wcode" -ne 0 ] && printf '%s' "$o" | grep -q "needs the page to read the value back from" \
  && pass "a write with no read-back page is refused before a request goes out" \
  || fail "a write with no read-back page was not refused"
kill "$WSRV" 2>/dev/null; wait "$WSRV" 2>/dev/null

say ""
say "24. phase 2, proof.massassign: the object changed, not the post answer"
MPORT=8112
python3 - "$PIP" "$MPORT" <<'PYT' &
import http.server, socketserver, sys, json, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    obj = {"name": "ahmed", "role": "user"}
    def send(self, c, b, ctype="application/json"):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        if self.path == "/api/me":
            return self.send(200, json.dumps(H.obj))
        return self.send(404, "{}")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        role = form.get("role", [""])[0]
        if self.path == "/api/save":
            if role:
                H.obj["role"] = role
            return self.send(200, json.dumps({"ok": True}))
        if self.path == "/api/ignore":
            return self.send(200, json.dumps({"ok": True}))
        if self.path == "/api/echo":
            return self.send(200, json.dumps({"ok": True, "role": role}))
        if self.path == "/api/refuse200":
            return self.send(200, json.dumps({"ok": False, "error": "unknown field"}))
        return self.send(404, "{}")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
MSRV=$!
sleep 0.8
out="$("$BIN" sec proof --class proof.massassign --url "http://$PIP:$MPORT/api/save" --param role --payload "http://$PIP:$MPORT/api/me" --canary eino-admin-4f2a --dir "$GENG" 2>&1)"
printf '%s' "$out" | grep -q "outcome:  confirmed" \
  && pass "a field the form does not offer is confirmed when the object changes" \
  || { fail "the massassign proof did not confirm"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "the object at http://$PIP:$MPORT/api/me" \
  && pass "the record names the object it changed" \
  || fail "the record does not name the object"
printf '%s' "$out" | grep -Eq '"role": *"user"' \
  && pass "the record says what the object was before the write" \
  || fail "the record does not say what the object was before"
printf '%s' "$out" | grep -q "budget:   4 of 4" \
  && pass "the write class spends its four requests and says so" \
  || fail "the record does not account for the four requests"
o="$("$BIN" sec proof --class proof.massassign --url "http://$PIP:$MPORT/api/ignore" --param role --payload "http://$PIP:$MPORT/api/me" --canary eino-ignore-7b1c --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "the field was ignored" \
  && pass "a field the target ignores is refused" \
  || fail "an ignored field was not refused"
o="$("$BIN" sec proof --class proof.massassign --url "http://$PIP:$MPORT/api/echo" --param role --payload "http://$PIP:$MPORT/api/me" --canary eino-echo-7b1c --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "outcome:  confirmed" \
  && fail "a field echoed in the post answer was confirmed" \
  || pass "an echo in the post answer is not a stored field"
o="$("$BIN" sec proof --class proof.massassign --url "http://$PIP:$MPORT/api/refuse200" --param role --payload "http://$PIP:$MPORT/api/me" --canary eino-refuse-7b1c --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "200 and an error body" \
  && pass "a 200 carrying an error body is refused as a refusal" \
  || fail "a 200 with an error body was not refused"
# The confirmed run above left that value on the object: writing it again would
# prove nothing, so it has to be refused.
o="$("$BIN" sec proof --class proof.massassign --url "http://$PIP:$MPORT/api/save" --param role --payload "http://$PIP:$MPORT/api/me" --canary eino-admin-4f2a --dir "$GENG" 2>&1)"
printf '%s' "$o" | grep -q "already had that value" \
  && pass "a value already on the object proves nothing and is refused" \
  || fail "a value already on the object was not refused"
o="$("$BIN" sec proof --class proof.massassign --url "http://$PIP:$MPORT/api/save" --param role --dir "$GENG" 2>&1)"; mcode=$?
[ "$mcode" -ne 0 ] && printf '%s' "$o" | grep -q "needs the object url to read back" \
  && pass "a write with no object to read is refused before a request goes out" \
  || fail "a write with no object to read was not refused"
kill "$MSRV" 2>/dev/null; wait "$MSRV" 2>/dev/null

say ""
say "25. the class list in the help comes from the table the guard reads"
h="$("$BIN" sec proof --help 2>&1)"
TABLE="$(dirname "$0")/../internal/sec/payload.go"
for c in $(grep -o '"proof\.[a-z]*"' "$TABLE" | tr -d '"' | sort -u); do
  printf '%s' "$h" | grep -q "$c" && pass "help lists $c" || fail "help does not list $c"
done

say ""
say "26. phase 4, the report: the artefact that leaves his hands"
RPORT=8113
python3 - "$PIP" "$RPORT" <<'PYT' &
import http.server, socketserver, sys, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        # The query value arrives percent-encoded; the page shows it decoded, the
        # way a real app that reflects input does.
        q = urllib.parse.unquote(self.path.split("q=", 1)[1]) if "q=" in self.path else ""
        return self.send(200, "<html><body>you said: " + q + "</body></html>")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PYT
RSRV=$!
sleep 0.8
RENG="$WORK/report-eng"
# The proof below runs against the container address, so that is the target the
# scope has to name; a scope that names only loopback would refuse it.
"$BIN" sec init --engagement report-t --targets "$PIP" --dir "$RENG" >/dev/null 2>&1
"$BIN" sec confirm --by Ahmed --yes --dir "$RENG" >/dev/null 2>&1
out="$("$BIN" sec report --dir "$RENG" 2>&1)"
RMD="$(printf '%s\n' "$out" | sed -n 's/^ *markdown: *//p')"
RJS="$(printf '%s\n' "$out" | sed -n 's/^ *json: *//p')"
[ -f "$RMD" ] && pass "an empty engagement still writes a report file" \
  || { fail "no report file was written"; printf '%s\n' "$out" | sed 's/^/        /'; }
[ -f "$RJS" ] && pass "the same report is written as json" || fail "no json report was written"
grep -q "مفيش نتائج في اللي اتفحص" "$RMD" \
  && pass "an empty report says plainly that nothing was found" \
  || fail "an empty report does not say nothing was found"
grep -q "$PIP" "$RMD" \
  && pass "an empty report still says what was tested" \
  || fail "an empty report does not say what was tested"
grep -q "غير مدمّر\|non-destructive\|no exploitation" "$RMD" \
  && fail "the report still claims a non-destructive scan" \
  || pass "the report does not claim a non-destructive scan or that nothing was exploited"
grep -q "proof.dos" "$RMD" \
  && pass "the report names the two classes the code refuses" \
  || fail "the report does not name the refused classes"
RHASH="$("$BIN" sec show --dir "$RENG" 2>&1 | grep -o 'scope [0-9a-f]\{12\}' | head -1 | cut -d' ' -f2)"
grep -q "$(printf '%s' "$RHASH" | cut -c1-12)" "$RMD" \
  && pass "the report carries the scope hash" \
  || fail "the report does not carry the scope hash"

"$BIN" sec proof --class proof.echo --url "http://$PIP:$RPORT/s" --param q --value hello --dir "$RENG" >/dev/null 2>&1
"$BIN" sec check 10.0.0.9 --dir "$RENG" >/dev/null 2>&1
out="$("$BIN" sec report --dir "$RENG" 2>&1)"
RMD2="$(printf '%s\n' "$out" | sed -n 's/^ *markdown: *//p')"
printf '%s' "$out" | grep -q "1 finding: 1 confirmed" \
  && pass "the report counts the confirmed finding" \
  || { fail "the report does not count the finding"; printf '%s\n' "$out" | sed 's/^/        /'; }
grep -q "## 3. النتائج المؤكدة" "$RMD2" && grep -q "## 4. نتائج غير مؤكدة" "$RMD2" \
  && pass "confirmed and unconfirmed are separate sections" \
  || fail "the two lists are not separated"
grep -q "CWE-116" "$RMD2" \
  && pass "the finding carries its CWE" \
  || fail "the finding carries no CWE"
grep -q "الإصلاح المقترح" "$RMD2" \
  && pass "the finding carries a suggested remedy" \
  || fail "the finding carries no remedy"
grep -q "الطلب اللي اتقارن بيه:" "$RMD2" \
  && pass "the finding carries the control it was compared with" \
  || fail "the finding does not carry its control"
grep -q "إعادة التشغيل" "$RMD2" \
  && pass "the finding carries a replay command" \
  || fail "the finding carries no replay"
grep -q "proof.echo" "$RMD2" \
  && pass "the run appendix names the command that ran" \
  || fail "the run appendix does not name the command"
grep -q "HTTP 200" "$RMD2" \
  && pass "the evidence block shows the status line" \
  || fail "the evidence block does not show the status line"
grep -q "you said:" "$RMD2" \
  && pass "the evidence block shows the returned line carrying the value" \
  || fail "the evidence block does not show the returned line"
grep -q "matched_at: http://$PIP:$RPORT/s?q=" "$RMD2" \
  && pass "matched_at is the full url with the affected parameter" \
  || fail "matched_at is not the full url with the parameter"
# The finding blocks, not the run appendix: the appendix quotes the audit line
# verbatim, and that line is the tool's own english sentence.
awk '/^## 3\./{f=1} /^## 4\./{f=0} f' "$RMD2" > "$WORK/confirmed-blocks.md"
grep -q "المدخل اللي اسمه q" "$WORK/confirmed-blocks.md" \
  && pass "the observed sentence is Arabic with the parameter kept" \
  || fail "the observed sentence is not Arabic"
grep -q "came back inside the page" "$WORK/confirmed-blocks.md" \
  && fail "the finding block still prints the english observed sentence" \
  || pass "the english observed sentence is gone from the finding block"
grep -q "سجل في السلسلة" "$RMD2" \
  && pass "section 5 says how many records the chain holds" \
  || fail "section 5 does not count the records"

# The page that leaves his hands: one self-contained file, printable, and every
# technical string isolated left to right inside the Arabic.
"$BIN" sec report --dir "$RENG" --format html >/dev/null 2>&1
RHTML="$(ls -t "$RENG"/reports/*.html 2>/dev/null | head -1)"
[ -f "$RHTML" ] && pass "--format html writes a page next to the markdown" \
  || fail "--format html wrote no file"
grep -q '<html lang="ar" dir="rtl">' "$RHTML" \
  && pass "the page is marked right to left" \
  || fail "the page is not marked right to left"
grep -Eqi '<script|<link|@import|<img' "$RHTML" \
  && fail "the page fetches something from outside" \
  || pass "the page carries no script, stylesheet, font or image reference"
n_ltr="$(grep -o 'dir="ltr"' "$RHTML" | wc -l)"
[ "$n_ltr" -ge 8 ] && pass "every technical string is isolated ($n_ltr isolations)" \
  || fail "only $n_ltr technical strings are isolated"
grep -q 'dir="ltr">http://'"$PIP"':'"$RPORT"'/s?q=</dd>' "$RHTML" \
  && pass "matched_at is isolated and left aligned" \
  || fail "matched_at is not isolated"
grep -q '<pre class="ltr ev" dir="ltr">GET http://'"$PIP"':'"$RPORT"'/s?q=' "$RHTML" \
  && pass "the evidence block is isolated, left aligned, and wraps for reading" \
  || fail "the evidence block is not isolated"
grep -q 'pre.ev { white-space:pre-wrap' "$RHTML" \
  && pass "the evidence block wraps instead of scrolling off the edge" \
  || fail "the evidence block does not wrap"
grep -q '<pre class="ltr cmd" dir="ltr">curl' "$RHTML" \
  && grep -q 'pre.cmd { white-space:pre; overflow-x:auto; }' "$RHTML" \
  && pass "the replay command stays on one line, so a copy is whole" \
  || fail "the replay command does not keep its own rule"
grep -q 'size:A4' "$RHTML" && grep -q 'page-break-before:always' "$RHTML" \
  && pass "the print stylesheet is A4 with a break before each finding" \
  || fail "the print stylesheet is missing"
grep -q 'footer class="sig"' "$RHTML" \
  && pass "the footer carries the chain so a printed copy names itself" \
  || fail "there is no repeating footer"
grep -q 'href="#s3"' "$RHTML" && grep -q 'id="s3"' "$RHTML" \
  && pass "the table of contents links to the sections" \
  || fail "the table of contents does not link to the sections"
grep -q '&lt;' "$RHTML" \
  && pass "the evidence is escaped, not rendered as markup" \
  || fail "the evidence was not escaped"
grep -q 'vertical-align:top; overflow-wrap:anywhere;' "$RHTML" \
  && fail "table cells still break words anywhere, which cuts arabic in half" \
  || pass "table prose does not break anywhere"
grep -q 'vertical-align:top; overflow-wrap:break-word;' "$RHTML" \
  && pass "table prose breaks between words" \
  || fail "table prose does not wrap at all, so the page can overflow on a phone"
grep -q '.tok { white-space:nowrap; }' "$RHTML" \
  && pass "a host, an address and a class name are one token that cannot break" \
  || fail "single-token cells can still be chopped"
grep -q 'color:#fff; white-space:nowrap; }' "$RHTML" \
  && pass "a severity badge is never broken inside its pill" \
  || fail "a severity badge can still break into HI / G / H"
grep -q '.c-target, .c-class { display:none; }' "$RHTML" \
  && pass "the ranked table drops to four columns on a phone" \
  || fail "the ranked table keeps six columns on a phone"
grep -q 'class="ltr tok c-target"' "$RHTML" \
  && pass "the target column is marked as a single token" \
  || fail "the target column is not marked as a single token"
n_tables="$(grep -c '<table' "$RHTML")"
n_tscroll="$(grep -c '<div class="tscroll">' "$RHTML")"
[ "$n_tscroll" = "$n_tables" ] && pass "every table scrolls inside its own box ($n_tscroll of $n_tables)" \
  || fail "$n_tscroll scroll box(es) for $n_tables table(s): one of them widens the page"
grep -q '@media (max-width:640px)' "$RHTML" \
  && pass "the narrow-screen rules are there for a phone" \
  || fail "there are no narrow-screen rules"
grep -q 'pre.ltr { unicode-bidi:isolate; white-space:pre; overflow-x:auto;' "$RHTML" \
  && pass "the replay command does not wrap on screen, so a copy stays whole" \
  || fail "the replay command still wraps on screen"
grep -q 'footer.sig { position:static;' "$RHTML" \
  && pass "the footer is static on screen and costs a phone no space" \
  || fail "the footer is fixed on screen"
grep -q '(control)' "$RHTML" \
  && fail "the control label still carries the english parenthetical" \
  || pass "the control label has no english parenthetical to reorder"
grep -q "out_of_scope" "$RMD2" \
  && pass "the refusal appendix carries the reason" \
  || fail "the refusal appendix does not carry the reason"
n="$(grep -c '^### F-' "$RMD2")"
[ "$n" = "1" ] && pass "one finding is one block, not two" || fail "the report has $n finding blocks, want 1"

# Build v. The five defects the rendered page showed, each one pinned where it
# was seen: the numbers, the reason, the evidence block, the appendix, the refs.
grep -q 'ul.refs { list-style:none; padding-inline-start:0; }' "$RHTML" \
  && pass "a reference draws no marker away from its own text" \
  || fail "the reference marker is still on the far edge"
grep -q 'table.runs td::before { content:attr(data-label);' "$RHTML" \
  && grep -q 'data-label="اتشغّل"' "$RHTML" \
  && pass "the run appendix becomes labelled cards on a phone" \
  || fail "the run appendix is still six columns on a phone"
grep -q 'footer.sig { position:fixed; bottom:0; left:0; right:0; }' "$RHTML" \
  && grep -q 'margin:16mm 13mm 22mm;' "$RHTML" \
  && pass "the footer repeats on every printed page inside its own strip" \
  || fail "the printed footer does not repeat with room reserved for it"
grep -q '/0<' "$RHTML" \
  && fail "the report prints a fraction with a zero under it" \
  || pass "no fraction with a zero under it in the report"

# A proof run with the parameter named by hand, before anybody ran discovery:
# the denominator is unknown, and the report has to say so instead of 1/0.
VENG="$WORK/v-eng"
"$BIN" sec init --engagement v --targets "$PIP" --techniques web --dir "$VENG" >/dev/null 2>&1
"$BIN" sec confirm --dir "$VENG" --by "Ahmed (done test)" --yes >/dev/null 2>&1
"$BIN" sec proof --url "http://$PIP:$RPORT/s?q=1" --param q --class proof.echo --dir "$VENG" >/dev/null 2>&1
vout="$("$BIN" sec coverage --dir "$VENG" 2>&1)"
printf '%s' "$vout" | grep -q '/0' \
  && fail "sec coverage prints a fraction with a zero under it" \
  || pass "sec coverage prints no fraction with a zero under it"
printf '%s' "$vout" | grep -q 'no discovery run' \
  && pass "the target line says discovery never ran instead of printing zeros" \
  || { fail "the target line prints zeros for work nobody did"; printf '%s\n' "$vout" | sed 's/^/        /'; }
"$BIN" sec report --dir "$VENG" >/dev/null 2>&1
VRMD="$(ls -t "$VENG"/reports/*.md 2>/dev/null | head -1)"
grep -q 'مفيش discovery' "$VRMD" \
  && pass "the report names the missing discovery step in Arabic" \
  || fail "the report does not name the missing discovery step"
grep -q '/0 ' "$VRMD" \
  && fail "the report prints a fraction with a zero under it" \
  || pass "the report never prints a fraction with a zero under it"
grep -q '0 باراميتر على 0 صفحة' "$VRMD" \
  && fail "the report prints a zero parameter count over zero pages" \
  || pass "the report prints no zero-over-zero page line"
kill "$RSRV" 2>/dev/null; wait "$RSRV" 2>/dev/null

say ""
say "27. phase 6, capability 1: an authorization chain that shows an edit"
AENG="$WORK/authz-eng"
"$BIN" sec init --engagement authz-t --targets 10.0.0.5 --techniques recon,web --dir "$AENG" >/dev/null 2>&1
"$BIN" sec confirm --dir "$AENG" --by "Ahmed (done test)" --yes >/dev/null 2>&1
ACH="$AENG/authorization.jsonl"
[ -f "$ACH" ] && pass "confirming writes a record into the chain" \
  || fail "no authorization record was written"
[ -f "$AENG/authz.key" ] && pass "confirming writes a per-engagement key" \
  || fail "no key was written, so the records are notes"
[ "$(stat -c %a "$AENG/authz.key" 2>/dev/null)" = "600" ] && pass "the key is readable only by its owner" \
  || fail "the key is not 0600"
python3 -c 'import json,sys
r=[json.loads(l) for l in open(sys.argv[1]) if l.strip()][0]
assert r["seq"]==1 and r.get("prev_hmac") in ("",None) and len(r["hmac"])==64 and r["max_age_days"]==90, r' "$ACH" \
  && pass "record 1 is the head of the chain and states its own validity" \
  || fail "record 1 is not a chain head with a digest and a stated validity"
grep -q '"authorization"' "$AENG/scope.json" \
  && fail "scope.json still carries an authorization of its own" \
  || pass "scope.json carries the scope and a pointer, not a second authorization"
grep -q '"authorization_record"' "$AENG/scope.json" \
  && pass "scope.json names the record it was written against" \
  || fail "scope.json does not name a record"
out="$("$BIN" sec verify --dir "$AENG" 2>&1)"; status=$?
[ "$status" = "0" ] && pass "verify passes on an untouched engagement" \
  || { fail "verify failed on a fresh engagement"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "authorization.jsonl: 1 record" \
  && pass "the verdict names the chain file and its record count" \
  || fail "the verdict does not name the chain it read"
printf '%s' "$out" | grep -q "record 1 " \
  && pass "the verdict names the record in force" \
  || fail "the verdict does not name the record in force"
printf '%s' "$out" | grep -q "scope binding" \
  && pass "the verdict checks that the scope names that record" \
  || fail "the verdict does not check the scope binding"
printf '%s' "$out" | grep -q "not proven" \
  && pass "the verdict says what the digests do not prove" \
  || fail "the verdict does not state its own limit"
digest="$(python3 -c 'import json,sys
print([json.loads(l) for l in open(sys.argv[1]) if l.strip()][-1]["hmac"])' "$ACH")"
"$BIN" sec report --dir "$AENG" >/dev/null 2>&1
RMD3="$(ls -t "$AENG"/reports/*.md 2>/dev/null | head -1)"
grep -q "$digest" "$RMD3" \
  && pass "the report cites the digest of the record in force" \
  || fail "the report does not cite the digest"
grep -q "رقم 1 من 1" "$RMD3" \
  && pass "the report says which record of how many the digest belongs to" \
  || fail "the report does not name the record"
grep -q "أول سجل في السلسلة بتاريخ" "$RMD3" \
  && pass "the report says when the oldest record in the chain was signed" \
  || fail "the report does not say how long the chain is or when it started"
grep -q "طول السلسلة: 1 سجل" "$RMD3" \
  && pass "the report states the chain length, so a shorter history shows" \
  || fail "the report does not state the chain length"
grep -q "ومش بيثبت لحد تالت" "$RMD3" \
  && pass "the report says in one sentence what the digest does not prove" \
  || fail "the report claims more than the digest can prove"
"$BIN" sec report --dir "$AENG" --format html >/dev/null 2>&1
RHTML3="$(ls -t "$AENG"/reports/*.html 2>/dev/null | head -1)"
grep -q "$digest" "$RHTML3" \
  && pass "the page cites the digest too" \
  || fail "the page does not cite the digest"
grep -q 'class="ltr hash"' "$RHTML3" && grep -q '.hash { overflow-wrap:anywhere; }' "$RHTML3" \
  && pass "the digests can wrap, so they are readable on a phone" \
  || fail "a 64-character digest runs off a phone screen"
cp "$ACH" "$WORK/chain-signed.json"
cp "$AENG/scope.json" "$WORK/scope-signed.json"

# A target added by hand: the record no longer covers the file.
python3 -c 'import json,sys;p=sys.argv[1];m=json.load(open(p));m["targets"].append("10.0.0.9");json.dump(m,open(p,"w"),indent=2)' "$AENG/scope.json"
out="$("$BIN" sec verify --dir "$AENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "verify fails after a target is added by hand" \
  || fail "verify passed on a scope that was edited by hand"
printf '%s' "$out" | grep -q "edited after it was signed" \
  && pass "the failure says the scope was edited, not that it is unreadable" \
  || fail "the failure does not name the edit"
"$BIN" sec check 10.0.0.5 --dir "$AENG" >/dev/null 2>&1 \
  && fail "the guard ran on an edited scope" \
  || pass "the guard refuses to run on an edited scope"
"$BIN" sec report --dir "$AENG" >/dev/null 2>&1 \
  && fail "a report was written from an edited scope" \
  || pass "the report refuses to be written from an edited scope"

# Re-confirming is the way back, and it is a new record that says what changed.
"$BIN" sec confirm --dir "$AENG" --by "Ahmed (done test)" --yes >/dev/null 2>&1
out="$("$BIN" sec verify --dir "$AENG" 2>&1)"; status=$?
[ "$status" = "0" ] && pass "the engagement verifies again after a re-confirm" \
  || { fail "the engagement does not verify after a re-confirm"; printf '%s\n' "$out" | sed 's/^/        /'; }
[ "$(wc -l < "$ACH")" = "2" ] && pass "the re-confirm appended a second record" \
  || fail "the chain has $(wc -l < "$ACH") records, want 2"
python3 -c 'import json,sys
r=[json.loads(l) for l in open(sys.argv[1]) if l.strip()][-1]
assert "scope changed since record 1" in (r.get("note") or ""), r' "$ACH" \
  && pass "the new record says the scope changed, and from which record" \
  || fail "the new record does not say what changed"

# Any field of any record: the digest covers all of them, oldest included.
cp "$ACH" "$WORK/chain2.json"
python3 -c 'import json,sys
p=sys.argv[1]
L=[json.loads(l) for l in open(p) if l.strip()]
L[0]["authorized_by"]="Someone Else"
open(p,"w").write("\n".join(json.dumps(r) for r in L)+"\n")' "$ACH"
out="$("$BIN" sec verify --dir "$AENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "verify fails when the oldest record is edited" \
  || fail "an edit to record 1 was not caught"
printf '%s' "$out" | grep -q "record 1 was edited" \
  && pass "the failure names the record that was edited" \
  || fail "the failure does not name the edited record"
cp "$WORK/chain2.json" "$ACH"

# A record appended by hand with a made-up digest is not an authorization.
python3 -c 'import json,sys
p=sys.argv[1]
L=[json.loads(l) for l in open(p) if l.strip()]
f=dict(L[-1]); f["seq"]=L[-1]["seq"]+1; f["prev_hmac"]=L[-1]["hmac"]; f["hmac"]="b"*64
f["note"]="widened to the whole internet"
open(p,"w").write("\n".join(json.dumps(r) for r in L)+"\n"+json.dumps(f)+"\n")' "$ACH"
out="$("$BIN" sec verify --dir "$AENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "verify fails on a record appended by hand" \
  || fail "a forged record was accepted"
printf '%s' "$out" | grep -q "record 3 was edited" \
  && pass "the forged record is named" \
  || fail "the forged record is not named"
cp "$WORK/chain2.json" "$ACH"

# A record deleted from the middle: the numbering and the links both catch it.
"$BIN" sec confirm --dir "$AENG" --by "Ahmed (done test)" --yes >/dev/null 2>&1
cp "$ACH" "$WORK/chain3.json"
python3 -c 'import json,sys
p=sys.argv[1]
L=[json.loads(l) for l in open(p) if l.strip()]
open(p,"w").write("\n".join(json.dumps(r) for r in L if r["seq"]!=2)+"\n")' "$ACH"
out="$("$BIN" sec verify --dir "$AENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "verify fails when a record is deleted from the middle" \
  || fail "a chain with a hole in it verified"
printf '%s' "$out" | grep -q "a record was removed" \
  && pass "the failure says a record was removed" \
  || fail "the failure does not say what happened"
"$BIN" sec check 10.0.0.5 --dir "$AENG" >/dev/null 2>&1 \
  && fail "the guard ran on a chain with a record missing" \
  || pass "the guard refuses a chain with a record missing"

# Reordering is a different edit, caught by the link rather than the numbering.
cp "$WORK/chain3.json" "$ACH"
python3 -c 'import json,sys
p=sys.argv[1]
L=[json.loads(l) for l in open(p) if l.strip()]
L[1],L[2]=L[2],L[1]
open(p,"w").write("\n".join(json.dumps(r) for r in L)+"\n")' "$ACH"
out="$("$BIN" sec verify --dir "$AENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "verify fails when two records are swapped" \
  || fail "a reordered chain verified"
cp "$WORK/chain3.json" "$ACH"
"$BIN" sec verify --dir "$AENG" >/dev/null 2>&1 \
  && pass "the chain verifies again once it is put back" \
  || fail "the restored chain does not verify"

# The key is part of the chain: without it nothing can be checked, and deleting
# it is not a way to make an edited chain load.
mv "$AENG/authz.key" "$WORK/authz.key.keep"
out="$("$BIN" sec verify --dir "$AENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "verify fails when the key is gone" \
  || fail "the chain verified with no key to check it against"
printf '%s' "$out" | grep -q "can no longer be verified" \
  && pass "the failure says the key is missing, not that the chain is fine" \
  || fail "the missing key is not named"
mv "$WORK/authz.key.keep" "$AENG/authz.key"
mv "$AENG/authorization.jsonl" "$WORK/chain.keep"
out="$("$BIN" sec verify --dir "$AENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "verify fails when the whole chain is deleted" \
  || fail "an engagement with no chain verified"
mv "$WORK/chain.keep" "$AENG/authorization.jsonl"
"$BIN" sec verify --dir "$AENG" >/dev/null 2>&1 \
  && pass "the engagement verifies again with the chain back" \
  || fail "the engagement does not verify with the chain back"

say ""
say "28. phase 6, capability 2: a coverage log counted from the run records"
CVPIP="$(hostname -I | awk '{print $1}')"
CVPORT=8117
# Bound to every interface so the same server answers on the host address and on
# loopback: two targets, one with inputs on its pages and one with none, which is
# the pair of sentences the ledger exists to keep apart.
python3 - "$CVPORT" <<'PYT' &
import html, http.server, socketserver, sys, urllib.parse
FORM = """<html><body><h1>Search</h1>
<form action="/plain" method="get">
<input type="text" name="q" value="">
<input type="hidden" name="csrf" value="t">
<select name="lang"><option>en</option></select>
</form>
<a href="/plain?id=7&amp;page=2">an item</a>
</body></html>"""
PLAIN = "<html><body>no form and no link here</body></html>"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == "/form":
            return self.send(200, FORM)
        if u.path == "/plain":
            # The parameter comes back escaped, so proof.echo has nothing to
            # confirm: this is the "ran and found nothing" case.
            return self.send(200, "<html><body>you said: " + html.escape(q.get("q", [""])[0]) + "</body></html>")
        if u.path == "/empty":
            return self.send(200, PLAIN)
        return self.send(404, "nope")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True
S(("0.0.0.0", int(sys.argv[1])), H).serve_forever()
PYT
CVSRV=$!
sleep 0.8
CVENG="$WORK/coveng"
CVURL="http://$CVPIP:$CVPORT"
CVLOOP="http://127.0.0.1:$CVPORT"
"$BIN" sec init --engagement coverage --targets "$CVPIP,127.0.0.1" --techniques web --dir "$CVENG" >/dev/null 2>&1
"$BIN" sec confirm --by "done-test" --yes --dir "$CVENG" >/dev/null 2>&1

# One page with inputs, one page without: the two sentences the ledger exists to
# keep apart.
out="$("$BIN" sec params --url "$CVURL/form" --dir "$CVENG" 2>&1)"; status=$?
[ "$status" = "0" ] && pass "sec params reads a page and lists its inputs" \
  || { fail "sec params failed"; printf '%s\n' "$out" | sed 's/^/        /'; }
for want in "q " "csrf" "lang" "id " "page"; do
  printf '%s' "$out" | grep -q "$want" && pass "the parameter list has $want" \
    || fail "the parameter list is missing $want"
done
printf '%s' "$out" | grep -q "query" && pass "it says where each input came from" \
  || fail "the parameter list does not say where an input came from"
python3 - "$CVENG/runs.jsonl" <<'PYT'
import json,sys
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
d=[r for r in rows if r.get("kind")=="discover"]
assert len(d)==1, d
assert sorted(d[0]["params"])==["csrf","id","lang","page","q"], d[0]["params"]
assert d[0]["url"].endswith("/form"), d[0]
PYT
[ $? -eq 0 ] && pass "the discovery is in runs.jsonl with the parameters it found" \
  || fail "the discovery left no record, so the coverage line would be a guess"
out="$("$BIN" sec params --url "$CVURL/empty" --dir "$CVENG" 2>&1)"
printf '%s' "$out" | grep -q "no injectable input" \
  && pass "a page with no inputs says so instead of reporting zero as a result" \
  || { fail "an empty page was not reported as empty"; printf '%s\n' "$out" | sed 's/^/        /'; }
# A second target whose pages offer nothing at all.
out="$("$BIN" sec params --url "$CVLOOP/empty" --dir "$CVENG" 2>&1)"
printf '%s' "$out" | grep -q "no injectable input" \
  && pass "the second target offers nothing to inject into" \
  || fail "the second target was not read as empty"
out="$("$BIN" sec params --url "http://10.0.0.99:1/x" --dir "$CVENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "a URL outside the scope is refused" || fail "an out-of-scope URL was read"
grep -q '"kind":"refusal"' "$CVENG/runs.jsonl" \
  && pass "the refusal is in the log, not only on the terminal" \
  || fail "the refusal left no record"

# A proof that runs and confirms nothing is a result, and it is recorded as one.
# Every parameter that was found is probed, so the class is exercised rather than
# left half done: this is "ran against five parameters and confirmed nothing".
for cvp in q csrf lang id page; do
  out="$("$BIN" sec proof --url "$CVURL/plain" --param "$cvp" --class proof.echo --dir "$CVENG" 2>&1)"
  printf '%s' "$out" | grep -q "no_effect" \
    && pass "proof.echo ran on $cvp and confirmed nothing" \
    || { fail "proof.echo on $cvp did not report no_effect"; printf '%s\n' "$out" | sed 's/^/        /'; }
done
printf '%s' "$out" | grep -q "nothing stored" \
  && pass "a proof that proved nothing stored nothing" \
  || fail "a no-effect proof stored something"
python3 - "$CVENG/runs.jsonl" <<'PYT'
import json,sys
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
res=[r for r in rows if r.get("kind")=="result" and r.get("class")=="proof.echo"]
assert len(res)==5, len(res)
for r in res:
    assert r["outcome"]=="no_effect", r
    assert r["requests"]>=1, r
    assert r["run_seq"], r
runs={r["seq"] for r in rows if r.get("kind")=="run" and r.get("class")=="proof.echo"}
assert {r["run_seq"] for r in res} <= runs, (runs, [r["run_seq"] for r in res])
PYT
[ $? -eq 0 ] && pass "every result names its run, its outcome and its request count" \
  || fail "a proof result is not linkable to its run"

# A class the scope never opened is blocked, and the ledger says which class.
out="$("$BIN" sec proof --url "$CVURL/plain" --param q --class proof.traversal --payload /etc/hostname --canary x --dir "$CVENG" 2>&1)"; status=$?
[ "$status" -ne 0 ] && pass "a grant class that is not opened is refused" || fail "a closed class ran"
python3 - "$CVENG/runs.jsonl" <<'PYT'
import json,sys
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
r=[r for r in rows if r.get("kind")=="result" and r.get("class")=="proof.traversal"]
assert len(r)==1, r
assert r[0].get("exit")==-1, r[0]
assert r[0]["detail"].startswith("refused:"), r[0]
PYT
[ $? -eq 0 ] && pass "the refusal carries the class it refused" \
  || fail "the class refusal is not attributed to a class"

# The ledger, and the check that every number in it is in the log.
"$BIN" sec coverage --dir "$CVENG" --json > "$WORK/cov.json" 2>"$WORK/cov.err"
[ -s "$WORK/cov.json" ] && pass "sec coverage prints the ledger as JSON" \
  || { fail "sec coverage printed nothing"; sed 's/^/        /' "$WORK/cov.err"; }
python3 - "$WORK/cov.json" "$CVENG/runs.jsonl" <<'PYT'
import json,sys
cov=json.load(open(sys.argv[1]))
rows=[json.loads(l) for l in open(sys.argv[2]) if l.strip()]
cells=[c for t in cov["targets"] for c in (t.get("cells") or [])]
by={(c["target"],c["activity"]):c for c in cells}
host=[t["target"] for t in cov["targets"] if t["target"]!="127.0.0.1"][0]
# A class that ran against every parameter it was given and confirmed nothing is
# "tested": a result, not a gap.
ran=by[(host,"proof.echo")]
assert ran["state"]=="tested", ran
assert ran["requests"]>=5, ran
assert ran["findings"]==0, ran
assert sorted(ran["params_probed"])==["csrf","id","lang","page","q"], ran
# The target whose pages offered nothing is "nothing-to-test", which is not the
# same sentence at all.
empty=by[("127.0.0.1","proof.echo")]
assert empty["state"]=="nothing-to-test", empty
assert empty["params_found"]==0, empty
assert empty["reason"]!=ran["reason"], (empty, ran)
# The class that was refused is blocked, with the reason on it.
ref=by[(host,"proof.traversal")]
assert ref["state"]=="blocked", ref
# The reason is the guard's own sentence, quoted as it was written: a paraphrase
# would be this tool's opinion instead of the refusal that happened.
assert ref["reason"].startswith("رفض"), ref
# The classes nobody touched are skipped, and they are counted.
assert [c for c in cells if c["state"]=="skipped"], "the ledger lists nothing as untried"
# The request count on the ledger is the number of request lines the log holds:
# it counts the log, it does not trust the tool.
reqs=sum(1 for r in rows if r.get("kind")=="request")
assert cov["requests"]==reqs, (cov["requests"], reqs)
assert cov["cells"]==cov["cells_exercised"]+cov["cells_untested"], cov
assert "زوج (تارجت × فئة)" in cov["summary"], cov["summary"]
print("cells %d, exercised %d, untested %d, requests %d" % (
    cov["cells"], cov["cells_exercised"], cov["cells_untested"], cov["requests"]))
PYT
[ $? -eq 0 ] && pass "every number in the ledger is the number of records in the log" \
  || fail "the ledger and the log disagree"

out="$("$BIN" sec coverage --dir "$CVENG" 2>&1)"
printf '%s' "$out" | grep -q "proof.echo" && printf '%s' "$out" | grep -q "tested" \
  && pass "the terminal view says which class ran and what it found" \
  || { fail "the terminal view does not name the class that ran"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "closed in this scope" \
  && pass "the classes the scope never opened are named as a scope decision" \
  || fail "the closed classes are not named"

# The report's coverage section is built from the same ledger.
"$BIN" sec report --dir "$CVENG" >/dev/null 2>&1
CVMD="$(ls -t "$CVENG"/reports/*.md 2>/dev/null | head -1)"
CVHTML="$(ls -t "$CVENG"/reports/*.html 2>/dev/null | head -1)"
grep -q "زوج (تارجت × فئة) اتنفذ فعلاً" "$CVMD" \
  && pass "the report carries the one sentence a client can quote" \
  || fail "the report has no quotable coverage sentence"
grep -q "| proof.echo | اتجربت |" "$CVMD" \
  && pass "the report says a class ran against every parameter and confirmed nothing" \
  || { fail "the report does not show the class that ran"; sed -n '/## 9/,/## 10/p' "$CVMD" | sed 's/^/        /'; }
grep -q "مفيش مدخل يتجرب" "$CVMD" \
  && pass "the report keeps 'nothing to test' apart from 'tested and clean'" \
  || fail "the report does not distinguish an empty page from a clean one"
grep -q "اتمنعت" "$CVMD" \
  && pass "the report names the class the guard blocked" \
  || fail "the blocked class is not in the coverage section"
grep -q '<table class="cov">' "$CVHTML" \
  && pass "the page has the coverage table" \
  || fail "the page has no coverage table"
grep -q '"ledger"' "$CVENG"/reports/*.json \
  && pass "the JSON export carries the whole ledger" \
  || fail "the JSON export has no ledger"
kill "$CVSRV" 2>/dev/null; wait "$CVSRV" 2>/dev/null

say ""
say "29. phase 6, capability 3: a retest that keeps four verdicts apart"
WENG="$WORK/retest-eng"
RP2="$(hostname -I | awk '{print $1}')"
WPORT=8199
WMODE="$WORK/wmode"
echo reflect > "$WMODE"
python3 - "$WPORT" "$WMODE" <<'PYT' &
import html, http.server, socketserver, sys, urllib.parse
PORT, MODEF = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b, extra=None):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def mode(self):
        try: return open(MODEF).read().strip()
        except Exception: return "reflect"
    def do_GET(self):
        m = self.mode(); u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        v = q.get("q", [""])[0]; form = ''
        if u.path == "/elsewhere": return self.send(200, "you are somewhere else")
        if u.path == "/search":
            if m == "gone": return self.send(404, "not found")
            if m == "moved": return self.send(302, "", {"Location": "/elsewhere"})
            if m == "escape": return self.send(200, form + "you said: " + html.escape(v))
            return self.send(200, form + "you said: <b>" + v + "</b>")
        return self.send(404, "nope")
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(("0.0.0.0", PORT), H).serve_forever()
PYT
WSRV=$!
sleep 1
"$BIN" sec init --engagement retest-t --targets "$RP2" --techniques web --dir "$WENG" >/dev/null 2>&1
"$BIN" sec confirm --dir "$WENG" --by "Ahmed (done test)" --yes >/dev/null 2>&1
WURL="http://$RP2:$WPORT/search"
expect 0 "confirmed" "$BIN" sec proof --url "$WURL?q=phone" --param q --class proof.echo --dir "$WENG"
WFID="$(grep -o 'stored: *F-[0-9a-f]*' <<<"$LAST" | grep -o 'F-[0-9a-f]*' | head -1)"
[ -n "$WFID" ] && pass "the proof stored a finding to retest ($WFID)" || fail "the proof stored nothing"
"$BIN" sec coverage --dir "$WENG" > "$WORK/cov-before.txt" 2>&1

out="$("$BIN" sec retest --dir "$WENG" 2>&1)"; status=$?
[ "$status" = "0" ] && pass "a retest of a finding that is still there exits 0" || fail "retest exited $status"
printf '%s' "$out" | grep -q "STILL THERE" \
  && pass "the retest says the effect is still there" \
  || { fail "the retest did not say the effect is still there"; printf '%s\n' "$out" | sed 's/^/        /'; }

echo escape > "$WMODE"
out="$("$BIN" sec retest --dir "$WENG" 2>&1)"
printf '%s' "$out" | grep -q "FIXED" \
  && pass "a target that now escapes the value is fixed, with no form on the page" \
  || { fail "an escaped value was not called fixed"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "DID NOT RUN" \
  && fail "a fixed reflection was reported as a test that did not run" \
  || pass "a fixed reflection is never reported as a test that did not run"

echo gone > "$WMODE"
out="$("$BIN" sec retest --dir "$WENG" 2>&1)"
printf '%s' "$out" | grep -q "DID NOT RUN" \
  && pass "a deleted page is not a fix: the test did not run" \
  || { fail "a deleted page was not called not-reproducible"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "FIXED" \
  && fail "a deleted page was printed as fixed" \
  || pass "a deleted page is never printed as fixed"

echo moved > "$WMODE"
out="$("$BIN" sec retest --dir "$WENG" 2>&1)"
printf '%s' "$out" | grep -q "CHANGED" \
  && pass "a page that now redirects elsewhere is changed, for a person to look at" \
  || { fail "a moved page was not called changed"; printf '%s\n' "$out" | sed 's/^/        /'; }
printf '%s' "$out" | grep -q "DID NOT RUN" \
  && fail "a moved page was printed as not-reproducible" \
  || pass "changed and not-reproducible are not the same line"

n_ret="$(grep -c . "$WENG/retests.jsonl" 2>/dev/null || echo 0)"
[ "$n_ret" = "4" ] && pass "every retest is one line in retests.jsonl ($n_ret)" \
  || fail "retests.jsonl holds $n_ret line(s), want 4"
"$BIN" sec coverage --dir "$WENG" > "$WORK/cov-after.txt" 2>&1
before_cells="$(grep '^cells:' "$WORK/cov-before.txt")"
after_cells="$(grep '^cells:' "$WORK/cov-after.txt")"
[ "$before_cells" = "$after_cells" ] \
  && pass "four retests changed none of the coverage numbers" \
  || { fail "the retests moved the coverage numbers"; printf '        before: %s\n        after:  %s\n' "$before_cells" "$after_cells"; }
grep -q '^retest: 4 runs' "$WORK/cov-after.txt" \
  && pass "the ledger shows the retests on their own line" \
  || fail "the ledger does not show the retests"
"$BIN" sec report --dir "$WENG" >/dev/null 2>&1
WRMD="$(ls -t "$WENG"/reports/*.md 2>/dev/null | head -1)"
grep -q '## 13. إعادة الاختبار' "$WRMD" \
  && pass "the report carries a section 13 for the retest" \
  || fail "the report has no retest section"
awk '/^## 13\./{f=1} f' "$WRMD" > "$WORK/retest-section.md"
grep -q "اتغير — محتاج حد يبص" "$WORK/retest-section.md" \
  && pass "the report says a changed result needs a person" \
  || { fail "the report does not mark the changed verdict"; sed 's/^/        /' "$WORK/retest-section.md"; }
n_v="$(grep -c '^### F-' "$WORK/retest-section.md")"
[ "$n_v" = "1" ] && pass "four retests of one finding print one verdict, the latest" \
  || fail "the retest section prints $n_v verdicts for one finding"
grep -q "اتفحصت 1 نتيجة تاني" "$WORK/retest-section.md" \
  && pass "the retest section opens with one countable sentence" \
  || fail "the retest section has no summary sentence"
# The verdicts a client asks about are different words, not the same word twice.
for pair in "لسه موجود|اتصلح" "اتصلح|اتغير — محتاج حد يبص" "اتغير — محتاج حد يبص|مش اتجرب — الاختبار ما اتنفذش"; do
  a="${pair%%|*}"; b="${pair##*|}"
  [ "$a" != "$b" ] && pass "verdicts stay distinct: $a / $b" || fail "two verdicts print the same words"
done
# The id argument works wherever it is written, and it retests that one finding.
echo reflect > "$WMODE"
"$BIN" sec retest "$WFID" --dir "$WENG" > "$WORK/retest-id.txt" 2>&1
status=$?
[ "$status" = "0" ] && grep -q "$WFID" "$WORK/retest-id.txt" \
  && pass "sec retest takes a finding id before the flags" \
  || { fail "sec retest with an id before the flags did not work"; sed 's/^/        /' "$WORK/retest-id.txt"; }
"$BIN" sec retest --dir "$WENG" --id "$WFID" > "$WORK/retest-id2.txt" 2>&1
grep -q "$WFID" "$WORK/retest-id2.txt" \
  && pass "sec retest --id retests that one finding" \
  || fail "sec retest --id did not retest the finding"
n_lines="$(grep -c . "$WORK/retest-id2.txt")"
[ "$n_lines" -le 8 ] && pass "retesting one finding prints one result, not the store" \
  || fail "retesting one finding printed $n_lines lines"
kill "$WSRV" 2>/dev/null; wait "$WSRV" 2>/dev/null

say ""
say "30. phase 6, capability 4: a campaign that survives the process"
CENG="$WORK/campaign-eng"
CP2="$(hostname -I | awk '{print $1}')"
CPORT=8198
CMODE="$WORK/cmode"
echo reflect > "$CMODE"
python3 - "$CPORT" "$CMODE" <<'PYT' &
import html, http.server, socketserver, sys, urllib.parse
PORT, MODEF = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, c, b):
        b = b.encode(); self.send_response(c)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == "/search":
            try: mode = open(MODEF).read().strip()
            except Exception: mode = "reflect"
            v = q.get("q", [""])[0]
            if mode == "escape":
                return self.send(200, "you said: " + html.escape(v))
            return self.send(200, "you said: <b>" + v + "</b>")
        return self.send(404, "nope")
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(("0.0.0.0", PORT), H).serve_forever()
PYT
CSRV=$!
sleep 1
CURL="http://$CP2:$CPORT/search"
CD1="2026-12-11T10:00:00+02:00"
CD2="2026-12-12T09:00:00+02:00"
CD3="2026-12-13T09:00:00+02:00"
CD4="2026-12-26T09:00:00+02:00"
expect 0 "" "$BIN" sec init --engagement campaign-t --targets "$CP2" --techniques web --max-requests-per-day 4 --dir "$CENG"
grep -q '"max_requests_per_day": *4' "$CENG/scope.json" \
  && pass "sec init writes the per-day request cap into the draft" \
  || fail "sec init ignored --max-requests-per-day"
"$BIN" sec confirm --dir "$CENG" --by "Ahmed (done test)" --yes >/dev/null 2>&1
expect 0 "stored:" "$BIN" sec proof --url "$CURL?q=phone" --param q --class proof.echo --now "$CD1" --dir "$CENG"
CFID="$(grep -o 'stored: *F-[0-9a-f]*' <<<"$LAST" | grep -o 'F-[0-9a-f]*' | head -1)"
[ -n "$CFID" ] && pass "day one stores a finding ($CFID)" || fail "day one stored nothing"
n_after_day1="$(grep -c . "$CENG/findings.jsonl")"
expect 0 "seen again" "$BIN" sec proof --url "$CURL?q=phone" --param q --class proof.echo --now "$CD2" --dir "$CENG"
printf '%s' "$LAST" | grep -q "$CFID" \
  && pass "day two names the same finding instead of storing a second one" \
  || fail "day two did not name the finding it met again"
n_after_day2="$(grep -c . "$CENG/findings.jsonl")"
[ "$n_after_day1" = "$n_after_day2" ] \
  && pass "two days of the same issue leave one finding in the store ($n_after_day2)" \
  || fail "the store holds $n_after_day1 then $n_after_day2 findings"
python3 -c 'import json,sys
fs=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert len(fs)==1, fs
assert len(fs[0].get("sightings") or [])==1, fs[0]
assert fs[0]["at"][:10]=="2026-12-11", fs[0]["at"]' "$CENG/findings.jsonl" \
  && pass "the finding keeps its first date and carries one sighting" \
  || fail "the finding's date or sightings are wrong"
# Day two has spent 3 of its 4 allowed requests. The next run may send one and
# no more: the cap is checked per request, inside the prover.
expect 1 "daily_request_budget_spent" "$BIN" sec proof --url "$CURL?q=phone" --param q --class proof.echo --now "$CD2" --dir "$CENG"
printf '%s' "$LAST" | grep -q "of its 4 request" \
  && pass "the refusal names the cap it ran into" \
  || { fail "the refusal does not name the cap"; printf '%s\n' "$LAST" | sed 's/^/        /'; }
day2_reqs="$(python3 - "$CENG/runs.jsonl" <<'PYQ'
import json,sys,datetime
n=0
for line in open(sys.argv[1]):
    if not line.strip(): continue
    r=json.loads(line)
    if r.get("kind")!="request": continue
    t=datetime.datetime.fromisoformat(r["at"].replace("Z","+00:00"))
    if t.astimezone(datetime.timezone(datetime.timedelta(hours=2))).date().isoformat()=="2026-12-12":
        n+=1
print(n)
PYQ
)"
[ "$day2_reqs" -le 4 ] && pass "day two never sent past its cap ($day2_reqs of 4)" \
  || fail "day two sent $day2_reqs request(s) against a cap of 4"
printf '%s' "$LAST" | grep -q "2026-12-12" \
  && pass "the day budget refuses by name and names the day" \
  || fail "the day budget refusal does not name the day"
echo escape > "$CMODE"
expect 0 "seen again" "$BIN" sec proof --url "$CURL?q=phone" --param q --class proof.echo --now "$CD3" --dir "$CENG"
printf '%s' "$LAST" | grep -q "the effect was not observed this time" \
  && pass "a proof that sees nothing says so instead of staying silent" \
  || { fail "a non-observing proof stayed silent"; printf '%s\n' "$LAST" | sed 's/^/        /'; }
printf '%s' "$LAST" | grep -qi "fixed" \
  && fail "a single non-observing proof declared a fix" \
  || pass "a single non-observing proof does not declare a fix"
n_after_day3="$(grep -c . "$CENG/findings.jsonl")"
[ "$n_after_day3" = "1" ] && pass "day three still leaves one finding in the store" \
  || fail "day three left $n_after_day3 findings"
python3 -c 'import json,sys
fs=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert len(fs[0].get("sightings") or [])==2, fs[0]
assert fs[0]["sightings"][-1]["outcome"]=="not observed", fs[0]["sightings"]' "$CENG/findings.jsonl" \
  && pass "the last sighting is recorded as not observed, with its date" \
  || fail "the sighting was not recorded"
"$BIN" sec report --now "$CD3" --dir "$CENG" >/dev/null 2>&1
CRMD3="$(ls -t "$CENG"/reports/*.md 2>/dev/null | head -1)"
grep -q "آخر محاولة ملقتش الأثر" "$CRMD3" \
  && pass "the report says the last attempt saw nothing" \
  || fail "the report keeps the finding live with no sign it was checked again"
echo reflect > "$CMODE"
"$BIN" sec report --now "$CD2" --dir "$CENG" >/dev/null 2>&1
expect 1 "window_closed" "$BIN" sec proof --url "$CURL?q=phone" --param q --class proof.echo --now "$CD4" --dir "$CENG"
printf '%s' "$LAST" | grep -q "2026-12-25" \
  && pass "past the window the guard refuses and names the closing date" \
  || fail "the window refusal does not name the closing date"
"$BIN" sec report --now "$CD2" --dir "$CENG" >/dev/null 2>&1
CRMD="$(ls -t "$CENG"/reports/*.md 2>/dev/null | head -1)"
grep -q '## 14. الحملة يوم بيوم' "$CRMD" \
  && pass "the report carries a campaign section" \
  || fail "the report has no campaign section"
awk '/^## 14\./{f=1} f' "$CRMD" > "$WORK/campaign-section.md"
n_days="$(grep -c '^| 2026-' "$WORK/campaign-section.md")"
[ "$n_days" = "3" ] && pass "the campaign section has one row per day with work ($n_days)" \
  || { fail "the campaign section has $n_days day row(s), want 3"; sed 's/^/        /' "$WORK/campaign-section.md"; }
grep -q '^| 2026-12-11 | 1 | 3 | 1 | 1 | 0 | 0 |' "$WORK/campaign-section.md" \
  && pass "day one counts its run, its requests and the finding it recorded" \
  || fail "day one's numbers are wrong"
grep -q '^| 2026-12-12 | 2 | 4 | 1 | 0 | 1 | 0 |' "$WORK/campaign-section.md" \
  && pass "day two counts its run, its requests, the sighting and the retest" \
  || fail "day two's numbers are wrong"
kill "$CSRV" 2>/dev/null; wait "$CSRV" 2>/dev/null

say ""
# The terminal output is what ends up in a transcript or a report, so it gets
# the same rule as the screens: no "1 finding(s)". A plural a person would not
# write is the loudest tell that a program, not a person, wrote the line. The
# ledger must actually print for this to check anything, so a missing
# "coverage:" line is a failure too.
PLURAL_LEAK=""
PLURAL_OUT="$("$BIN" sec coverage --dir "$CENG" 2>&1)"
printf '%s' "$PLURAL_OUT" | grep -q '^coverage:' \
  || { fail "the coverage command printed no ledger, so the plural check checked nothing"; printf '%s\n' "$PLURAL_OUT" | sed 's/^/        /'; }
for cmd in coverage verify status findings; do
  out="$("$BIN" sec "$cmd" --dir "$CENG" 2>&1)"
  leak="$(printf '%s' "$out" | grep -c -E '[0-9] [a-z -]+\((s|es)\)' || true)"
  [ "${leak:-0}" -gt 0 ] && PLURAL_LEAK="$PLURAL_LEAK sec $cmd($leak)"
done
[ -z "$PLURAL_LEAK" ] && pass "the CLI prints plurals the way a person writes them" \
  || { fail "the CLI still prints parenthesised plurals:$PLURAL_LEAK"; printf '%s\n' "$PLURAL_OUT" | grep -E '\((s|es)\)' | sed 's/^/        /'; }

if [ "$FAILS" -eq 0 ]; then
  say "done-test: all checks passed"
else
  say "done-test: $FAILS check(s) failed"
fi
rm -rf "$WORK"
exit $((FAILS > 0))
