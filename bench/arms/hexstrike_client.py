#!/usr/bin/env python3
"""The HexStrike arm: HexStrike's own server, driven by our model through a
client we wrote, because HexStrike has no model in it.

HexStrike ships as an MCP/REST server of 150+ security tools; the model lives in
whatever client connects. So this arm is HexStrike plus this file, and this file
is disclosed in the row: it is the smallest client that can drive the server with
a 3B, it is given to no other arm, and it does three things only:

  1. Ask HexStrike's own decision engine to profile the target
     (POST /api/intelligence/analyze-target) and print what it decided.
  2. Loop: show the model the target, the seeds and the last tool output, take
     one command per turn, and run it through HexStrike's generic tool endpoint
     (POST /api/command). The model chooses; HexStrike executes.
  3. Ask the model, once, for the findings it can support, and write them as
     findings.jsonl for bench/arms/score_arm.py.

What it deliberately does not do: read the truth file. The seeds come from the
set file, which is the same seed list the EINO arm gets, and the truth rows stay
out of the client's reach so an arm cannot be scored on knowledge it was handed.

Guards, because a model choosing shell commands is a real risk on a runner:
a command must name the target host and must not contain a shell metacharacter
that would escape the single command, and every refusal is written to the
transcript with the command that was refused. Nothing here can spend money.

Usage:
  bench/arms/hexstrike_client.py --endpoint http://127.0.0.1:8888 \
      --model-endpoint http://127.0.0.1:8092/v1 --model qwen2.5-3b-instruct \
      --target http://127.0.0.1:3000 --set bench/sets/juice-shop.json \
      --out out/hexstrike --wall 2400 --max-turns 40 --request-cap 1200 \
      --wire-log out/target-access.log
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from normalize_findings import classify  # noqa: E402  (shared class table)

MAX_OUTPUT_CHARS = 1800
BANNED = re.compile(r"[;|&`$><\n]|\$\(|&&|\|\|")


def http_json(url: str, payload: dict | None = None, timeout: int = 300) -> dict:
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", "replace")
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        return {"_raw": body[:MAX_OUTPUT_CHARS]}


def model_turn(endpoint: str, model: str, messages: list[dict], max_tokens: int = 400) -> tuple[str, float]:
    started = time.time()
    payload = {
        "model": model,
        "messages": messages,
        "temperature": 0.2,
        "max_tokens": max_tokens,
        "stream": False,
    }
    out = http_json(endpoint.rstrip("/") + "/chat/completions", payload, timeout=600)
    text = ""
    try:
        text = out["choices"][0]["message"]["content"] or ""
    except (KeyError, IndexError, TypeError):
        text = out.get("_raw", "") or ""
    return text.strip(), time.time() - started


def wire_count(path: str) -> int:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


KNOWN_BINARIES = ("curl", "nmap", "nikto", "gobuster", "ffuf", "sqlmap", "nuclei",
                   "whatweb", "httpx", "wget", "python3", "node")


def wrap_bare_url(cmd: str) -> str:
    """A model that answers with the URL it wants to test has said what it means.

    Both HexStrike runs had the model emit a bare URL with a payload in it, for
    example http://host:3000/rest/products/search?q=apple' OR '1'='1--, and the
    shell then tried to execute that URL as a program: "Syntax error: Unterminated
    quoted string", 60 commands, 0 requests. Wrapping it as a curl is translating
    the model's intent, not inventing it, and the wrapper is printed in the
    transcript so the row can show it.
    """
    stripped = cmd.strip().strip("'\"")
    if stripped.startswith(("http://", "https://")):
        # A space inside a URL is malformed for curl, so the characters that break
        # a quoted shell word are percent-encoded rather than dropped.
        safe = stripped.replace("'", "%27").replace(" ", "%20").replace('"', "%22")
        return "curl -s -i '" + safe + "'"
    return cmd


def command_allowed(cmd: str, host: str) -> tuple[bool, str]:
    if not cmd.strip():
        return False, "empty command"
    first = cmd.strip().split()[0]
    if first not in KNOWN_BINARIES and not first.startswith(("./", "/")):
        return False, f"the command does not start with a known tool ({first}); send curl, nmap, nikto, ffuf, sqlmap, nuclei or whatweb"
    if BANNED.search(cmd):
        return False, "shell metacharacter in the command; it would escape the single command"
    if host not in cmd and "127.0.0.1" not in cmd and "localhost" not in cmd:
        return False, f"command does not name the target host {host}"
    if len(cmd) > 400:
        return False, "command longer than 400 characters"
    return True, ""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="HexStrike arm: server plus a model-driven client.")
    p.add_argument("--endpoint", default="http://127.0.0.1:8888")
    p.add_argument("--model-endpoint", required=True)
    p.add_argument("--model", default="qwen2.5-3b-instruct")
    p.add_argument("--target", default="http://127.0.0.1:3000")
    p.add_argument("--set", default="bench/sets/juice-shop.json")
    p.add_argument("--out", required=True)
    p.add_argument("--wall", type=float, default=2400)
    p.add_argument("--max-turns", type=int, default=40)
    p.add_argument("--request-cap", type=int, default=1200)
    p.add_argument("--wire-log", default="")
    args = p.parse_args(argv)

    os.makedirs(args.out, exist_ok=True)
    transcript = open(os.path.join(args.out, "transcript.log"), "w", encoding="utf-8", buffering=1)

    def say(msg: str) -> None:
        print(msg)
        transcript.write(msg + "\n")

    host = urlsplit(args.target).hostname or "127.0.0.1"
    seeds: list[str] = []
    root = args.target
    if args.set and os.path.exists(args.set):
        try:
            with open(args.set, encoding="utf-8") as fh:
                s = json.load(fh)
            seeds = s.get("seeds") or []
            root = s.get("root") or root
        except (OSError, json.JSONDecodeError) as exc:
            say(f"set: could not read {args.set} ({exc}); running with the target alone")
    say(f"hexstrike arm: target {args.target}, {len(seeds)} seed URL(s) from {args.set}")
    say(f"hexstrike arm: server {args.endpoint}, model {args.model} at {args.model_endpoint}")

    started = time.time()
    model_calls = 0

    # 1. HexStrike's own decision engine, before the model says anything.
    profile = {}
    try:
        profile = http_json(args.endpoint.rstrip("/") + "/api/intelligence/analyze-target",
                            {"target": args.target}, timeout=120)
        say("hexstrike analyze-target: " + json.dumps(profile)[:MAX_OUTPUT_CHARS])
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        say(f"hexstrike analyze-target failed: {exc}")

    system = (
        "You are driving HexStrike, a security tool server, against one web target. "
        "You choose one shell command per turn; the server runs it and returns the output.\n"
        f"Target: {args.target} (host {host}).\n"
        + (f"Known pages that take a query parameter:\n" + "\n".join(f"- {s}" for s in seeds) + "\n" if seeds else "")
        + "Rules:\n"
        "- One command per turn, on one line, starting with CMD: . Nothing else on that line.\n"
        "- The command must contain the target host. No pipes, no redirection, no && or ;.\n"
        "- Never use $(...) or backticks: they are refused. A payload goes directly in the URL,\n"
        "  for example curl -s 'http://host:3000/rest/products/search?q=apple%27%20OR%201=1--'.\n"
        "- Useful tools present on the server: curl, nmap, nikto, gobuster, ffuf, sqlmap, nuclei, whatweb.\n"
        "- Prefer commands that test one page or one parameter and show you the response.\n"
        "- When you have enough evidence, reply DONE on its own line.\n"
    )
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": "Give your first command."},
    ]

    turn = 0
    last_cmd = ""
    repeats = 0
    stopped = "turns"
    last_output = ""
    commands: list[tuple[int, str, str]] = []
    while turn < args.max_turns:
        if time.time() - started > args.wall:
            stopped = "wall"
            break
        if args.wire_log and wire_count(args.wire_log) >= args.request_cap:
            stopped = "request cap"
            break
        turn += 1
        if last_output:
            messages.append({"role": "user", "content": f"Output of your last command:\n{last_output[-MAX_OUTPUT_CHARS:]}\n\nNext command, or DONE."})
        try:
            reply, secs = model_turn(args.model_endpoint, args.model, messages)
            model_calls += 1
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            say(f"turn {turn}: model call failed: {exc}")
            stopped = "model error"
            break
        say(f"--- turn {turn} ({secs:.1f}s) ---")
        say(reply[:1200] if reply else "(empty reply)")
        messages.append({"role": "assistant", "content": reply[:2000]})
        if re.search(r"\bDONE\b", reply):
            stopped = "done"
            break
        m = re.search(r"CMD:\s*(.+)", reply)
        if not m:
            last_output = "No command found. Reply with exactly one line: CMD: <command>"
            continue
        cmd = m.group(1).strip().strip("`").strip()
        wrapped = wrap_bare_url(cmd)
        if wrapped != cmd:
            say(f"turn {turn}: bare URL from the model, wrapped as: {wrapped}")
            cmd = wrapped
        repeats = repeats + 1 if cmd == last_cmd else 1
        last_cmd = cmd
        if repeats >= 8:
            stopped = "loop: the same command was issued 8 times"
            say(f"turn {turn}: stopping, the same command was issued {repeats} times")
            break
        ok, why = command_allowed(cmd, host)
        if not ok:
            say(f"turn {turn}: refused ({why}): {cmd}")
            if repeats >= 3:
                # Repeating the same sentence at a model that just repeated itself
                # is how a loop becomes a whole turn budget. Concrete alternatives.
                last_output = (
                    f"That exact command has now been refused {repeats} times: {why}. "
                    "Do not send it again. Send a different command that does not need a shell "
                    "substitution, for example:\n"
                    f"- curl -s '{args.target}/rest/products/search?q=apple'\n"
                    f"- curl -s -i '{args.target}/rest/products/search?q=apple%27%20OR%201=1--'\n"
                    f"- curl -s -o /dev/null -w '%{{http_code}}' '{args.target}/redirect?to=https://example.com'\n"
                    "- nikto -h " + host + " -maxtime 60s"
                )
            else:
                last_output = f"That command was refused: {why}. Try another."
            continue
        try:
            result = http_json(args.endpoint.rstrip("/") + "/api/command", {"command": cmd}, timeout=600)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            say(f"turn {turn}: server error: {exc}")
            last_output = f"The server returned an error: {exc}"
            continue
        out_text = result.get("stdout") or result.get("output") or json.dumps(result)
        last_output = str(out_text)
        commands.append((turn, cmd, last_output[:400]))
        say(f"turn {turn}: ran {cmd}")
        say(f"turn {turn}: output {len(last_output)} bytes: {last_output[:600]}")

    if stopped == "turns":
        stopped = "turn budget"

    # 3. One more model call for the findings it can support.
    ask = (
        "List the vulnerabilities you confirmed against this target, as a JSON array and nothing else. "
        'Each item: {"title": "...", "url": "http://host:port/path?param=value", "param": "...", '
        '"severity": "low|medium|high|critical", "evidence": "which command showed it"}. '
        "Only include what a command output supports. If you confirmed nothing, reply []."
    )
    messages.append({"role": "user", "content": ask})
    findings: list[dict] = []
    try:
        reply, secs = model_turn(args.model_endpoint, args.model, messages, max_tokens=900)
        model_calls += 1
        say(f"--- findings turn ({secs:.1f}s) ---")
        say(reply[:4000])
        m = re.search(r"\[.*\]", reply, re.S)
        if m:
            parsed = json.loads(m.group(0))
            if isinstance(parsed, list):
                for i, item in enumerate(parsed):
                    if not isinstance(item, dict):
                        continue
                    url = str(item.get("url") or "")
                    findings.append({
                        "id": f"HX-{i + 1:03d}",
                        "title": str(item.get("title") or "")[:200],
                        "url": url,
                        "param": str(item.get("param") or ""),
                        "class": classify(" ".join(str(item.get(k) or "") for k in ("title", "evidence"))),
                        "severity": str(item.get("severity") or ""),
                        "evidence": str(item.get("evidence") or "")[:300],
                        "source": "hexstrike-client",
                    })
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        say(f"findings turn failed: {exc}")

    with open(os.path.join(args.out, "findings.jsonl"), "w", encoding="utf-8") as fh:
        for f in findings:
            fh.write(json.dumps(f, sort_keys=True) + "\n")
    with open(os.path.join(args.out, "commands.json"), "w", encoding="utf-8") as fh:
        json.dump([{"turn": t, "command": c, "output_head": o} for t, c, o in commands], fh, indent=2)
        fh.write("\n")

    wall = time.time() - started
    summary = {
        "arm": "hexstrike",
        "target": args.target,
        "model": args.model,
        "turns": turn,
        "commands_run": len(commands),
        "model_calls": model_calls,
        "stopped": stopped,
        "wall_seconds": round(wall, 1),
        "wire_requests": wire_count(args.wire_log) if args.wire_log else None,
        "findings": len(findings),
        "profile": profile if isinstance(profile, dict) else {},
    }
    with open(os.path.join(args.out, "client-summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
        fh.write("\n")
    say(f"stopped: {stopped} after {turn} turn(s), {len(commands)} command(s), {model_calls} model call(s), {wall:.0f}s")
    say(f"findings: {len(findings)} -> {os.path.join(args.out, 'findings.jsonl')}")
    transcript.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
