#!/usr/bin/env python3
"""The one scorer for every arm in the head-to-head, ours included.

Five rows, one file. The rules are the ones internal/sec/bench.go already
implements, restated here so an external arm is measured by the same definitions
rather than by a second opinion:

  * A truth row is a positive when it names a class and is not a control row.
    Control rows are the clean rows; they exist so a false positive has a place
    to land, and a control row that names a class is a claim about that class.
  * A finding answers a row when it names the same URL (host + path, host
    lowercased, "/" for an empty path) and the same parameter.
  * A positive row is detected when a finding answers it; missed when the row's
    class ran there and nothing was found; never tested when it did not. A row
    nobody touched is not a miss, and recall* still counts it as one.
  * A control row is a false positive only when a finding that has not already
    answered a planted row names that row's class on it. One finding is one
    answer: it is never a true positive and a false positive at once.
  * precision = true-positive findings / (true-positive + false-positive
    findings). recall = detected / (positives - never tested). recall* =
    detected / positives. FPR = false-positive findings / clean rows.
  * A finding that answers no row is unknown, not wrong.

Two input modes, because the EINO arm's numbers come from its own Go scorer:

  --eino-score PATH   read that score.json and map its numbers into the shared
                      schema unchanged. Nothing is recomputed, so the EINO row
                      and the external rows are still produced by this one file.
  --findings PATH     a normalized findings.jsonl for an external arm, with
                      --wire-log (the target's own nginx access log) or
                      --requests, and --wall.

The difference between the two, stated so nobody has to infer it: EINO's scorer
knows which class ran on which URL because EINO logs a run record per class.
An external tool keeps no such log, so for those arms "tried" means a request
reached that URL with that parameter. That is a weaker claim, it can only make an
external arm look better on recall than a class-level check would, and every
external score.json says tried_from: "wire".

Usage:
  bench/arms/score_arm.py --arm shannon --truth bench/truth/juice-shop.jsonl \
      --findings out/findings.jsonl --wire-log out/target-access.log \
      --wall 2680 --out out/score.json
  bench/arms/score_arm.py --arm eino --eino-score out/run/score.json --out out/score.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from urllib.parse import urlsplit, parse_qsl


def url_key(raw: str) -> str:
    """host + path, the way bench.go's BenchURLKey builds it."""
    s = (raw or "").strip()
    if not s:
        return ""
    if "://" not in s:
        s = "http://" + s
    try:
        parts = urlsplit(s)
    except ValueError:
        return s.lower()
    host = (parts.netloc or "").lower()
    path = parts.path or "/"
    return host + path


def host_of(raw: str) -> str:
    s = (raw or "").strip()
    if "://" not in s:
        s = "http://" + s
    try:
        return (urlsplit(s).netloc or "").lower()
    except ValueError:
        return ""


def load_truth(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rows.append(json.loads(line))
    return rows


def is_positive(row: dict) -> bool:
    return bool((row.get("class") or "").strip()) and not row.get("control", False)


def load_findings(path: str) -> list[dict]:
    out = []
    if not path:
        return out
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                f = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"{path}:{n}: not JSON ({exc})") from exc
            f.setdefault("id", f"F-{n:04d}")
            f["_key"] = url_key(f.get("url") or "")
            f["_param"] = (f.get("param") or "").strip()
            out.append(f)
    return out


def requests_from_wire(path: str, base: str = "http://127.0.0.1:3000") -> list[str]:
    """nginx log lines are "METHOD /path?query"; rebuild them as URLs."""
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 2:
                continue
            method, uri = parts[0], parts[1]
            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                continue
            if not uri.startswith("/"):
                continue
            out.append(base + uri)
    return out


def load_requests(path: str) -> list[str]:
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            out.append(line.split()[0] if line.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")) else line)
    return out


def tried_from_requests(reqs: list[str]) -> dict[tuple[str, str], list[str]]:
    """(url_key, param) -> the request URLs that touched it."""
    tried: dict[tuple[str, str], list[str]] = {}
    for raw in reqs:
        key = url_key(raw)
        if not key:
            continue
        try:
            params = dict(parse_qsl(urlsplit(raw if "://" in raw else "http://" + raw).query, keep_blank_values=True))
        except ValueError:
            params = {}
        # A request with no query still touched the page: record it under "" so a
        # row whose param is empty (a path segment id, a body field) is covered.
        if not params:
            tried.setdefault((key, ""), []).append(raw)
        for p in params:
            tried.setdefault((key, p), []).append(raw)
    return tried


def score_external(args) -> dict:
    truth = load_truth(args.truth)
    findings = load_findings(args.findings)
    # target-mode.txt is written by bench/arms/target.sh. When it says "direct"
    # the proxy never came up, so the access log is an empty file that means
    # "nobody was watching", not "no requests were sent": the difference between a
    # measured zero and a measurement nobody took.
    mode = ""
    if args.wire_log:
        mode_file = os.path.join(os.path.dirname(os.path.abspath(args.wire_log)), "target-mode.txt")
        if os.path.exists(mode_file):
            mode = open(mode_file, encoding="utf-8").read().strip()
    if args.wire_log and os.path.exists(args.wire_log) and mode != "direct":
        reqs = requests_from_wire(args.wire_log, args.wire_base)
        tried_source = "wire"
        req_path = args.wire_log
    elif args.requests and os.path.exists(args.requests):
        reqs = load_requests(args.requests)
        tried_source = "wire"
        req_path = args.requests
    else:
        reqs = []
        tried_source = "none"
        req_path = ""

    tried = tried_from_requests(reqs)
    # A target with no wire log is not a target that received no requests. Saying
    # "0 requests, 5 never tested" for a run whose proxy never came up would be a
    # measurement nobody took, dressed as a result, so the row is marked
    # unmeasured instead and recall is left empty.
    measured = tried_source != "none"
    used = set()
    rows_out = []
    detected = missed = not_tested = clean_ok = false_pos = 0
    tp_findings = fp_findings = 0
    positives = clean_rows = 0

    for row in truth:
        key = url_key(row.get("url") or "")
        param = (row.get("param") or "").strip()
        matched = [f for f in findings if f["_key"] == key and f["_param"] == param]
        tried_classes = ["wire"] if tried.get((key, param)) else []
        out = {
            "id": row.get("id"),
            "vuln": row.get("vuln", ""),
            "class": row.get("class", ""),
            "url": row.get("url", ""),
            "param": param,
            "control": bool(row.get("control", False)),
            "status": "",
            "findings": [],
            "caught_by": [],
            "note": "",
            "touched_by": (tried.get((key, param)) or [])[:5],
        }
        if is_positive(row):
            positives += 1
            if matched:
                out["status"] = "detected"
                detected += 1
                for f in matched:
                    used.add(f["id"])
                    out["findings"].append(f["id"])
                    cls = (f.get("class") or "").strip()
                    if cls and cls not in out["caught_by"]:
                        out["caught_by"].append(cls)
                out["caught_by"].sort()
                if row.get("class") and row["class"] not in out["caught_by"]:
                    out["note"] = f"caught by {', '.join(out['caught_by'])}; the row names {row['class']}"
                tp_findings += len(matched)
            elif not measured:
                out["status"] = "unmeasured"
                out["note"] = "no wire log for this run, so whether this row was tested is unknown"
            elif tried_classes:
                out["status"] = "missed"
                missed += 1
                out["note"] = "a request reached this URL and parameter; nothing was raised"
            else:
                out["status"] = "not_tested"
                not_tested += 1
                out["note"] = "no request reached this URL and parameter"
        else:
            clean_rows += 1
            on_row = [f for f in matched if f["id"] not in used and (f.get("class") or "") == row.get("class")]
            if on_row:
                out["status"] = "false_positive"
                false_pos += 1
                for f in on_row:
                    used.add(f["id"])
                    out["findings"].append(f["id"])
                    out["caught_by"].append(f.get("class") or "")
                fp_findings += len(on_row)
                out["note"] = "labelled clean; the tool raised " + ", ".join(out["caught_by"])
            else:
                out["status"] = "clean_untouched"
                clean_ok += 1
        rows_out.append(out)

    unknown = []
    for f in findings:
        if f["id"] in used:
            continue
        unknown.append({
            "id": f["id"],
            "title": f.get("title", ""),
            "class": f.get("class", ""),
            "param": f["_param"],
            "url": f.get("url", ""),
        })

    precision = tp_findings / (tp_findings + fp_findings) if (tp_findings + fp_findings) else 0.0
    tested = positives - not_tested
    recall = detected / tested if (tested and measured) else None
    recall_all = detected / positives if (positives and measured) else None
    fpr = fp_findings / clean_rows if clean_rows else 0.0

    return {
        "arm": args.arm,
        "mode": "external",
        "set": args.set_name,
        "root": args.root,
        "model": args.model,
        "started_at": args.started_at,
        "wall_seconds": args.wall,
        "measured": measured,
        "target_mode": mode or "unknown",
        "requests": len(reqs) if measured else None,
        "requests_source": req_path if measured else "not counted: no wire log for this run",
        "tried_from": tried_source,
        "truth_rows": len(truth),
        "positives": positives,
        "detected": detected,
        "missed": missed,
        "not_tested": not_tested,
        "clean_rows": clean_rows,
        "clean_untouched": clean_ok,
        "false_positive_rows": false_pos,
        "true_positive_findings": tp_findings,
        "false_positive_findings": fp_findings,
        "unknown_findings": len(unknown),
        # bench.go prints 0 when no finding matched a row, which reads as a
        # measured zero. The JSON keeps that value for schema parity and the
        # count beside it lets the text say n/a instead.
        "findings_matched": tp_findings + fp_findings,
        "precision": round(precision, 4),
        "recall": None if recall is None else round(recall, 4),
        "recall_counting_untested_as_missed": None if recall_all is None else round(recall_all, 4),
        "false_positive_rate": round(fpr, 4),
        "rows": rows_out,
        "unknown": unknown,
        "notes": args.note,
    }


def score_from_eino(path: str, arm: str, note: str) -> dict:
    """Map EINO's own score.json into the shared schema, numbers unchanged."""
    with open(path, encoding="utf-8") as fh:
        s = json.load(fh)
    out = {k: s.get(k) for k in (
        "set", "root", "model", "started_at", "wall_seconds", "requests",
        "truth_rows", "seeded_rows", "positives", "detected", "missed",
        "not_tested", "clean_rows", "clean_untouched", "false_positive_rows",
        "true_positive_findings", "false_positive_findings", "unknown_findings",
        "precision", "recall", "recall_counting_untested_as_missed",
        "false_positive_rate", "rows", "unknown", "unreachable", "not_tested_ids",
    )}
    out["arm"] = arm
    out["mode"] = "eino"
    out["tried_from"] = "class log (internal/sec/bench.go)"
    out["requests_source"] = "eino run log"
    out["notes"] = note
    out["source"] = path
    return out


def render(s: dict) -> str:
    lines = [
        f"arm            {s.get('arm')}",
        f"mode           {s.get('mode')} ({s.get('tried_from')})",
        f"truth rows     {s.get('truth_rows')} ({s.get('positives')} positives, {s.get('clean_rows')} clean)",
        f"detected       {s.get('detected')}",
        f"missed         {s.get('missed')}",
        f"never tested   {s.get('not_tested')}",
        f"false positive {s.get('false_positive_rows')} row(s), {s.get('false_positive_findings')} finding(s)",
        f"unknown        {s.get('unknown_findings')}",
        "precision      " + (f"{s.get('precision')}" if s.get("findings_matched") else "n/a (no finding matched a truth row)"),
        f"recall         {s.get('recall')}",
        f"recall*        {s.get('recall_counting_untested_as_missed')}",
        f"FPR            {s.get('false_positive_rate')}",
        f"measured       {s.get('measured')}",
        f"requests       {s.get('requests')} ({s.get('requests_source')})",
        f"wall seconds   {s.get('wall_seconds')}",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Score one arm of the head-to-head.")
    p.add_argument("--arm", required=True)
    p.add_argument("--truth", default="bench/truth/juice-shop.jsonl")
    p.add_argument("--findings", default="")
    p.add_argument("--wire-log", default="")
    p.add_argument("--wire-base", default="http://127.0.0.1:3000")
    p.add_argument("--requests", default="")
    p.add_argument("--wall", type=float, default=0.0)
    p.add_argument("--eino-score", default="")
    p.add_argument("--set-name", default="juice-shop")
    p.add_argument("--root", default="http://127.0.0.1:3000")
    p.add_argument("--model", default="qwen2.5-3b-instruct-q4_k_m")
    p.add_argument("--started-at", default="")
    p.add_argument("--note", default="")
    p.add_argument("--out", default="")
    args = p.parse_args(argv)

    if args.eino_score:
        s = score_from_eino(args.eino_score, args.arm, args.note)
    elif args.findings:
        s = score_external(args)
    else:
        raise SystemExit("need --findings (external arm) or --eino-score")

    text = render(s)
    print(text)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(s, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print(f"score          {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
