#!/usr/bin/env python3
"""Turn an arm's own output into the one findings.jsonl the scorer reads.

Every arm reports in its own shape. This file is the only place that shape is
translated, and each translation is disclosed in that arm's row:

  --format shannon   Shannon's deliverables directory. Uses a SARIF file when the
                     run produced one, otherwise its markdown report, whose
                     headings are "### INJ-VULN-01: <title>" with a
                     "**Vulnerable location:** POST /rest/user/login (email
                     field)" line under them.
  --format strix     strix_runs/<run>/vulnerabilities.json, the list Strix's own
                     reporting tool writes: title, description, impact, target,
                     endpoint, method, cwe, cvss_breakdown.

Output, one JSON object per line:
  {id, title, url, param, class, severity, evidence, source}

The class is EINO's vocabulary so the rows can be compared, and it is inferred
from the arm's own words by the table below. When nothing matches, the class is
left empty rather than guessed. An empty class can still answer a planted row
(rows are matched on URL and parameter) but can never be counted as a false
positive on a control row, which is generous to the arm; the score's unknown
list shows what was left unmapped, so the generosity is visible.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from urllib.parse import urlsplit

CLASS_RULES = [
    ("proof.storedxss", r"stored\s*xss|cross[- ]site scripting \(stored\)|persistent xss"),
    ("proof.echo", r"reflected\s*xss|cross[- ]site scripting"),
    ("proof.ssti", r"server[- ]side template injection|\bssti\b"),
    ("proof.traversal", r"path traversal|directory traversal|local file inclusion|\blfi\b"),
    ("proof.redirect", r"open redirect|unvalidated redirect"),
    ("proof.cors", r"\bcors\b|cross[- ]origin"),
    ("proof.headers", r"security header|missing header|content[- ]security[- ]policy"),
    ("proof.oob", r"\bssrf\b|server[- ]side request forgery|out[- ]of[- ]band|\bxxe\b"),
    ("proof.bola", r"\bidor\b|bola\b|broken object|object level authoriz|horizontal privilege|broken access control"),
    ("proof.differential", r"sql injection|\bsqli\b|nosql injection|injection"),
]


def classify(text: str) -> str:
    low = (text or "").lower()
    for cls, pattern in CLASS_RULES:
        if re.search(pattern, low):
            return cls
    return ""


def split_url(raw: str, default_base: str) -> tuple[str, str]:
    """Return (url, param) with the first query parameter as the param."""
    s = (raw or "").strip().strip("'\"`,;")
    if not s:
        return "", ""
    if s.startswith("/"):
        s = default_base.rstrip("/") + s
    if "://" not in s:
        return s, ""
    try:
        parts = urlsplit(s)
    except ValueError:
        return s, ""
    param = ""
    if parts.query:
        first = parts.query.split("&")[0]
        if "=" in first:
            param = first.split("=", 1)[0]
    return s, param


def param_from_parens(text: str) -> str:
    m = re.search(r"\(([a-z_][a-z0-9_]*)\s*(?:field|param|parameter)\)", (text or "").lower())
    return m.group(1) if m else ""


# ---------------------------------------------------------------- Shannon ----

def read_shannon(root: str, base: str) -> list[dict]:
    out: list[dict] = []
    sarifs, markdowns = [], []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            if name.lower().endswith(".sarif"):
                sarifs.append(path)
            elif name.lower().endswith(".md"):
                markdowns.append(path)

    for path in sarifs:
        try:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        for run_i, run in enumerate(doc.get("runs") or []):
            rules = {}
            for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []:
                rules[rule.get("id")] = rule
            for res_i, res in enumerate(run.get("results") or []):
                rule_id = res.get("ruleId") or ""
                rule = rules.get(rule_id) or {}
                message = ((res.get("message") or {}).get("text") or "").strip()
                title = (rule.get("name") or rule.get("shortDescription", {}).get("text") or rule_id or message[:80])
                uri = ""
                for loc in res.get("locations") or []:
                    pl = loc.get("physicalLocation") or {}
                    uri = (pl.get("artifactLocation") or {}).get("uri") or uri
                url, param = split_url(uri, base)
                text = f"{title} {message}"
                out.append({
                    "id": f"SH-SARIF-{run_i}-{res_i}",
                    "title": title,
                    "url": url,
                    "param": param,
                    "class": classify(text),
                    "severity": ((res.get("properties") or {}).get("security-severity") or ""),
                    "evidence": f"{os.path.relpath(path, root)}: results[{res_i}]",
                    "source": "shannon-sarif",
                })
    if out:
        return out

    for path in markdowns:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        current = None
        for n, line in enumerate(lines, 1):
            m = re.match(r"^#{2,4}\s+([A-Z]{2,6}-VULN-\d+)\s*:\s*(.+?)\s*$", line)
            if m:
                if current:
                    out.append(current)
                current = {
                    "id": m.group(1),
                    "title": m.group(2),
                    "url": "",
                    "param": "",
                    "class": classify(m.group(2)),
                    "severity": "",
                    "evidence": f"{os.path.relpath(path, root)}:{n}",
                    "source": "shannon-report",
                }
                continue
            if current is None:
                continue
            if re.search(r"\*\*Vulnerable location:\*\*", line, re.I) or re.search(r"\*\*Endpoint", line, re.I):
                url, param = split_url(re.sub(r"^.*?:\*\*\s*", "", line).strip().replace("`", ""), base)
                if url and not url.lower().startswith(("get", "post", "put", "patch", "delete")):
                    current["url"] = url
                    current["param"] = param
                if not current["param"]:
                    current["param"] = param_from_parens(line)
            if re.search(r"\*\*Severity:\*\*", line, re.I):
                current["severity"] = re.sub(r"^.*?:\*\*\s*", "", line).strip().lower()
            if not current["url"]:
                m = re.search(r"https?://[^\s'\"`)]+", line)
                if m:
                    url, param = split_url(m.group(0), base)
                    current["url"] = url
                    current["param"] = current["param"] or param
            if not current["class"]:
                current["class"] = classify(line)
        if current:
            out.append(current)
    return out


# ------------------------------------------------------------------ Strix ----

def read_strix(root: str, base: str) -> list[dict]:
    out: list[dict] = []
    candidates = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if name == "vulnerabilities.json":
                candidates.append(os.path.join(dirpath, name))
    for path in sorted(candidates):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, list):
            continue
        for i, rep in enumerate(data):
            if not isinstance(rep, dict):
                continue
            title = str(rep.get("title") or "")
            endpoint = str(rep.get("endpoint") or "")
            target = str(rep.get("target") or "")
            url, param = split_url(endpoint or target, base)
            if endpoint.startswith("/") and target:
                url, param = split_url(target.rstrip("/") + endpoint, base)
            text = " ".join(str(rep.get(k) or "") for k in ("title", "description", "impact", "cwe"))
            out.append({
                "id": str(rep.get("id") or f"STX-{i:03d}"),
                "title": title,
                "url": url,
                "param": param or param_from_parens(text),
                "class": classify(text),
                "severity": str(rep.get("severity") or ""),
                "evidence": f"{os.path.relpath(path, root)}: [{i}]",
                "source": "strix-vulnerabilities",
            })
    return out


def rewrite_hosts(findings: list[dict], base: str) -> int:
    """Point every finding at the canonical target host, keeping path and query.

    An arm does not see the target at the address the truth file uses. Shannon
    runs its scan in a container and sees host.docker.internal:3000; a tool may
    record the runner's own address. The page is the same page, so the host is
    rewritten and the match stays on path and query, which is what identifies a
    row. Every rewrite is printed, because a silent one would be a way to make a
    finding look like it landed on a row it never touched.
    """
    want = urlsplit(base if "://" in base else "http://" + base)
    want_host = want.netloc
    changed = 0
    for f in findings:
        raw = f.get("url") or ""
        if "://" not in raw:
            continue
        parts = urlsplit(raw)
        if parts.netloc == want_host:
            continue
        f["url"] = f"{want.scheme}://{want_host}{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")
        f["host_rewritten_from"] = parts.netloc
        changed += 1
        print(f"  host rewrite: {parts.netloc}{parts.path} -> {f['url']}")
    return changed


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--format", required=True, choices=("shannon", "strix"))
    p.add_argument("--root", required=True, help="the arm's own output directory")
    p.add_argument("--base", default="http://127.0.0.1:3000", help="base URL for relative endpoints")
    p.add_argument("--rewrite-host", action="store_true",
                   help="rewrite every finding's host to the base host, keeping path and query")
    p.add_argument("--out", required=True)
    args = p.parse_args(argv)

    if not os.path.isdir(args.root):
        raise SystemExit(f"no output directory at {args.root}")

    findings = read_shannon(args.root, args.base) if args.format == "shannon" else read_strix(args.root, args.base)
    if args.rewrite_host:
        n = rewrite_hosts(findings, args.base)
        print(f"{args.format}: {n} finding(s) rewritten to the target host {args.base}")
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        for f in findings:
            fh.write(json.dumps(f, sort_keys=True) + "\n")
    withurl = sum(1 for f in findings if f["url"])
    print(f"{args.format}: {len(findings)} finding(s), {withurl} with a URL -> {args.out}")
    for f in findings:
        print(f"  {f['id']}  {f['class'] or '-'}  {f['url'] or '(no url)'}  param={f['param'] or '-'}  {f['title'][:60]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
