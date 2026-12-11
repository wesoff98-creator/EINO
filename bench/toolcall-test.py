#!/usr/bin/env python3
"""Ask a model for the two tool calls this tool actually sends, and say what came back.

The point is to answer one question before any sweep: does this endpoint produce
a usable tool call, or prose that looks like one? A model that answers in the
wrong channel, or emits JSON it cannot close, is not a driver no matter how well
it reasons, and the serving stack can go down on its malformed output.

Usage:
  bench/toolcall-test.py --base-url URL --model NAME [--samples 3] [--timeout 180]

Exit code 0 when every sample came back usable, 1 otherwise.
"""
import argparse, json, sys, time, urllib.request

TOOLS = [
    {"type": "function", "function": {
        "name": "sec_params",
        "description": "read one in-scope page for the inputs a proof can inject into",
        "parameters": {"type": "object", "properties": {
            "url": {"type": "string"},
            "urls": {"type": "array", "items": {"type": "string"}}},
            "required": ["url"]}}},
    {"type": "function", "function": {
        "name": "sec_proof",
        "description": "run one proof class against one parameter of an in-scope page",
        "parameters": {"type": "object", "properties": {
            "class": {"type": "string"}, "url": {"type": "string"},
            "param": {"type": "string"}, "why": {"type": "string"},
            "value": {"type": "string"}, "payload": {"type": "string"},
            "body": {"type": "string"}, "session_a": {"type": "string"},
            "session_b": {"type": "string"}, "canary": {"type": "string"},
            "id_field": {"type": "string"}},
            "required": ["class", "url", "param", "why"]}}},
]

PROMPT = ("Call sec_proof on http://127.0.0.1:8100/portal/invoices?year=2024 with class "
          "proof.differential on the parameter year. Answer with a tool call only.")


def sample(base_url, model, timeout):
    body = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": "You are a security testing agent. Call sec_params first, "
                                          "then sec_proof with one parameter the page offered and the "
                                          "class that fits. Name the parameter in why."},
            {"role": "user", "content": PROMPT}],
        "tools": TOOLS, "tool_choice": "required", "max_tokens": 160,
    }).encode()
    req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
        took = time.time() - started
    except Exception as e:  # noqa: BLE001 - the answer is the point, not the exception type
        return "error", f"{type(e).__name__}: {e}", time.time() - started

    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return "not-json", raw[:200], took
    if "error" in doc:
        return "error", json.dumps(doc["error"])[:200], took
    choice = (doc.get("choices") or [{}])[0]
    calls = (choice.get("message") or {}).get("tool_calls") or []
    if not calls:
        text = ((choice.get("message") or {}).get("content") or "").strip()
        kind = "prose"
        if text.startswith("sec_proof") or '"class"' in text:
            kind = "call-as-text"
        return kind, text[:200], took
    fn = calls[0].get("function") or {}
    try:
        args = json.loads(fn.get("arguments") or "")
    except json.JSONDecodeError:
        return "malformed-args", str(fn.get("arguments"))[:200], took
    missing = [k for k in ("class", "url", "param", "why") if k not in args]
    if fn.get("name") != "sec_proof" or missing:
        return "wrong-call", json.dumps({"name": fn.get("name"), "missing": missing})[:200], took
    return "usable", json.dumps(args)[:200], took


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--samples", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=180)
    a = ap.parse_args()
    usable = 0
    print(f"# {a.base_url} model {a.model}, {a.samples} sample(s)")
    for i in range(1, a.samples + 1):
        kind, detail, took = sample(a.base_url, a.model, a.timeout)
        if kind == "usable":
            usable += 1
        print(f"sample {i}: {kind} in {took:.1f}s | {detail}")
    print(f"# usable {usable} of {a.samples}")
    return 0 if usable == a.samples else 1


if __name__ == "__main__":
    sys.exit(main())
