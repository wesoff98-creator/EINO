#!/usr/bin/env python3
"""Drive the eino TUI in a real terminal and keep the bytes it painted.

This exists so a person does not have to press the keys by hand to prove the
security session works: it types the prompt, answers the plan question, answers
the step question and waits for the findings. It records the raw stream, then
checks that the screen said the things it must say.

It is not a test double for the app. It is a keyboard with a tape recorder.
"""
import argparse
import fcntl
import os
import pty
import re
import select
import struct
import sys
import termios
import time

ANSI = re.compile(rb"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[()][A-Z0-9]|\x1b[=>]")


def plain(buf: bytes) -> str:
    return ANSI.sub(b"", buf).decode("utf-8", "replace")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--scope", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--text-out", default="", help="write the plain text of the whole session here")
    ap.add_argument("--cols", type=int, default=52)
    ap.add_argument("--rows", type=int, default=30)
    ap.add_argument("--timeout", type=float, default=90.0)
    ap.add_argument("--stop-on", default="",
                    help="quit as soon as this text is on screen, for runs that must fail")
    ap.add_argument("--no-assert", action="store_true",
                    help="record and show the screen without expecting the demo's ports")
    args = ap.parse_args()

    env = dict(os.environ)
    env.setdefault("TERM", "xterm-256color")

    pid, fd = pty.fork()
    if pid == 0:  # child
        try:
            os.execvpe(args.bin, [args.bin, "chat", "--profile", "security", "--scope", args.scope], env)
        finally:
            os._exit(127)

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", args.rows, args.cols, 0, 0))

    buf = bytearray()
    snaps = {}

    def snapshot(name: str) -> None:
        if name in snaps:
            return
        path = f"{args.out}.stage-{name}.raw"
        with open(path, "wb") as fh:
            fh.write(bytes(buf))
        snaps[name] = path

    steps = [
        # (marker that must appear first, key to send once)
        (None, None),  # placeholder: the prompt goes in after the first paint
        ("plan:", "a"),
        ("this step", "c"),
        ("evidence: nmap", "\x03"),  # ctrl+c once the findings are on screen
    ]
    sent = [False] * len(steps)
    seen = set()
    deadline = time.time() + args.timeout
    started = time.time()

    def send(keys: str) -> None:
        os.write(fd, keys.encode())

    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
        text = plain(bytes(buf))

        # The prompt goes in once the interface has painted its input box.
        if not sent[0] and time.time() - started > 1.2 and "╭" in text:
            time.sleep(0.3)
            send("scan the host\r")
            sent[0] = True
            continue

        # A frame for each thing a screenshot is supposed to show.
        for name, marker in (("nmap", "23/tcp open (telnet)"),):
            if name not in seen and marker in text:
                seen.add(name)
                snapshot(name)

        for i, (marker, key) in enumerate(steps):
            if i == 0 or sent[i] or marker is None:
                continue
            if marker in text and sent[i - 1]:
                time.sleep(0.6)  # let the frame settle before answering
                snapshot({1: "plan", 2: "step", 3: "findings"}[i])
                send(key)
                sent[i] = True
                break

        if args.stop_on and args.stop_on in text:
            snapshot("stop")
            time.sleep(0.5)
            send("\x03")
            sent = [True] * len(sent)
            break

        if all(sent):
            # Give the app a moment to repaint after the quit key.
            time.sleep(0.8)
            break

    time.sleep(0.4)
    try:
        while True:
            r, _, _ = select.select([fd], [], [], 0.2)
            if not r:
                break
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf += chunk
    except OSError:
        pass

    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass

    with open(args.out, "wb") as fh:
        fh.write(bytes(buf))
    if args.text_out:
        with open(args.text_out, "w", encoding="utf-8") as fh:
            fh.write(plain(bytes(buf)))

    text = plain(bytes(buf))
    required = [
        ("the plan box was offered", "plan: 2 steps"),
        ("the step question was offered", "this step"),
        ("nmap reported the ssh port", "22/tcp open (ssh)"),
        ("nmap reported the telnet port", "23/tcp open (telnet)"),
        ("the findings table shows the evidence behind them", "evidence: nmap"),
        ("the http probe landed", "Acme admin"),
    ]
    if args.no_assert or args.stop_on:
        print(f"capture: {args.out} ({len(buf)} bytes, {args.cols}x{args.rows})")
        for name, path in snaps.items():
            print(f"  frame:   {path}")
        if args.stop_on and args.stop_on in text:
            i = text.rfind(args.stop_on)
            print("\naround " + repr(args.stop_on) + ":\n" + text[max(0, i - 1200):i + 1200])
        else:
            print("\nlast screen:\n" + text[-3000:])
        return 0

    missing = [label for label, needle in required if needle not in text]
    if "9000" in text:
        # It may appear in the scan output only as "not shown". What must not
        # happen is a stored finding for a filtered port.
        if re.search(r"9000/tcp open", text):
            missing.append("a filtered port was reported as open")

    print(f"capture: {args.out} ({len(buf)} bytes, {args.cols}x{args.rows})")
    for name, path in snaps.items():
        print(f"  frame:   {path}")
    for label, needle in required:
        ok = "ok  " if needle in text else "MISS"
        print(f"  {ok} {label}")
    if missing:
        print("\nmissing:")
        for m in missing:
            print("  - " + m)
        print("\nlast screen:\n" + text[-2500:])
        return 1
    print("\nall checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
