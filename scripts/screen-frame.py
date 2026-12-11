#!/usr/bin/env python3
"""Take the screen out of a terminal capture: the last full repaint, only.

The TUI redraws the whole screen each frame, starting at the home position. A
capture is therefore a stack of frames, and the screen a person saw is the last
one. This prints that frame so it can be rendered as a picture of the screen
rather than a scrollback of every spinner tick.
"""
import re
import sys

HOME = re.compile(rb"\x1b\[H")


def frames(raw: bytes) -> list:
    parts = HOME.split(raw)
    return parts[1:] if len(parts) > 1 else parts


def main() -> int:
    src, out = sys.argv[1], sys.argv[2]
    which = int(sys.argv[3]) if len(sys.argv) > 3 else -1
    raw = open(src, "rb").read()
    fs = frames(raw)
    if not fs:
        print(f"{src}: no frame in the capture", file=sys.stderr)
        return 1
    frame = fs[which]
    with open(out, "wb") as fh:
        fh.write(b"\x1b[H" + frame)
    print(f"{out}: frame {which} of {len(fs)} ({len(frame)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
