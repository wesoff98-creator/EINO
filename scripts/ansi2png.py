#!/usr/bin/env python3
"""Render a captured terminal typescript to PNG frames, honestly: it only
reflows and colours what the program actually printed."""
import re, sys, unicodedata
from PIL import Image, ImageDraw, ImageFont

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
BG = (11, 11, 15)
FG = (216, 216, 224)
DIM = (122, 122, 136)
PAL = {
    31: (255, 107, 107), 32: (126, 231, 135), 33: (247, 162, 205),
    35: (174, 184, 248), 36: (89, 203, 220), 34: (141, 194, 231),
    37: (216, 216, 224),
    90: (122, 122, 136), 91: (255, 107, 107), 92: (126, 231, 135),
    93: (247, 162, 205), 94: (141, 194, 231), 95: (174, 184, 248),
    96: (89, 203, 220), 97: (236, 236, 244),
}

def xterm256(n):
    """The xterm 256-colour palette, so a 38;5;N frame renders in its real colour."""
    base = [
        (0, 0, 0), (128, 0, 0), (0, 128, 0), (128, 128, 0),
        (0, 0, 128), (128, 0, 128), (0, 128, 128), (192, 192, 192),
        (128, 128, 128), (255, 0, 0), (0, 255, 0), (255, 255, 0),
        (0, 0, 255), (255, 0, 255), (0, 255, 255), (255, 255, 255),
    ]
    if n < 16:
        return base[n]
    if n < 232:
        n -= 16
        r, g, b = n // 36, (n % 36) // 6, n % 6
        conv = lambda v: 0 if v == 0 else 55 + v * 40
        return (conv(r), conv(g), conv(b))
    v = 8 + (n - 232) * 10
    return (v, v, v)

OSC = re.compile(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)")
CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
SGR = re.compile(r"\x1b\[([0-9;]*)m")

def strip_other(s):
    s = OSC.sub("", s)
    s = SGR.sub("", s)
    s = CSI.sub("", s)
    return s.replace("\x1b", "")

def parse(text):
    """-> list of lines, each a list of (text, colour, dim, bold)."""
    lines, cur, state = [], [], {"fg": FG, "dim": False, "bold": False}
    i = 0
    text = OSC.sub("", text)
    while i < len(text):
        if text.startswith("\x1b[", i):
            m = re.match(r"\x1b\[([0-9;?]*)([ -/]*)([@-~])", text[i:])
            if not m:
                i += 1
                continue
            params, final = m.group(1), m.group(3)
            if final == "m":
                codes = [int(c) for c in params.split(";") if c != ""] or [0]
                k = 0
                while k < len(codes):
                    c = codes[k]
                    if c in (38, 48) and k + 2 < len(codes) and codes[k + 1] == 5:
                        state["fg"] = xterm256(codes[k + 2]); k += 3; continue
                    if c in (38, 48) and k + 4 < len(codes) and codes[k + 1] == 2:
                        state["fg"] = (codes[k + 2], codes[k + 3], codes[k + 4]); k += 5; continue
                    k += 1
                    if c == 0:
                        state = {"fg": FG, "dim": False, "bold": False}
                    elif c == 1:
                        state["bold"] = True
                    elif c == 2:
                        state["dim"] = True
                    elif c == 22:
                        state["dim"] = False
                        state["bold"] = False
                    elif c == 39:
                        state["fg"] = FG
                    elif c in PAL:
                        state["fg"] = PAL[c]
            i += m.end()
            continue
        if text.startswith("\x1b]", i):
            m = OSC.match(text, i)
            if m:
                i = m.end()
                continue
        ch = text[i]
        if ch == "\x1b":
            i += 1
            continue
        if ch == "\r":
            cur = []
            i += 1
            continue
        if ch == "\n":
            lines.append(cur)
            cur = []
            i += 1
            continue
        if ch == "\t":
            for _ in range(4):
                cur.append((" ", state["fg"], state["dim"], state["bold"]))
            i += 1
            continue
        if ch == "⟳":
            ch = "↻"  # not in DejaVuSansMono; same meaning, drawn honestly
        cur.append((ch, state["fg"], state["dim"], state["bold"]))
        i += 1
    if cur:
        lines.append(cur)
    return lines

def cellw(ch):
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1

def wrap(lines, width):
    out = []
    for line in lines:
        cells = []
        for (s, fg, dim, bold) in line:
            for ch in s:
                cells.append((ch, fg, dim, bold, cellw(ch)))
        row, w = [], 0
        for cell in cells:
            if w + cell[4] > width:
                out.append(row)
                row, w = [], 0
            row.append(cell)
            w += cell[4]
        out.append(row)
    return out

def render(rows, width, height, out_path, title):
    size = 15
    font = ImageFont.truetype(FONT, size)
    bold_font = ImageFont.truetype(BOLD, size)
    cw = int(round(font.getlength("M")))
    lh = 20
    pad = 14
    topbar = 26
    W = width * cw + pad * 2
    H = height * lh + pad * 2 + topbar
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W - 1, topbar], fill=(20, 20, 26))
    # The caption must never be clipped by the frame edge: a cut caption reads
    # as a clipped app line in the picture, which is a lie about the app.
    maxw = W - 2 * pad
    if font.getlength(title) > maxw:
        cut = title
        while cut and font.getlength(cut + "\u2026") > maxw:
            cut = cut[:-1]
        title = cut + "\u2026"
    d.text((pad, 6), title, font=font, fill=(150, 150, 166))
    for r, row in enumerate(rows[:height]):
        y = topbar + pad + r * lh
        x = pad
        for (ch, fg, dim, bold, wdt) in row:
            col = fg
            if dim and fg == FG:
                col = DIM
            f = bold_font if bold else font
            d.text((x, y), ch, font=f, fill=col)
            x += cw * wdt
    d.rectangle([0, topbar, W - 1, H - 1], outline=(38, 38, 48))
    img.save(out_path)
    return out_path

if __name__ == "__main__":
    src, width, height = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    title = sys.argv[4]
    out = sys.argv[5]
    start = int(sys.argv[6]) if len(sys.argv) > 6 else 0
    rows = wrap(parse(open(src, encoding="utf-8", errors="replace").read()), width)
    render(rows[start:start + height], width, height, out, title)
    print(f"{out}: {len(rows)} wrapped rows total, frame from {start}")
