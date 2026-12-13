"""The tray's status orbs (T219): one round, coloured picture per state, readable at 16 pixels on a light or a dark taskbar.

Each state has a colour AND a different shape inside the orb, so it still reads in greyscale and for anyone who cannot tell the
colours apart (design-system principle: colour confirms, shape tells):

    off      a hollow grey ring with a small dot      (nothing is on)
    probe    a ring with an amber orb that swells and shrinks   (the one state that moves: something is being tried)
    ok       a solid green orb with a highlight       (carrying traffic)
    warn     an amber orb with a dark bar through it  (carrying it slowly)
    fail     a red orb with a white cross             (failed)
    down     a grey orb with a white slash            (the background service did not answer)

Pure Python, no packages. Writes 64x64 PNGs into apps/dnet-tray/src-tauri/icons/tray/ under the names `tray_icon.rs` includes:
off, ok, warn, fail, down and probe-00 .. probe-11.

    python docs/design/icon/make_tray_orbs.py
"""
import math
import pathlib
import struct
import zlib

OUT = pathlib.Path(__file__).resolve().parents[3] / "apps" / "dnet-tray" / "src-tauri" / "icons" / "tray"
SIZE = 64
SS = 4  # samples per pixel side
C = SIZE / 2
R = 28.0  # the orb's radius

GREEN = (52, 211, 130)
GREEN_DARK = (24, 150, 92)
AMBER = (247, 168, 70)
AMBER_DARK = (205, 120, 28)
RED = (236, 82, 76)
RED_DARK = (178, 44, 42)
GREY = (150, 158, 174)
GREY_DARK = (96, 104, 120)
WHITE = (255, 255, 255)
INK = (50, 30, 8)


def mix(a, b, t):
    t = max(0.0, min(1.0, t))
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))


def seg_dist(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * vx + (py - ay) * vy) / (vx * vx + vy * vy)))
    return math.hypot(px - (ax + t * vx), py - (ay + t * vy))


def sphere(x, y, base, dark, radius=R):
    """The colour of a shaded orb at (x, y), or None outside it. Lit from the upper left."""
    d = math.hypot(x - C, y - C)
    if d > radius:
        return None
    shade = mix(base, dark, (d / radius) ** 2.2 * 0.85 + ((x - C) + (y - C)) / (radius * 4) * 0.35)
    hx, hy = C - radius * 0.34, C - radius * 0.40
    hl = max(0.0, 1.0 - math.hypot(x - hx, y - hy) / (radius * 0.55))
    return mix(shade, WHITE, hl * 0.55)


def rim(x, y, radius=R):
    """A thin dark edge so the orb stands out on a light taskbar: returns an alpha 0..1."""
    d = math.hypot(x - C, y - C)
    return max(0.0, 1.0 - abs(d - radius) / 1.6) * 0.55 if d > radius - 1.6 else 0.0


def render(fn):
    rows = []
    for py in range(SIZE):
        row = bytearray()
        for px in range(SIZE):
            ar = ag = ab = aa = 0.0
            for sy in range(SS):
                for sx in range(SS):
                    x = px + (sx + 0.5) / SS
                    y = py + (sy + 0.5) / SS
                    col, alpha = fn(x, y)
                    if alpha > 0:
                        ar += col[0] * alpha
                        ag += col[1] * alpha
                        ab += col[2] * alpha
                        aa += alpha
            n = SS * SS
            if aa > 0:
                row += bytes((int(ar / aa), int(ag / aa), int(ab / aa), int(255 * aa / n)))
            else:
                row += bytes((0, 0, 0, 0))
        rows.append(bytes(row))
    return rows


def write_png(path, rows):
    raw = b"".join(b"\x00" + r for r in rows)

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def with_edge(inner):
    """Wrap a shader so it gets the dark rim on top."""

    def shader(x, y):
        col, alpha = inner(x, y)
        edge = rim(x, y)
        if edge > 0:
            col = mix(col if alpha > 0 else (0, 0, 0), (0, 0, 0), edge)
            alpha = max(alpha, edge)
        return col, alpha

    return shader


def ring(x, y, outer, inner):
    d = math.hypot(x - C, y - C)
    return inner <= d <= outer


def off(x, y):
    # A hollow ring and a small dot: nothing is on.
    if ring(x, y, R, R - 6.5):
        return GREY, 1.0
    if math.hypot(x - C, y - C) <= 6.5:
        return GREY, 0.85
    return (0, 0, 0), 0.0


def ok(x, y):
    col = sphere(x, y, GREEN, GREEN_DARK)
    return (col, 1.0) if col else ((0, 0, 0), 0.0)


def warn(x, y):
    col = sphere(x, y, AMBER, AMBER_DARK)
    if col is None:
        return (0, 0, 0), 0.0
    if abs(y - C) <= 4.2 and abs(x - C) <= 15:
        return INK, 1.0
    return col, 1.0


def fail(x, y):
    col = sphere(x, y, RED, RED_DARK)
    if col is None:
        return (0, 0, 0), 0.0
    k = 10.5
    if min(seg_dist(x, y, C - k, C - k, C + k, C + k), seg_dist(x, y, C - k, C + k, C + k, C - k)) <= 3.6:
        return WHITE, 1.0
    return col, 1.0


def down(x, y):
    col = sphere(x, y, GREY, GREY_DARK)
    if col is None:
        return (0, 0, 0), 0.0
    if seg_dist(x, y, C - 17, C + 17, C + 17, C - 17) <= 3.8:
        return WHITE, 1.0
    return col, 1.0


def probe(step):
    swell = 0.5 - 0.5 * math.cos(2 * math.pi * step / 12)
    radius = 9.0 + 15.0 * swell

    def shader(x, y):
        if ring(x, y, R, R - 3.4):
            return AMBER, 1.0
        col = sphere(x, y, AMBER, AMBER_DARK, radius)
        if col:
            return col, 1.0
        return (0, 0, 0), 0.0

    return shader


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    states = {"off": off, "ok": ok, "warn": warn, "fail": fail, "down": down}
    for name, fn in states.items():
        shader = fn if name == "off" else with_edge(fn)
        write_png(OUT / f"{name}.png", render(shader))
    for step in range(12):
        write_png(OUT / f"probe-{step:02d}.png", render(probe(step)))
    print(f"wrote {5 + 12} pictures to {OUT}")


if __name__ == "__main__":
    main()
