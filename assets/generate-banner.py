#!/usr/bin/env python3
"""Generate the VATES banner.

The wordmark is drawn as geometry, not set in a typeface: no font is installed
on a clean machine that resembles Roman inscriptional capitals, and a banner
whose letterforms depend on the viewer's font stack is not a banner. Proportions
follow the Trajan column -- thick stems against genuinely thin counter-diagonals,
bracketed serifs, a pointed V and A.

    python3 generate.py            # writes banner.svg
    # then rasterise, e.g.:
    chromium --headless --screenshot=banner.png --window-size=1600,500 \
             --force-device-scale-factor=2 file://$PWD/banner.svg

QVI VIDET QVOD LATET -- "who sees what lies hidden". V serves for U, as Roman
inscriptions cut it; the interpuncts separate words, which is what the Romans
used them for.
"""
import math
import re


H = 100.0
THICK = 11.6     # stem
THIN = 4.8       # the countering diagonal
ARM = 4.4        # horizontal arms


def P(pts):
    return "M " + " L ".join(f"{x:.2f},{y:.2f}" for x, y in pts) + " Z"


# ------------------------------------------------------------------- serifs
def serif_h(xa, xb, y, down=True, f=5.0, tip=2.5, br=11.0):
    """Horizontal serif: the flared, bracketed foot of a vertical terminal."""
    s = 1 if down else -1
    return (f"M {xa-f:.2f},{y:.2f} L {xb+f:.2f},{y:.2f} "
            f"L {xb+f*0.92:.2f},{y+s*tip:.2f} "
            f"Q {xb+1.2:.2f},{y+s*(tip+1.6):.2f} {xb:.2f},{y+s*br:.2f} "
            f"L {xa:.2f},{y+s*br:.2f} "
            f"Q {xa-1.2:.2f},{y+s*(tip+1.6):.2f} {xa-f*0.92:.2f},{y+s*tip:.2f} Z")


def serif_v(ya, yb, x, left=True, f=4.6, tip=2.3, br=10.0):
    """Vertical serif: the terminal of a horizontal arm."""
    s = -1 if left else 1
    return (f"M {x:.2f},{ya-f:.2f} L {x:.2f},{yb+f:.2f} "
            f"L {x+s*tip:.2f},{yb+f*0.92:.2f} "
            f"Q {x+s*(tip+1.4):.2f},{yb+1.2:.2f} {x+s*br:.2f},{yb:.2f} "
            f"L {x+s*br:.2f},{ya:.2f} "
            f"Q {x+s*(tip+1.4):.2f},{ya-1.2:.2f} {x+s*tip:.2f},{ya-f*0.92:.2f} Z")


# ------------------------------------------------------------------- letters
def V(w=92.0):
    apex = 46.0
    ml = apex / H                      # outer-left slope
    il_top, ir_top = THICK, w - THIN
    # inner edges run parallel to their outer edges; solve where they cross
    y = (ir_top - il_top) / (2 * ml)
    x = il_top + ml * y
    return [P([(0, 0), (apex, H), (w, 0), (ir_top, 0), (x, y), (il_top, 0)]),
            serif_h(0, THICK, 0, down=True),
            serif_h(w - THIN, w, 0, down=True)]


def A(w=92.0):
    apex = 46.0
    m = apex / H
    il_top, ir_top = apex + THIN, apex - THICK
    y = (il_top - ir_top) / (2 * m)
    x = il_top - m * y
    bar_y, bar_h = 70.0, 74.6
    return [P([(apex, 0), (0, H), (THIN, H), (x, y), (w - THICK, H), (w, H)]),
            P([(il_top - m*bar_y, bar_y), (ir_top + m*bar_y, bar_y),
               (ir_top + m*bar_h, bar_h), (il_top - m*bar_h, bar_h)]),
            serif_h(0, THIN, H, down=False),
            serif_h(w - THICK, w, H, down=False)]


def T(w=84.0):
    cx = w / 2
    sx0, sx1 = cx - THICK/2, cx + THICK/2
    return [P([(0, 0), (w, 0), (w, ARM), (sx1, ARM), (sx1, H), (sx0, H), (sx0, ARM), (0, ARM)]),
            serif_v(0, ARM, 0, left=False),
            serif_v(0, ARM, w, left=True),
            serif_h(sx0, sx1, H, down=False)]


def E(w=70.0):
    x0, x1 = 4.0, 4.0 + THICK
    top, mid, bot = 62.0, 52.0, 66.0
    my0, my1 = 50 - ARM/2, 50 + ARM/2
    return [P([(x0, 0), (top, 0), (top, ARM), (x1, ARM), (x1, my0), (mid, my0),
               (mid, my1), (x1, my1), (x1, H-ARM), (bot, H-ARM), (bot, H), (x0, H)]),
            serif_h(x0, x1, 0, down=True),
            serif_h(x0, x1, H, down=False),
            serif_v(0, ARM, top, left=True),
            serif_v(my0, my1, mid, left=True),
            serif_v(H-ARM, H, bot, left=True)]


def _sample(spine, n=400):
    p = [spine[0]] + list(spine) + [spine[-1]]
    pts = []
    segs = len(p) - 3
    for i in range(segs):
        p0, p1, p2, p3 = p[i], p[i+1], p[i+2], p[i+3]
        for j in range(n // segs):
            t = j / (n // segs)
            t2, t3 = t*t, t*t*t
            pts.append((
                0.5*(2*p1[0] + (-p0[0]+p2[0])*t + (2*p0[0]-5*p1[0]+4*p2[0]-p3[0])*t2
                     + (-p0[0]+3*p1[0]-3*p2[0]+p3[0])*t3),
                0.5*(2*p1[1] + (-p0[1]+p2[1])*t + (2*p0[1]-5*p1[1]+4*p2[1]-p3[1])*t2
                     + (-p0[1]+3*p1[1]-3*p2[1]+p3[1])*t3)))
    pts.append(spine[-1])
    return pts


def _ribbon(spine, wmin, wmax, n=400):
    """Variable-width offset along a spine — the S.

    Width is parameterised by ARC LENGTH, not by spline index. Catmull-Rom
    segments between unevenly spaced controls are not equal in length, so an
    index-based taper thickens the stroke in the wrong places and leaves a
    blunt spur where the curve runs fast.
    """
    pts = _sample(spine, n)
    N = len(pts)
    acc, total = [0.0], 0.0
    for i in range(1, N):
        total += math.hypot(pts[i][0]-pts[i-1][0], pts[i][1]-pts[i-1][1])
        acc.append(total)
    a, b = [], []
    for i, (x, y) in enumerate(pts):
        t = acc[i] / total
        px, py = pts[max(0, i-1)]
        qx, qy = pts[min(N-1, i+1)]
        tx, ty = qx - px, qy - py
        L = math.hypot(tx, ty) or 1.0
        nx, ny = -ty / L, tx / L
        hw = (wmin + (wmax - wmin) * math.sin(math.pi * t) ** 0.72) / 2
        a.append((x + nx*hw, y + ny*hw))
        b.append((x - nx*hw, y - ny*hw))
    return P(a + b[::-1]), (pts[0], pts[1], wmin/2), (pts[-1], pts[-2], wmin/2)


def _flare(term, ext=2.0, grow=1.28):
    """A flared terminal, so the S ends in a serif like its neighbours."""
    (x, y), (px, py), hw = term
    tx, ty = x - px, y - py
    L = math.hypot(tx, ty) or 1.0
    tx, ty = tx/L, ty/L               # points out of the stroke
    nx, ny = -ty, tx
    ox, oy = x + tx*ext, y + ty*ext
    return P([(x + nx*hw*1.05, y + ny*hw*1.05), (x - nx*hw*1.05, y - ny*hw*1.05),
              (ox - nx*hw*grow, oy - ny*hw*grow), (ox + nx*hw*grow, oy + ny*hw*grow)])


def S(w=66.0):
    # top bowl deliberately a shade smaller than the bottom, as the carvers cut it
    spine = [(55, 19), (45, 6), (29, 3), (14, 11), (12, 24), (21, 35),
             (35, 45), (48, 55), (54, 68), (49, 84), (32, 95), (15, 90), (8, 78)]
    body, t0, t1 = _ribbon(spine, 4.6, 12.6)
    return [body, _flare(t0), _flare(t1)]


GLYPHS = {"V": (V, 92.0), "A": (A, 92.0), "T": (T, 84.0), "E": (E, 70.0), "S": (S, 66.0)}


# --------------------------------------------------------------- composition


W, HC = 1600, 500
SCALE, TRACK = 1.70, 30.0

def xform(d, s, dx, dy):
    def f(m):
        x, y = float(m.group(1)), float(m.group(2))
        return f"{x*s+dx:.2f},{y*s+dy:.2f}"
    return re.sub(r"(-?\d+\.?\d*),(-?\d+\.?\d*)", f, d)

def word(wd, s, x0, y0):
    out, x = [], 0.0
    for ch in wd:
        fn, gw = GLYPHS[ch]
        for d in fn():
            out.append(xform(d, s, x0 + x*s, y0))
        x += gw + TRACK
    return out, (x - TRACK) * s

_, wpx = word("VATES", SCALE, 0, 0)
x0, y0 = (W - wpx)/2, 116
paths, _ = word("VATES", SCALE, x0, y0)
base = y0 + 100*SCALE

svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{HC}" viewBox="0 0 {W} {HC}">
<defs>
  <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0%" stop-color="#121820"/><stop offset="55%" stop-color="#0B0F14"/>
    <stop offset="100%" stop-color="#07090D"/></linearGradient>
  <radialGradient id="vig" cx="50%" cy="40%" r="70%">
    <stop offset="0%" stop-color="#2C3845" stop-opacity="0.5"/>
    <stop offset="100%" stop-color="#000" stop-opacity="0"/></radialGradient>
  <linearGradient id="stone" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0%" stop-color="#FDFAF3"/><stop offset="50%" stop-color="#EAE2D3"/>
    <stop offset="100%" stop-color="#C5B9A2"/></linearGradient>
  <filter id="lift" x="-20%" y="-20%" width="140%" height="140%">
    <feDropShadow dx="0" dy="5" stdDeviation="9" flood-color="#000" flood-opacity="0.6"/></filter>
</defs>
<rect width="{W}" height="{HC}" fill="url(#bg)"/>
<rect width="{W}" height="{HC}" fill="url(#vig)"/>
<g filter="url(#lift)" fill="url(#stone)">
{chr(10).join(f'  <path d="{d}"/>' for d in paths)}
</g>
<g stroke="#B08D4F" stroke-opacity="0.8">
  <line x1="{W/2-300}" y1="{base+60}" x2="{W/2-42}" y2="{base+60}" stroke-width="1.1"/>
  <line x1="{W/2+42}" y1="{base+60}" x2="{W/2+300}" y2="{base+60}" stroke-width="1.1"/></g>
<path d="M {W/2},{base+54} L {W/2+8},{base+60} L {W/2},{base+66} L {W/2-8},{base+60} Z" fill="#B08D4F"/>
<text x="{W/2}" y="{base+112}" text-anchor="middle" font-family="Liberation Serif, serif"
      font-size="32" letter-spacing="8" fill="#CCC3B2">QVI · VIDET · QVOD · LATET</text>
<text x="{W/2}" y="{base+154}" text-anchor="middle" font-family="Liberation Serif, serif"
      font-size="19" letter-spacing="3.5" font-style="italic" fill="#707C8A">who sees what lies hidden</text>
</svg>'''
open(__file__.rsplit("/",1)[0] + "/banner.svg","w").write(svg)
print("ok", round(wpx))
