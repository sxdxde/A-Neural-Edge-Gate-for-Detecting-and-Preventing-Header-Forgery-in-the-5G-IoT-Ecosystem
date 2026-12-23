"""Re-typeset the small text of Fig. 1 (sharper, larger) and correct the capture point. Source: fig_arch_before_retext.png"""
from PIL import Image, ImageDraw, ImageFont
import numpy as np
im = Image.open("figs/fig_arch_before_retext.png").convert("RGB"); K = im.width / 1800; A = np.array(im)
P = "/System/Library/Fonts/Supplemental/"; FN = {"r": "Arial.ttf", "b": "Arial Bold.ttf", "i": "Arial Italic.ttf", "z": "Arial Bold Italic.ttf"}
def font(s, z): return ImageFont.truetype(P + FN[s], z)
def fill(x0, y0, x1, y1):
    x0, y0, x1, y1 = (int(round(v * K)) for v in (x0, y0, x1, y1)); n = x1 - x0
    L = np.median(A[y0:y1, x0:x0 + 8].reshape(-1, 3), 0); R = np.median(A[y0:y1, x1 - 8:x1].reshape(-1, 3), 0)
    A[y0:y1, x0:x1] = (L + (R - L) * np.linspace(0, 1, n)[:, None]).round().astype(np.uint8)
def width(runs, z): return sum(font(s, int(z * (.68 if sub else 1))).getlength(t) for t, s, sub in runs)
jobs = []
def text(cx, cy, lines, maxw, size, col=(0, 0, 0), gap=1.2):
    """lines: list of runs [(text, style, is_subscript)]; size in px of the final image, shrunk to fit maxw"""
    for l in lines:
        while width(l, size) > maxw * K: size -= 1
    h = size * gap; y = cy * K - h * (len(lines) - 1) / 2
    for l in lines: jobs.append((cx * K, y, l, size, col)); y += h
r = lambda t: [(t, "r", 0)]; b = lambda t: [(t, "b", 0)]; it = lambda t: [(t, "i", 0)]
def box(x0, y0, x1, y1, lines, size=43, pad=7):
    fill(x0 + pad, y0 + 5, x1 - pad, y1 - 5); text((x0 + x1) / 2, (y0 + y1) / 2, lines, x1 - x0 - 2 * pad, size)
box(187, 73, 364, 121, [r("Attacker rewrites"), r("editable header fields")], 46)
fill(190, 134, 272, 178); text(231, 157, [r("first"), r("5 packets")], 90, 41)
box(26, 158, 178, 260, [b("Packet capture"), r("N6 link"), r("behind UPF")])
box(286, 158, 434, 258, [b("Flow image"), r("5 × 320 B →"), r("40 × 40")])
fill(110, 376, 222, 416); text(163, 396, [b("Recorded"), b("view")], 110, 38)
fill(236, 376, 392, 416); text(317, 396, [r("Blind view, sender-"), r("editable bytes zeroed")], 152, 38)
box(565, 86, 786, 165, [b("Full model ") + [("F", "z", 0)], r("MobileNetV2,"), r("reads all bytes")])
box(565, 196, 785, 271, [b("Blind model ") + [("B", "z", 0)], r("same network,"), r("editable bytes zeroed")])
box(564, 320, 789, 403, [b("Length model ") + [("C", "z", 0)], r("XGBoost,"), r("packet lengths")])
box(1069, 187, 1233, 285, [b("BAG"), r("Clear a flow only if"), [("F", "i", 0), (", ", "r", 0), ("B", "i", 0), (" and ", "r", 0), ("C", "i", 0), (" all agree", "r", 0)]])
fill(1062, 308, 1236, 356); text(1148, 332, [it("Headers may convict,"), it("never acquit")], 168, 41)
fill(1366, 246, 1483, 292); text(1424, 268, [b("Blind score"), [("s", "i", 0), (" = min(", "r", 0), ("P", "i", 0), ("B", "i", 1), (", ", "r", 0), ("P", "i", 0), ("C", "i", 1), (")", "r", 0)]], 118, 40)
box(1576, 100, 1778, 171, [b("ALLOW"), r("BAG clears the flow")], 43, 16)
box(1576, 201, 1778, 271, [b("RESTRICT"), r("rate-limit and mirror")], 43, 16)
box(1576, 302, 1778, 373, [b("BLOCK"), [("s", "i", 0), (" ≥ ", "r", 0), ("τ", "i", 0), (" (certified)", "r", 0)]], 43, 16)
fill(1362, 406, 1730, 440); text(1546, 423, [[("τ", "i", 0), (" chosen so false blocks ≤ 1% (Clopper-Pearson)", "i", 0)]], 380, 41)
o = Image.fromarray(A); d = ImageDraw.Draw(o)
for cx, cy, l, z, col in jobs:
    x = cx - width(l, z) / 2
    for t, s, sub in l:
        f = font(s, int(z * (.68 if sub else 1))); d.text((x, cy + (z * .28 if sub else 0) + z * .34), t, font=f, fill=col, anchor="ls"); x += f.getlength(t)
o.save("figs/fig_arch.png", dpi=(537, 537)); o.resize((1800, int(o.height / K))).save("/private/tmp/claude-501/s/952305087454/scratchpad/arch2.png"); print(sorted({j[3] for j in jobs}))
