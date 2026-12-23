"""Rebuild replayable packets from the flow images of an edge bundle (needs convert.py on the path).

The image keeps each packet's header (addresses and ports zeroed) and first 240 payload bytes, so a packet with fresh
addresses/ports and zero padding up to its IP length gives back exactly the same image. Only flows with five real
packets are used: the gate decides at packet five. --tail adds SYNTHETIC follow-on packets (copies of packet five) so
that enforcement is visible. Every flow is sent in one direction (the bundle does not store packet directions).
"""
import argparse, json, struct, sys
from pathlib import Path
import numpy as np, dpkt

ap = argparse.ArgumentParser()
ap.add_argument("--bundle", required=True); ap.add_argument("--code", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--tail", type=int, default=15); ap.add_argument("--gap", type=float, default=0.05); ap.add_argument("--rate", type=float, default=10, help="new flows per second")
a = ap.parse_args()
sys.path.insert(0, str(Path(a.code) / "fiveg"))
import convert as C
b = Path(a.bundle); ETH = bytes.fromhex("02000000000202000000000108 00".replace(" ", ""))
pk, lab, skipped = [], [], {"short": 0, "not_exact": 0}
rng = np.random.default_rng(0); jobs = []
for name in ("clean", "forged"):
    X = np.load(b / f"{name}_X.npy"); sF = np.load(b / f"{name}_server_F.npy"); sG = np.load(b / f"{name}_server_gate.npy")
    ben = np.load(b / "clean_is_benign.npy") if name == "clean" else np.zeros(len(X), bool)
    jobs += [(name, i, X[i], bool(ben[i]), bool(sF[i]), bool(sG[i])) for i in range(len(X))]
n = 0
for j in rng.permutation(len(jobs)):
    name, i, x, ben, sF, sG = jobs[j]
    if not x.any(1).all(): skipped["short"] += 1; continue
    fid = n + 1; src = bytes([10, 1, fid >> 8, fid & 255]); dst = bytes([172, 16, fid >> 8, fid & 255]); pts = struct.pack("!HH", 20000 + fid, 80)
    raws, ok = [], True
    for row in x:
        ihl = (row[0] & 15) * 4; proto = row[9]; tot = struct.unpack("!H", row[2:4].tobytes())[0]
        l4h = {6: (row[ihl + 12] >> 4) * 4 if ihl + 12 < 80 else 0, 17: 8, 1: 8}.get(int(proto), 0); h = int(ihl + l4h)
        hdr = bytearray(row[:h].tobytes()); hdr[12:16] = src; hdr[16:20] = dst
        if proto in (6, 17): hdr[ihl:ihl + 4] = pts
        raw = (bytes(hdr) + row[80:320].tobytes())[:max(tot, h)]; raw += bytes(max(0, tot - len(raw)))
        p = C.parse_ip(raw)
        if h > 80 or tot > 8900 or p is None or not np.array_equal(C.row_standard(raw, p), row): ok = False; break
        raws.append(raw)
    if not ok: skipped["not_exact"] += 1; continue
    t0 = n / a.rate
    for q, raw in enumerate(raws + [raws[-1]] * a.tail): pk.append((t0 + q * a.gap, ETH + raw))
    lab.append({"src": ".".join(map(str, src)), "set": name, "idx": int(i), "benign": ben, "server_F_clear": sF, "server_gate_clear": sG, "sent": 5 + a.tail}); n += 1
pk.sort(key=lambda t: t[0])
with open(a.out, "wb") as f:
    w = dpkt.pcap.Writer(f, snaplen=65535)
    for ts, raw in pk: w.writepkt(raw, 1.7e9 + ts)
Path(a.out).with_suffix(".json").write_text(json.dumps(lab))
print(f"{n} flows, {len(pk)} packets; skipped {skipped}; forged {sum(l['set']=='forged' for l in lab)}, benign {sum(l['benign'] for l in lab)}")
