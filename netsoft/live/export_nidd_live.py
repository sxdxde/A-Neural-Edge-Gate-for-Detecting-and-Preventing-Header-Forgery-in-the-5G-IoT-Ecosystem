"""Run on the lab server. Builds the 5G-NIDD live-replay traces and model bundle from the raw captures.

Flows: all benign seed-6 random-split TEST flows + the 2,000 malware test flows of R.attack_suite (the paper's sample).
Traces: clean (as recorded) and forged (attack b, per flow the first of 8 draws that F clears, else the last draw that
changed it). Packets are the recorded inner (GTP-U decapsulated) IP packets with their recorded spacing, limited to the
first 60 s and 500 packets of a flow. Addresses are renumbered per capture session (images zero them; sessions stay
separate devices). Within a session flows start in recorded order, spread evenly over --span seconds: start times are
COMPRESSED, spacing inside a flow is not. Forging rewrites the first five packets only (all the gate reads).
"""
import argparse, collections, inspect, json, os, shutil, sys
from multiprocessing import Pool
from pathlib import Path
import numpy as np
ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); ap.add_argument("--span", type=float, default=240); ap.add_argument("--seed", type=int, default=6)
a = ap.parse_args()
ROOT = Path.home() / "sud/cns"
for d in ("bi", "fiveg"): sys.path.insert(0, str(ROOT / "code" / d))
import convert as C
import q_replay as Q
import dpkt
OUT = Path(a.out); OUT.mkdir(parents=True, exist_ok=True); MAXP, MAXT = 500, 60.0
LOOK = {}


def asm():
    src = inspect.getsource(C.assemble).replace("def assemble(", "def assemble_live(")
    old = '            f["n"] += 1\n'; assert src.count(old) == 1
    src = src.replace(old, old + '            if "fid" not in f: f["fid"] = LOOKF(f)\n'
        f'            if f["fid"] is not None and len(f.setdefault("pk", [])) < {MAXP} and ts - f["ts_first"] <= {MAXT}: f["pk"].append((ts, bytes(ip[:p["total"]])))\n')
    C.LOOKF = lambda f: LOOK.get(Q.key_of(f["file"], f["ts_first"], f["proto"], f["src"], f["sport"], f["dst"], f["dport"]))
    exec(src, C.__dict__); return C.assemble_live


def one(name):
    fl = asm()([str(Q.PCAP / f"{name}_BS2.pcapng")], "inner")
    return [(f["fid"], f["n"], f["pk"]) for f in fl if f.get("fid") is not None]


def main():
    import x_ext as X
    from x_ext import E5, R, T, L
    import torch, xgboost as xgb
    run, layout = "nidd", "ip"; meta, Xall = R.load(run); classes = sorted(meta["class"].unique()); k = len(classes)
    bc = np.isin(classes, list(R.BENIGN)); y = meta["class"].map({c: i for i, c in enumerate(classes)}).to_numpy()
    tr, te = R.split(meta, "random", a.seed); X3 = np.asarray(Xall).reshape(len(Xall), 5, 320); Xte, yte = X3[te], y[te]; yb = bc[yte]
    md = R.OUT / "models"; fF, fB = md / f"{run}_random_mobilenetv2_ce_s{a.seed}.pt", md / f"{run}_random_mobilenetv2_mask_s{a.seed}.pt"
    F = E5.load_net(fF, k, layout, False, False); B = E5.load_net(fB, k, layout, True, False)
    cm = xgb.XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1, tree_method="hist", random_state=a.seed, n_jobs=16)
    cm.fit(E5.c_features(X3[tr], layout), y[tr], sample_weight=L.class_weights(y[tr], k)[y[tr]])
    b = OUT / "edge_bundle_nidd"; b.mkdir(exist_ok=True); shutil.copy(fF, b / "F.pt"); shutil.copy(fB, b / "B.pt"); cm.get_booster().save_model(str(b / "C.json")); np.save(b / "bc.npy", bc)
    (b / "meta.json").write_text(json.dumps({"run": run, "seed": a.seed, "layout": layout, "k": k, "classes": list(map(str, classes))}))
    def soft(z): z = np.exp(z - z.max(1, keepdims=True)); return z / z.sum(1, keepdims=True)
    def verd(Z):
        pF, pB, pC = soft(T.logits_of(F, Z, 1024)), soft(T.logits_of(B, Z, 1024)), cm.predict_proba(E5.c_features(Z, layout))
        cf, cb, cc = (bc[p.argmax(1)] for p in (pF, pB, pC)); return cf, cf & cb & cc, np.minimum(1 - pB[:, bc].sum(1), 1 - pC[:, bc].sum(1))
    forged, idx = R.attack_suite(Xte, yb, layout, a.seed)["b"]; orig = Xte[idx]
    Zf = orig.copy(); won = np.zeros(len(idx), bool); reach = np.zeros(len(idx), bool)
    for Z in forged:
        Z = np.asarray(Z).reshape(orig.shape); ch = (Z != orig).any((1, 2)); w = ch & ~won & verd(Z)[0]; l = ch & ~won & ~w
        Zf[l] = Z[l]; Zf[w] = Z[w]; won |= w; reach |= ch
    print("forged sample", len(idx), "reached", int(reach.sum()), "F cleared", int(won.sum()), flush=True)
    sel = np.concatenate([np.flatnonzero(yb), idx]); Xc = Xte[sel]; Xf = Xc.copy(); Xf[yb.sum():] = Zf
    vc, vf = verd(Xc), verd(Xf); mt = meta.iloc[te].iloc[sel].reset_index(drop=True)
    for i, r in enumerate(mt.itertuples(index=False)): LOOK[Q.key_of(r.file, r.ts_first, r.proto, r.src, r.sport, r.dst, r.dport)] = i
    with Pool(9) as p: got = [x for part in p.map(one, Q.FILES, chunksize=1) for x in part]
    print("selected", len(sel), "found in captures", len(got), flush=True)
    recs = {i: (n, pk) for i, n, pk in got}; sess = sorted(mt.file.unique()); amap = {s: {} for s in sess}; seen, stat = set(), collections.Counter(); lab = []; tr_ = {"clean": [], "forged": []}
    ETH = bytes.fromhex("0200000000020200000000010800")
    def mapped(s, ad):
        m = amap[s]; m.setdefault(ad, len(m) + 1); j = m[ad]; return bytes([10, 100 + sess.index(s), j >> 8, j & 255])
    for s in sess:
        ids = [i for i in mt.index[mt.file == s] if i in recs]; ids.sort(key=lambda i: recs[i][1][0][0]); keep = []
        for i in ids:
            r = mt.loc[i]; key = (s, int(r.proto), *sorted([(r.src, int(r.sport)), (r.dst, int(r.dport))]))
            if key in seen: stat["dropped_repeated_5tuple"] += 1; continue
            seen.add(key); keep.append(i)
        for q, i in enumerate(keep):
            n, pk = recs[i]; r = mt.loc[i]; t0 = (q + .5) / len(keep) * a.span; raws = {"clean": [], "forged": []}; ok = True
            for j, (ts, ip) in enumerate(pk):
                p = C.parse_ip(ip); base = bytearray(ip); base[12:16] = mapped(s, p["src"]); base[16:20] = mapped(s, p["dst"]); fr = bytearray(base)
                if j < 5:
                    if not np.array_equal(C.row_standard(bytes(base), C.parse_ip(bytes(base))), Xc[i, j]): ok = False
                    h = min(p["pay"], 80); new = Xf[i, j, :h].tobytes(); l4 = p["l4"]
                    for o in range(h):
                        if not (12 <= o < 20 or (p["proto"] in C.L4_PORTED and l4 <= o < l4 + 4)): fr[o] = new[o]
                    q2 = C.parse_ip(bytes(fr))
                    if q2 is None or not np.array_equal(C.row_standard(bytes(fr), q2), Xf[i, j]): ok = False
                raws["clean"].append(bytes(base)); raws["forged"].append(bytes(fr))
            if not ok: stat["dropped_image_mismatch"] += 1; continue
            for w in raws: tr_[w] += [(t0 + ts - pk[0][0], ETH + x) for (ts, _), x in zip(pk, raws[w])]
            S, D = (".".join(map(str, mapped(s, v))) for v in (r.src, r.dst)); m = i - int(yb.sum())
            lab.append({"key": [int(r.proto), S, int(r.sport), D, int(r.dport)], "session": s, "class": r["class"], "benign": bool(i < yb.sum()), "sent": len(pk), "total_recorded": n,
                "reached": bool(m >= 0 and reach[m]), "clean": {"F": bool(vc[0][i]), "bag": bool(vc[1][i]), "s": float(vc[2][i])}, "forged": {"F": bool(vf[0][i]), "bag": bool(vf[1][i]), "s": float(vf[2][i])}})
    for w, P in tr_.items():
        P.sort(key=lambda t: t[0])
        with open(OUT / f"nidd_{w}.pcap", "wb") as fh:
            wr = dpkt.pcap.Writer(fh, snaplen=65535)
            for ts, x in P: wr.writepkt(x, 1.7e9 + ts)
        print(w, "packets", len(P), "bytes", sum(len(x) for _, x in P), "duration", round(P[-1][0]), "max frame", max(len(x) for _, x in P), flush=True)
    (OUT / "nidd_labels.json").write_text(json.dumps(lab)); print("flows", len(lab), "benign", sum(l["benign"] for l in lab), dict(stat), "sent>5", sum(l["sent"] > 5 for l in lab), "sessions", len(sess), flush=True)


if __name__ == "__main__": main()
