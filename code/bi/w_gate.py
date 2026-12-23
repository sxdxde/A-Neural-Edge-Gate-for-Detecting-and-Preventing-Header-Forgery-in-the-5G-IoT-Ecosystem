"""Extension W (PREREG 2026-12-17): train FW, BW, CW on every full 5-packet window at offsets 0..4 and score rule W_4.
  python code/bi/w_gate.py --run nidd --seed 6 --data /tmp/cs24_w    -> results/w_gate_<run>_s<seed>.json"""
import argparse, json, time
from pathlib import Path
import numpy as np, torch
import x_ext as X
from x_ext import E5, R, T, L
import yfa as Y
import xgboost as xgb
Q, NR, D = 4, 9, 8


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--run", required=True); ap.add_argument("--seed", type=int, required=True); ap.add_argument("--data", required=True); ap.add_argument("--epochs", type=int, default=T.EPOCHS); ap.add_argument("--tag", default=""); a = ap.parse_args()
    if L.DEVICE == "cuda": torch.cuda.set_per_process_memory_fraction(0.075)
    t0 = time.time(); meta, Xall = R.load(a.run); classes = sorted(meta["class"].unique()); k = len(classes); bc = np.isin(classes, list(R.BENIGN))
    y = meta["class"].map({c: i for i, c in enumerate(classes)}).to_numpy(); tr, te = R.split(meta, "random", a.seed); w = np.load(Path(a.data) / f"{a.run}_w.npz"); rows, n, av = w["rows"], w["n"], w["avail"]
    assert np.array_equal(rows[:, :5], np.asarray(Xall).reshape(len(Xall), 5, 320))
    g, nh, ng = R.host_groups(meta, tr, classes)
    XT, yT, gT = [rows[tr][:, :5]], [y[tr]], [g]
    for o in range(1, Q + 1):
        m = av[tr] & (n[tr] >= o + 5); XT.append(rows[tr][m][:, o:o + 5]); yT.append(y[tr][m]); gT.append(g[m])
    XT, yT, gT = np.concatenate(XT), np.concatenate(yT), np.concatenate(gT); print(a.run, a.seed, "train flows", len(tr), "windows", len(XT), flush=True)
    md = R.OUT / "models"; name = lambda l, t="": md / f"{a.run}_random_mobilenetv2_{l}{t}_s{a.seed}.pt"; secs = {}
    def cmodel(Xc, yc):
        m = xgb.XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1, tree_method="hist", random_state=a.seed, n_jobs=16)
        m.fit(E5.c_features(Xc, "ip"), yc, sample_weight=L.class_weights(yc, k)[yc]); return m
    fams = {"paper": (E5.load_net(name("ce"), k, "ip", False, False), E5.load_net(name("mask"), k, "ip", True, False), cmodel(rows[tr][:, :5], y[tr]))}
    nets = []
    for l, blind in (("ce", False), ("mask", True)):
        net = R.MaskedNet("mobilenetv2", k, "ip", blind).to(L.DEVICE); secs[l] = round(R.fit(net, XT, yT, gT, nh, ng, l, a.seed, epochs=a.epochs, log=lambda s: print(s, flush=True))); torch.save(net.state_dict(), name(l, "_w" + a.tag)); nets.append(net.eval())
    fams["W"] = (nets[0], nets[1], cmodel(XT, yT))
    Xte, yb = rows[te][:, :5], bc[y[te]]; suite = R.attack_suite(Xte, yb, "ip", a.seed); rt, nt, at = rows[te], n[te], av[te]
    ben = np.flatnonzero(yb & at); res = {"run": a.run, "seed": a.seed, "train_windows": int(len(XT)), "train_seconds": secs, "benign_test": int(yb.sum()), "benign_test_matched": int(len(ben)), "malware_test_ge5": int((~yb & at & (nt >= 5)).sum()),
        "windows_judged_per_benign_flow": float(np.mean([1 + sum(nt[i] >= o + 5 for o in range(1, Q + 1)) for i in ben])), "fam": {}}
    for fam, (F, B, C) in fams.items():
        def verd(Z):
            f = bc[T.logits_of(F, Z, 1024).argmax(1)]; b = bc[T.logits_of(B, Z, 1024).argmax(1)] & bc[C.predict_proba(E5.c_features(Z, "ip")).argmax(1)]; return f, b
        def judge(r, cnt):
            """clear matrices [N, Q+1] of F and of B&C; windows that are not full count as clear, offset 0 is always judged"""
            f = np.ones((len(r), Q + 1), bool); b = f.copy()
            for o in range(Q + 1):
                m = np.ones(len(r), bool) if o == 0 else cnt >= o + 5
                if m.any(): f[m, o], b[m, o] = verd(r[m][:, o:o + 5])
            return f, b
        f, b = judge(rt[ben], nt[ben]); z = f & b; out = {"benign_recall_first_window": 100 * float(z[:, 0].mean()), "benign_recall_W": {q: 100 * float(z[:, :q + 1].all(1).mean()) for q in range(Q + 1)}, "benign_recall_first_window_all_test": 100 * float(np.logical_and(*verd(Xte[yb])).mean())}
        mal = np.flatnonzero(~yb & at); f, b = judge(rt[mal], nt[mal]); lg = nt[mal] >= 5
        cp = lambda v: {"cleared": int(v.sum()), "n": int(len(v)), "cp95_upper_pct": 100 * Y.cp_upper(int(v.sum()), len(v), Y.ALPHA)}
        out["malware_cleared_clean"] = {"first_window": 100 * float((f & b)[:, 0].mean()), "W": 100 * float((f & b).all(1).mean())}; out["blind_miss_window0_all"], out["blind_miss_window0_ge5"] = cp(b[:, 0]), cp(b[lg, 0]); exc = 0; out["header"] = {}
        for atk, (forged, idx) in suite.items():
            orig = Xte[idx]; ok = at[idx]; W = np.zeros(len(idx), bool); W0 = W.copy(); hit = W.copy(); viol = 0; b0 = verd(orig)[1]
            for Z in forged:
                Z = np.asarray(Z).reshape(orig.shape); ch = (Z != orig).any((1, 2)); f, b = judge(np.concatenate([Z, rt[idx][:, 5:]], 1), nt[idx]); W |= ch & (f & b).all(1); W0 |= ch & (f & b)[:, 0]; hit |= ch; viol += int((b[:, 0] != b0).sum())
            h = hit & ok; bd = 100 * float(b0[h].mean()); c = 100 * float(W[h].mean()); exc += c > bd + 1e-9; out["header"][atk] = {"reached": int(h.sum()), "W": c, "first_window": 100 * float(W0[h].mean()), "bound": bd, "blind_verdict_changes": viol}
        fa, idx = suite["a"]; s = at[idx] & (nt[idx] >= 5); idx = idx[s]; base = np.concatenate([np.asarray(fa[0]).reshape(-1, 5, 320)[s], rt[idx][:, 5:]], 1); cnt = nt[idx]; b0 = verd(Xte[idx])[1]; bd = 100 * float(b0.mean())
        for kind in ("decoy", "decoy_random_position"):
            rng = np.random.default_rng(9100 + a.seed); out[kind] = {}
            for q in range(1, Q + 1):
                pool = ben[nt[ben] >= q]; W = np.zeros(len(idx), bool); W0 = W.copy()
                for d in range(D):
                    dn = pool[rng.integers(0, len(pool), len(idx))]; st = np.zeros(len(idx), int) if kind == "decoy" else (rng.random(len(idx)) * (np.minimum(nt[dn], NR) - q + 1)).astype(int)
                    dec = rt[dn][np.arange(len(idx))[:, None], st[:, None] + np.arange(q)]; f, b = judge(np.concatenate([dec, base], 1)[:, :NR], np.minimum(cnt + q, 10 ** 6)); W |= (f & b).all(1); W0 |= (f & b)[:, 0]
                c = 100 * float(W.mean()); exc += c > bd + 1e-9; out[kind][q] = {"n": int(len(idx)), "W": c, "first_window": 100 * float(W0.mean()), "bound": bd}
        out["bound_exceedances"] = int(exc); res["fam"][fam] = out
        print(fam, "benign", round(out["benign_recall_first_window"], 2), {q: round(v, 2) for q, v in out["benign_recall_W"].items()}, "decoy", {q: (round(v["first_window"], 2), round(v["W"], 2)) for q, v in out["decoy"].items()}, "hdr", {t: (round(v["W"], 2), round(v["bound"], 2)) for t, v in out["header"].items()}, "exceed", exc, "miss", out["blind_miss_window0_ge5"], flush=True)
    res["seconds"] = round(time.time() - t0); (R.OUT / "results" / f"w_gate_{a.run}_s{a.seed}{a.tag}.json").write_text(json.dumps(res, indent=1, default=float)); print("SAVED", res["seconds"], flush=True)


if __name__ == "__main__": main()
