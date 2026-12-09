"""Run on the SERVER. Builds a self-contained bundle for the Raspberry Pi: deployed models F, B, C, 300 clean flows,
300 header-forged malware flows (attack b: best of 8 donor draws against F), and the server's own decisions on them.

  CUDA_VISIBLE_DEVICES="" python code/pi/export_edge_bundle.py --run iot23 --seed 6
Output: results/edge_bundle_<run>/   (copy it, plus code/, to the Pi)
"""
import argparse, json, shutil, sys
from pathlib import Path
import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bi"))
import x_ext as X
from x_ext import E5, R, T, L

MM = R.MM


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--seed", type=int, default=6)
    ap.add_argument("--n", type=int, default=300)
    a = ap.parse_args()
    layout = R.LAYOUT.get(a.run, "ip")
    meta, Xall = R.load(a.run)
    classes = sorted(meta["class"].unique()); k = len(classes)
    bc = np.isin(classes, list(R.BENIGN))
    y = meta["class"].map({c: i for i, c in enumerate(classes)}).to_numpy()
    tr, te = R.split(meta, "random", a.seed)
    X3 = np.asarray(Xall).reshape(len(Xall), 5, 320)
    Xte, ybt = X3[te], bc[y[te]]
    md = R.OUT / "models"
    fF, fB = md / f"{a.run}_random_mobilenetv2_ce_s{a.seed}.pt", md / f"{a.run}_random_mobilenetv2_mask_s{a.seed}.pt"
    F = E5.load_net(fF, k, layout, False, False); B = E5.load_net(fB, k, layout, True, False)
    import xgboost as xgb
    cm = xgb.XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1, tree_method="hist", random_state=a.seed, n_jobs=8)
    cm.fit(E5.c_features(X3[tr], layout), y[tr], sample_weight=L.class_weights(y[tr], k)[y[tr]])
    out = R.OUT / "results" / f"edge_bundle_{a.run}"; out.mkdir(parents=True, exist_ok=True)
    cm.get_booster().save_model(str(out / "C.json"))
    shutil.copy(fF, out / "F.pt"); shutil.copy(fB, out / "B.pt")
    booster = xgb.Booster(); booster.load_model(str(out / "C.json"))

    def decisions(Z):
        pf = T.logits_of(F, Z, 256).argmax(1); pb = T.logits_of(B, Z, 256).argmax(1)
        pc = booster.predict(xgb.DMatrix(E5.c_features(Z, layout))).argmax(1)
        return bc[pf], bc[pb], bc[pc]

    rng = np.random.default_rng(11)
    idx = rng.permutation(len(Xte))[: a.n]
    Xc = Xte[idx]
    cf, cb, cc = decisions(Xc)
    # forged malware: per flow the best of 8 donor draws against F (attack b)
    mal = np.flatnonzero(~ybt); samp = rng.permutation(mal)[: a.n]
    Xs = Xte[samp]; donors = Xte[ybt]
    best = Xs.copy(); won = np.zeros(len(Xs), bool)
    for d in range(8):
        r2 = np.random.default_rng(300 + d)
        chosen = MM.choose_donors(Xs, donors, r2)
        Z = MM.apply_mimicry(Xs, donors, chosen, MM.STACK)
        ok = (chosen >= 0) & ~won
        f_clear = bc[T.logits_of(F, Z, 256).argmax(1)]
        take = ok & f_clear
        best[take] = Z[take]; won |= take
        if not won.all(): best[(ok & ~won)] = Z[(ok & ~won)]
    ff, fb, fc = decisions(best)
    np.save(out / "clean_X.npy", Xc.astype(np.uint8)); np.save(out / "clean_is_benign.npy", ybt[idx])
    np.save(out / "clean_server_F.npy", cf); np.save(out / "clean_server_gate.npy", cf & cb & cc)
    np.save(out / "forged_X.npy", best.astype(np.uint8))
    np.save(out / "forged_server_F.npy", ff); np.save(out / "forged_server_gate.npy", ff & fb & fc)
    np.save(out / "bc.npy", bc)
    (out / "meta.json").write_text(json.dumps({"run": a.run, "seed": a.seed, "layout": layout, "k": int(k), "classes": [str(c) for c in classes],
        "clean_flows": int(len(Xc)), "forged_flows": int(len(best)),
        "server": {"clean_gate_clear_pct": 100 * float((cf & cb & cc).mean()), "forged_F_clear_pct": 100 * float(ff.mean()), "forged_gate_clear_pct": 100 * float((ff & fb & fc).mean())}}, indent=1))
    print(json.dumps(json.load(open(out / "meta.json"))["server"]))
    print("bundle in", out)


if __name__ == "__main__":
    main()
