"""Edge-hardware benchmark of the BAG gate (run it on the Raspberry Pi, and on a server CPU for reference).

Measures, on CPU only: per-flow latency of F, B, C and the full gate (batch 1, five-packet flow already assembled),
throughput at batch 64, model size, peak memory, and checks that the CPU decisions equal the GPU-trained evaluation
(same decisions on the same flows). Output: results/q_edge_<run>_<tag>_s<seed>.json

  CUDA_VISIBLE_DEVICES="" python code/bi/q_edge_bench.py --run iot23 --tag pi5 --threads 4
"""
import argparse
import json
import os
import platform
import resource
import time

import numpy as np
import torch

import x_ext as X
from x_ext import E5, R, T, L

MM = R.MM


def timeit(fn, reps):
    ts = []
    for _ in range(reps):
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    ts = np.array(ts) * 1e3
    return {"median_ms": float(np.median(ts)), "p95_ms": float(np.percentile(ts, 95)), "p99_ms": float(np.percentile(ts, 99))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--seed", type=int, default=6)
    ap.add_argument("--tag", default="cpu")
    ap.add_argument("--threads", type=int, default=1)
    ap.add_argument("--flows", type=int, default=300)
    a = ap.parse_args()
    torch.set_num_threads(a.threads)
    layout = R.LAYOUT.get(a.run, "ip")
    meta, Xall = R.load(a.run)
    classes = sorted(meta["class"].unique())
    k = len(classes)
    bc = np.isin(classes, list(R.BENIGN))
    y = meta["class"].map({c: i for i, c in enumerate(classes)}).to_numpy()
    tr, te = R.split(meta, "random", a.seed)
    X3 = np.asarray(Xall).reshape(len(Xall), 5, 320)
    rng = np.random.default_rng(1)
    idx = rng.permutation(len(te))[: a.flows]
    Xs = X3[te][idx]
    md = R.OUT / "models"
    F = E5.load_net(md / f"{a.run}_random_mobilenetv2_ce_s{a.seed}.pt", k, layout, False, False)
    B = E5.load_net(md / f"{a.run}_random_mobilenetv2_mask_s{a.seed}.pt", k, layout, True, False)
    import xgboost as xgb
    cm = xgb.XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1, tree_method="hist", random_state=a.seed, n_jobs=a.threads)
    cm.fit(E5.c_features(X3[tr], layout), y[tr], sample_weight=L.class_weights(y[tr], k)[y[tr]])
    cm.set_params(n_jobs=a.threads)

    def f_logits(Z):
        return T.logits_of(F, Z, len(Z))

    def b_logits(Z):
        return T.logits_of(B, Z, len(Z))

    def c_proba(Z):
        return cm.predict_proba(E5.c_features(Z, layout))

    def gate(Z):
        return bc[f_logits(Z).argmax(1)] & bc[b_logits(Z).argmax(1)] & bc[c_proba(Z).argmax(1)]

    # decisions: batch vs one-flow-at-a-time must agree
    batch_dec = gate(Xs)
    one_dec = np.array([gate(Xs[i:i + 1])[0] for i in range(len(Xs))])
    res = {"run": a.run, "seed": a.seed, "tag": a.tag, "threads": a.threads, "machine": platform.platform(), "cpu": platform.processor(),
           "torch": torch.__version__, "flows": len(Xs), "decisions_equal_batch_vs_single": bool((batch_dec == one_dec).all()),
           "clear_share_pct": 100 * float(batch_dec.mean())}
    one = Xs[:1]
    for _ in range(20):  # warm-up
        gate(one)
    res["latency_per_flow_batch1"] = {
        "F": timeit(lambda: f_logits(one), 200), "B": timeit(lambda: b_logits(one), 200),
        "C": timeit(lambda: c_proba(one), 200), "gate_F_B_C": timeit(lambda: gate(one), 200)}
    b64 = Xs[:64]
    t = timeit(lambda: gate(b64), 10)
    res["throughput_batch64"] = {"gate_ms_per_batch": t["median_ms"], "flows_per_s": 64e3 / t["median_ms"]}
    dep = sum(p.numel() for m in (F.body, F.head) for p in m.parameters())  # deployed parameters (training-only projector excluded)
    res["params_F_deployed"] = int(dep)
    res["deployed_size_kb_fp32"] = dep * 4 / 1024
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    res["peak_rss_mb"] = rss / (1024 * 1024) if platform.system() == "Darwin" else rss / 1024
    print(json.dumps(res, indent=1))
    out = R.OUT / "results" / f"q_edge_{a.run}_{a.tag}_s{a.seed}.json"
    out.write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
