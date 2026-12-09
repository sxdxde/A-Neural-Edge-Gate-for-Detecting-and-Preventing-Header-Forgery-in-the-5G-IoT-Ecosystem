"""Run on the RASPBERRY PI (CPU only). Uses the bundle made by export_edge_bundle.py.

  python code/pi/pi_bench.py --bundle edge_bundle_iot23 --tag pi5 --threads 4 [--sustain 120]
Measures: per-flow latency of F, B, C and the gate (batch 1, median / p95 / p99), throughput at batch 64, deployed
parameters and model size, resident memory, CPU temperature and clock before/after, whether the Pi's decisions equal the
server's, and how many header-forged malware flows an F-only gateway and the BAG gate let through.
Output: <bundle>/pi_<tag>.json
"""
import argparse, json, os, platform, resource, sys, time
from pathlib import Path
import os
os.environ.setdefault('OMP_NUM_THREADS', '4')
import numpy as np
import torch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bi"))
import x_ext as X
from x_ext import E5, R, T, L
import xgboost as xgb


def sysfs(path):
    try: return float(open(path).read().strip())
    except Exception: return None


def thermal():
    t = sysfs("/sys/class/thermal/thermal_zone0/temp"); f = sysfs("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
    return {"temp_c": None if t is None else t / 1000, "cpu_mhz": None if f is None else f / 1000}


def timeit(fn, reps):
    ts = []
    for _ in range(reps):
        t = time.perf_counter(); fn(); ts.append(time.perf_counter() - t)
    ts = np.array(ts) * 1e3
    return {"median_ms": float(np.median(ts)), "p95_ms": float(np.percentile(ts, 95)), "p99_ms": float(np.percentile(ts, 99))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", required=True); ap.add_argument("--tag", default="pi"); ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--sustain", type=int, default=0, help="seconds of continuous inference for the thermal test")
    a = ap.parse_args()
    torch.set_num_threads(a.threads)
    b = Path(a.bundle); meta = json.load(open(b / "meta.json"))
    layout, k = meta["layout"], meta["k"]; bc = np.load(b / "bc.npy")
    F = E5.load_net(b / "F.pt", k, layout, False, False); B = E5.load_net(b / "B.pt", k, layout, True, False)
    booster = xgb.Booster(); booster.load_model(str(b / "C.json")); booster.set_param({"nthread": a.threads, "predictor": "cpu_predictor"})
    Xc, Xf = np.load(b / "clean_X.npy"), np.load(b / "forged_X.npy")
    f_ = lambda Z: bc[T.logits_of(F, Z, len(Z)).argmax(1)]
    b_ = lambda Z: bc[T.logits_of(B, Z, len(Z)).argmax(1)]
    c_ = lambda Z: bc[booster.predict(xgb.DMatrix(E5.c_features(Z, layout), nthread=a.threads)).argmax(1)]
    gate = lambda Z: f_(Z) & b_(Z) & c_(Z)
    res = {"tag": a.tag, "threads": a.threads, "machine": platform.platform(), "machine_arch": platform.machine(), "torch": torch.__version__,
           "xgboost": xgb.__version__, "thermal_start": thermal(), "bundle": meta["run"]}
    # decisions vs server
    cg, cF = gate(Xc), f_(Xc)
    res["clean_flows"] = len(Xc)
    res["decisions_equal_server_clean_gate"] = float((cg == np.load(b / "clean_server_gate.npy")).mean() * 100)
    res["decisions_equal_server_clean_F"] = float((cF == np.load(b / "clean_server_F.npy")).mean() * 100)
    fg, fF = gate(Xf), f_(Xf)
    res["forged_flows"] = len(Xf)
    res["forged_cleared_pct"] = {"F_only_gateway": 100 * float(fF.mean()), "BAG_gateway": 100 * float(fg.mean())}
    res["forged_decisions_equal_server"] = {"F": float((fF == np.load(b / "forged_server_F.npy")).mean() * 100), "gate": float((fg == np.load(b / "forged_server_gate.npy")).mean() * 100)}
    # latency
    one = Xc[:1]
    for _ in range(20): gate(one)
    res["latency_per_flow_batch1"] = {"F": timeit(lambda: f_(one), 200), "B": timeit(lambda: b_(one), 200), "C": timeit(lambda: c_(one), 200), "gate": timeit(lambda: gate(one), 200)}
    b64 = Xc[:64]; t = timeit(lambda: gate(b64), 10)
    res["throughput_batch64"] = {"gate_ms_per_batch": t["median_ms"], "flows_per_s": 64e3 / t["median_ms"]}
    dep = sum(p.numel() for m in (F.body, F.head) for p in m.parameters())
    res["params_F_deployed"] = int(dep); res["deployed_size_kb_fp32_per_net"] = dep * 4 / 1024
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    res["peak_rss_mb"] = rss / (1024 * 1024) if platform.system() == "Darwin" else rss / 1024
    if a.sustain:
        t0 = time.time(); n = 0; temps = []
        while time.time() - t0 < a.sustain:
            gate(b64); n += 64
            if n % 640 == 0: temps.append(thermal())
        res["sustained"] = {"seconds": a.sustain, "flows": n, "flows_per_s": n / a.sustain, "thermal_samples": temps[:: max(1, len(temps) // 20)]}
    res["thermal_end"] = thermal()
    print(json.dumps(res, indent=1)); (b / f"pi_{a.tag}.json").write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
