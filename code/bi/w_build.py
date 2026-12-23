"""Extension W: first 9 packet rows of every flow of nidd / 5gad2022, matched to the raw captures.
  python code/bi/w_build.py --run nidd --out /tmp/cs24_w    -> <out>/<run>_w.npz  rows [N,9,320] uint8, n [N], avail [N]"""
import argparse, collections, sys
from multiprocessing import Pool
from pathlib import Path
import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fiveg"))
import convert as C
NR = 9; C.PACKETS = NR
ROOT = Path.home() / "sud/cns"; RAW5 = ROOT / "data/raw/5gad"; BS2 = ROOT / "data/raw/5gnidd/pcap/BS2"


def ii(v):
    try: return int(float(v))
    except (TypeError, ValueError): return 0


def job(a):
    path, layout, want = a; out = []; idx = collections.defaultdict(list)
    for key, ts, i in want: idx[key].append((ts, i))
    for f in C.assemble([path], layout):
        for ts, i in idx.get((f["proto"], f["src"], f["sport"], f["dst"], f["dport"]), []):
            if abs(f["ts_first"] - ts) < 1e-3: out.append((i, f["n"], np.stack(f["rows"]))); break
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--run", required=True); ap.add_argument("--out", required=True); a = ap.parse_args()
    import run as R
    meta, X = R.load(a.run); X = np.asarray(X).reshape(len(meta), 5, 320); g = collections.defaultdict(list)
    for i, r in enumerate(meta.itertuples(index=False)):
        cap = r.file if a.run == "nidd" else r.capture
        g[cap].append(((ii(r.proto), str(r.src), ii(r.sport), str(r.dst), ii(r.dport)), float(r.ts_first), i))
    jobs = []
    for cap, want in g.items():
        if a.run == "nidd": p, lay = [BS2 / cap], "inner"
        else:
            kind, name = cap.split("__", 1); lay = "outer"
            p = (sorted(RAW5.glob(f"Attacks/{name}/allcap_{name}*.pcapng")) or sorted(RAW5.glob(f"Attacks/{name}/locap_{name}*.pcapng"))) if kind == "Attacks" else list(RAW5.glob(f"{kind}/{name}.pcapng"))
        if p and p[0].exists(): jobs.append((str(p[0]), lay, want))
        else: print("no raw capture", cap, len(want), flush=True)
    rows = np.zeros((len(meta), NR, 320), np.uint8); n = np.zeros(len(meta), int); av = np.zeros(len(meta), bool); bad = 0
    with Pool(8) as P:
        for res in P.imap_unordered(job, jobs):
            for i, k, r in res:
                z = np.zeros((NR, 320), np.uint8); z[:len(r)] = r
                if not np.array_equal(z[:5], X[i]): bad += 1; continue
                rows[i], n[i], av[i] = z, k, True
    rows[~av, :5] = X[~av]; n[~av] = X[~av].any(2).sum(1)
    Path(a.out).mkdir(parents=True, exist_ok=True); np.savez_compressed(Path(a.out) / f"{a.run}_w.npz", rows=rows, n=n, avail=av)
    cls = meta["class"].to_numpy(); print(a.run, "flows", len(meta), "matched", int(av.sum()), "image mismatch", bad, {c: f"{int(av[cls == c].sum())}/{int((cls == c).sum())}" for c in np.unique(cls)}, "n>=6:", int((n[av] >= 6).sum()))


if __name__ == "__main__": main()
