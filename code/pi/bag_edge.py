"""SKELETON, NOT TESTED ON A RASPBERRY PI. Inline BAG gateway: chunked capture -> flow images -> F, B, C -> nftables actions.

Design (matches the paper's replay semantics): the first five packets of every flow pass while BAG reads them. When a
flow's fifth packet has been seen, the gate decides: allow (nothing to do), block (add the flow to a drop set), restrict
(add it to a rate-limited set). The flow image comes from the project's own assembler (code/fiveg/convert.py) so the Pi
sees exactly the images the models were trained on.

Setup on the Pi (once):
  sudo nft add table inet bag
  sudo nft add set inet bag blocked   '{ type ipv4_addr . ipv4_addr . inet_proto . inet_service . inet_service; timeout 60s; }'
  sudo nft add set inet bag restricted '{ type ipv4_addr . ipv4_addr . inet_proto . inet_service . inet_service; timeout 60s; }'
  sudo nft add chain inet bag forward '{ type filter hook forward priority 0; }'
  sudo nft add rule inet bag forward ip saddr . ip daddr . meta l4proto . th sport . th dport @blocked drop
  sudo nft add rule inet bag forward ip saddr . ip daddr . meta l4proto . th sport . th dport @restricted limit rate over 50/second drop
Capture in one-second chunks:
  sudo tcpdump -i br0 -G 1 -w '/tmp/chunk_%s.pcap' -z ./on_chunk.sh   # or poll the directory

  python bag_edge.py --run iot23 --watch /tmp --tau 0.9 --dry-run     # prints the nft commands instead of running them
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bi"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fiveg"))
import convert as C          # flow assembler used to build the training images
import x_ext as X            # loads F, B, C exactly as the experiments do
from x_ext import E5, R, T, L


def load_models(run, seed, tau):
    layout = R.LAYOUT.get(run, "ip")
    meta, Xall = R.load(run)
    classes = sorted(meta["class"].unique())
    k = len(classes)
    bc = np.isin(classes, list(R.BENIGN))
    y = meta["class"].map({c: i for i, c in enumerate(classes)}).to_numpy()
    tr, _ = R.split(meta, "random", seed)
    X3 = np.asarray(Xall).reshape(len(Xall), 5, 320)
    md = R.OUT / "models"
    F = E5.load_net(md / f"{run}_random_mobilenetv2_ce_s{seed}.pt", k, layout, False, False)
    B = E5.load_net(md / f"{run}_random_mobilenetv2_mask_s{seed}.pt", k, layout, True, False)
    import xgboost as xgb
    cm = xgb.XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.1, tree_method="hist")
    cm.fit(E5.c_features(X3[tr], layout), y[tr], sample_weight=L.class_weights(y[tr], k)[y[tr]])  # TODO: load a saved C instead of refitting
    return layout, bc, F, B, cm


def decide(layout, bc, F, B, cm, Z, tau):
    """Return 'allow' | 'block' | 'restrict' per flow image in Z [n,5,320]."""
    def soft(z):
        z = z - z.max(1, keepdims=True); p = np.exp(z); return p / p.sum(1, keepdims=True)
    pF, pB = soft(T.logits_of(F, Z, len(Z))), soft(T.logits_of(B, Z, len(Z)))
    pC = cm.predict_proba(E5.c_features(Z, layout))
    clear = bc[pF.argmax(1)] & bc[pB.argmax(1)] & bc[pC.argmax(1)]
    s = np.minimum(1 - pB[:, bc].sum(1), 1 - pC[:, bc].sum(1))  # blind score
    return np.where(clear, "allow", np.where(s >= tau, "block", "restrict"))


def nft(action, key, dry):
    src, dst, proto, sport, dport = key
    cmd = ["nft", "add", "element", "inet", "bag", "blocked" if action == "block" else "restricted",
           "{", f"{src} . {dst} . {proto} . {sport} . {dport}", "}"]
    print(" ".join(cmd)) if dry else subprocess.run(["sudo"] + cmd, check=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True)
    ap.add_argument("--seed", type=int, default=6)
    ap.add_argument("--watch", required=True, help="directory receiving one-second pcap chunks")
    ap.add_argument("--tau", type=float, default=0.9)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    layout, bc, F, B, cm = load_models(a.run, a.seed, a.tau)
    done = set()
    while True:
        for f in sorted(Path(a.watch).glob("chunk_*.pcap")):
            if f in done or time.time() - f.stat().st_mtime < 1.5:
                continue  # skip chunks still being written
            t0 = time.perf_counter()
            flows = C.assemble([str(f)], "outer")   # TODO: use the layout the models were trained with (inner for GTP-U)
            flows = [x for x in flows if x["n"] >= 5]
            if flows:
                Z = np.stack([np.concatenate([np.frombuffer(bytes(r), dtype=np.uint8) for r in x["rows"][:5]]).reshape(5, 320) for x in flows])  # TODO check row type
                for x, act in zip(flows, decide(layout, bc, F, B, cm, Z, a.tau)):
                    if act != "allow":
                        nft(act, (x["src"], x["dst"], x["proto"], x["sport"], x["dport"]), a.dry_run)
                print(f"{f.name}: {len(flows)} flows decided in {1e3*(time.perf_counter()-t0):.1f} ms", flush=True)
            done.add(f)
        time.sleep(0.2)


if __name__ == "__main__":
    main()
