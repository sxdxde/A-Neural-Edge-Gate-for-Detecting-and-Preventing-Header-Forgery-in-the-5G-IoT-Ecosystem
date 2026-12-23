"""Live inline gateway. Reads packets on the bridge's input port, builds each flow's image from its first five packets
(convert.py, the same code as the datasets), decides with F only or with BAG, and adds nftables rules.

  --mode F   : clear if F says benign, otherwise block
  --mode bagsrc : as bag, and a block also drops every later packet from or to the flow's initiator
  --mode bag : allow if F, B and C all clear; block if the blind score s >= tau; otherwise restrict (rate limit)
Writes one JSON line per decided flow: time of packet five, time of the decision, time the rule was installed.
"""
import argparse, json, queue, signal, socket, subprocess, sys, threading, time
from pathlib import Path
import os
ap = argparse.ArgumentParser()
ap.add_argument("--bundle", required=True); ap.add_argument("--code", required=True); ap.add_argument("--mode", choices=["F", "bag", "bagsrc"], required=True)
ap.add_argument("--tau", type=float, required=True); ap.add_argument("--iface", default="g_in"); ap.add_argument("--log", required=True)
ap.add_argument("--threads", type=int, default=4); ap.add_argument("--batch", type=int, default=64)
ap.add_argument("--slow-ms", type=float, default=0, help="EMULATION: minimum decision time per flow, e.g. 100 for the Raspberry Pi 4")
a = ap.parse_args()
os.environ["OMP_NUM_THREADS"] = os.environ["CNS_THREADS"] = str(a.threads)  # prev/sprint/common.py resets torch to CNS_THREADS (default: all cores)
import numpy as np, torch, xgboost as xgb
for d in ("bi", "fiveg"): sys.path.insert(0, str(Path(a.code) / d))
import x_ext as X
from x_ext import E5, T
import convert as C
torch.set_num_threads(a.threads)
b = Path(a.bundle); meta = json.load(open(b / "meta.json")); layout, k = meta["layout"], meta["k"]; bc = np.load(b / "bc.npy")
F = E5.load_net(b / "F.pt", k, layout, False, False); B = E5.load_net(b / "B.pt", k, layout, True, False)
bst = xgb.Booster(); bst.load_model(str(b / "C.json")); bst.set_param({"nthread": a.threads})


def soft(z):
    p = np.exp(z - z.max(1, keepdims=True)); return p / p.sum(1, keepdims=True)


def decide(Z):
    cF = bc[T.logits_of(F, Z, len(Z)).argmax(1)]
    if a.mode == "F": return np.where(cF, "allow", "block"), cF, np.full(len(Z), np.nan)
    pB = soft(T.logits_of(B, Z, len(Z))); pC = bst.predict(xgb.DMatrix(E5.c_features(Z, layout)))
    clear = cF & bc[pB.argmax(1)] & bc[pC.argmax(1)]
    s = np.minimum(1 - pB[:, bc].sum(1), 1 - pC[:, bc].sum(1))
    return np.where(clear, "allow", np.where(s >= a.tau, "block", "restrict")), clear, s


decide(np.zeros((1, 5, 320), np.uint8))  # warm up (also triggers the late import that changes the thread count)
torch.set_num_threads(a.threads)
q, stop, log = queue.Queue(), threading.Event(), open(a.log, "w")


def worker():
    while not (stop.is_set() and q.empty()):
        try: items = [q.get(timeout=0.2)]
        except queue.Empty: continue
        while len(items) < a.batch and not q.empty(): items.append(q.get())
        t0 = time.time(); act, clear, s = decide(np.stack([np.stack(f["rows"]) for f in items]))
        if a.slow_ms: time.sleep(max(0, a.slow_ms / 1e3 * len(items) - (time.time() - t0)))
        td = time.time()
        el = {}
        for f, v in zip(items, act):
            if v == "allow": continue
            st = "blocked" if v == "block" else "restricted"
            if v == "block" and a.mode == "bagsrc": el.setdefault("blocked_src", set()).add(f["a"][0])
            for (x, xp), (y, yp) in ((f["a"], f["b"]), (f["b"], f["a"])):  # both directions
                if f["proto"] in (6, 17): el.setdefault(st, set()).add(f"{x} . {f['proto']} . {xp} . {y} . {yp}")
                else: el.setdefault(st + "_np", set()).add(f"{x} . {f['proto']} . {y}")
        if el:
            r = subprocess.run(["nft", "-f", "-"], input="\n".join(f"add element bridge bag {s_} {{ {', '.join(v)} }}" for s_, v in el.items()), text=True, capture_output=True)
            if r.returncode: print("nft error:", r.stderr[:300], flush=True)
        tr = time.time()
        for f, v, c, sc in zip(items, act, clear, s):
            log.write(json.dumps({"key": [f["proto"], *f["a"], *f["b"]], "src": f["a"][0], "verdict": str(v), "clear": bool(c), "s": None if np.isnan(sc) else float(sc), "t5": f["t5"], "t_decide": td, "t_rule": tr, "batch": len(items)}) + "\n")
        log.flush()


th = threading.Thread(target=worker); th.start()
signal.signal(signal.SIGTERM, lambda *_: stop.set())
sk = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
sk.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
sk.bind((a.iface, 0)); sk.settimeout(0.2)
flows = {}; print("torch threads", torch.get_num_threads(), "ready", flush=True)
while not stop.is_set():
    try: buf, addr = sk.recvfrom(65535)
    except socket.timeout: continue
    if addr[2] == 4: continue  # outgoing copy
    ts = time.time(); ip = C.link_to_ip(1, buf)
    p = C.parse_ip(ip) if ip else None
    if p is None or p["version"] != 4: continue
    A, D = (p["src"], p["sport"]), (p["dst"], p["dport"]); key = (p["proto"], *sorted([A, D])); f = flows.get(key)
    fl = ip[p["l4"] + 13] if p["proto"] == 6 and p["l4h"] else 0
    if f is None or ts - f["last"] > C.IDLE or (f["closed"] and fl & 2 and not fl & 16):  # same flow rules as convert.assemble
        f = flows[key] = {"a": A, "b": D, "proto": p["proto"], "rows": [], "closed": False}
    f["last"] = ts; f["closed"] |= bool(fl & 5)
    if len(f["rows"]) < 5:
        f["rows"].append(C.row_standard(ip, p))
        if len(f["rows"]) == 5: f["t5"] = ts; q.put(f)
th.join(); log.close()
drops = sk.getsockopt(socket.SOL_PACKET if hasattr(socket, "SOL_PACKET") else 263, 6, 8)
print("capture packets/drops", *__import__("struct").unpack("II", drops), flush=True)
