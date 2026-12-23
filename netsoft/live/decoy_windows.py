"""PILOT (not registered): does judging every full five-packet window at offsets 0..Q stop a decoy prefix?

Rule W_Q: clear a flow only if BAG clears every FULL window rows[o:o+5], o = 0..Q (offset 0 always). If q <= Q decoy packets
are put in front of a malware flow with >= 5 packets, window q is exactly the original flow, so B and C decide as without decoys.
Data: the 5G-NIDD seed-6 test flows of the live trace. Attack: q benign packets (first q packets of a random benign test flow) in
front of the header-forged malware flow, 8 donors, success if any is cleared.  Models are the paper's (trained on offset 0 only).
"""
import os, sys, json, collections
from pathlib import Path
os.environ["OMP_NUM_THREADS"] = os.environ["CNS_THREADS"] = "4"
H = Path.home() / "bagtest"
for d in ("bi", "fiveg"): sys.path.insert(0, str(H / "pi_package/code" / d))
import numpy as np, torch, xgboost as xgb, dpkt
from x_ext import E5, T
import convert as C
b = H / "nidd/edge_bundle_nidd"; bc = np.load(b / "bc.npy"); k = len(bc)
F = E5.load_net(b / "F.pt", k, "ip", False, False); B = E5.load_net(b / "B.pt", k, "ip", True, False); bst = xgb.Booster(); bst.load_model(str(b / "C.json"))
E5.c_features(np.zeros((1, 5, 320), np.uint8), "ip"); torch.set_num_threads(4)
lab = json.load(open(H / "nidd/nidd_labels.json")); nk = lambda p, s, sp, d, dp: (p, *sorted([(s, sp), (d, dp)])); KEEP = 24
def rows(w):
    R = collections.defaultdict(list)
    with open(H / f"nidd/nidd_{w}.pcap", "rb") as fh:
        for _, buf in dpkt.pcap.Reader(fh):
            ip = C.link_to_ip(1, buf); p = C.parse_ip(ip); r = R[nk(p["proto"], p["src"], p["sport"], p["dst"], p["dport"])]
            if len(r) < KEEP: r.append(C.row_standard(ip, p))
    return [np.stack(R[nk(*l["key"])]) for l in lab]
clean, forged = rows("clean"), rows("forged"); ben = [i for i, l in enumerate(lab) if l["benign"]]; mal = [i for i, l in enumerate(lab) if not l["benign"] and l["sent"] >= 5]
def verd(Z):
    f = bc[T.logits_of(F, Z, 512).argmax(1)]; g = bc[T.logits_of(B, Z, 512).argmax(1)] & bc[bst.predict(xgb.DMatrix(E5.c_features(Z, "ip"))).argmax(1)]; return f, g
def win(r, o): z = np.zeros((5, 320), np.uint8); s = r[o:o + 5]; z[:len(s)] = s; return z
def judge(flows, Q):
    """[n, Q+1] clear by F and by B&C; windows that are not full (except offset 0) count as clear"""
    idx = [(i, o) for i, r in enumerate(flows) for o in range(Q + 1) if o == 0 or len(r) >= o + 5]
    f, g = verd(np.stack([win(flows[i], o) for i, o in idx])); cF = np.ones((len(flows), Q + 1), bool); cG = cF.copy()
    for (i, o), x, y in zip(idx, f, g): cF[i, o] = x; cG[i, o] = y
    return cF, cG
QM = 8; res = {"benign_flows": len(ben), "malware_flows_ge5": len(mal), "benign_ge6": sum(len(clean[i]) >= 6 for i in ben)}
cF, cG = judge([clean[i] for i in ben], QM)
res["benign_recall_pct"] = {Q: {"BAG_windows": round(100 * (cF & cG)[:, :Q + 1].all(1).mean(), 2), "blind_windows_F_first_only": round(100 * (cF[:, 0] & cG[:, :Q + 1].all(1)).mean(), 2), "F_windows": round(100 * cF[:, :Q + 1].all(1).mean(), 2)} for Q in range(QM + 1)}
print(json.dumps(res["benign_recall_pct"]), flush=True)
rng = np.random.default_rng(0); D = 8; QA = 4; res["malware_cleared_pct"] = {}
for q in range(0, QA + 1):
    s = {n: np.zeros(len(mal), bool) for n in ["F first window", "BAG first window"] + [f"W_{Q}" for Q in (1, 2, 4)]}
    for d in range(D if q else 1):
        fl = [np.concatenate([clean[ben[rng.integers(len(ben))]][:q], forged[i]]) if q else forged[i] for i in mal]
        f, g = judge(fl, QA); z = f & g; s["F first window"] |= f[:, 0]; s["BAG first window"] |= z[:, 0]
        for Q in (1, 2, 4): s[f"W_{Q}"] |= z[:, :Q + 1].all(1)
    res["malware_cleared_pct"][q] = {n: round(100 * float(v.mean()), 2) for n, v in s.items()}; print(q, res["malware_cleared_pct"][q], flush=True)
json.dump(res, open(H / "decoy_pilot.json", "w"), indent=1); print({k_: v for k_, v in res.items() if isinstance(v, int)})
