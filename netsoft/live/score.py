"""Compare what was sent with what the receiver got, per flow."""
import argparse, collections, json
import dpkt, numpy as np
ap = argparse.ArgumentParser(); ap.add_argument("--labels", required=True); ap.add_argument("--recv", required=True); ap.add_argument("--log"); ap.add_argument("--mode", required=True); ap.add_argument("--out", required=True)
a = ap.parse_args(); lab = json.load(open(a.labels)); got = collections.Counter()
with open(a.recv, "rb") as fh:
    for _, buf in dpkt.pcap.Reader(fh):
        if buf[12:14] == b"\x08\x00": got[".".join(map(str, buf[26:30]))] += 1
log = {}
if a.log: log = {r["src"]: r for r in map(json.loads, open(a.log))}
res = {"mode": a.mode}
for g, sel in (("forged_malware", lambda l: l["set"] == "forged"), ("clean_malware", lambda l: l["set"] == "clean" and not l["benign"]), ("benign", lambda l: l["benign"])):
    L = [l for l in lab if sel(l)]; after = [max(0, got[l["src"]] - 5) for l in L]; tail = sum(l["sent"] - 5 for l in L)
    r = {"flows": len(L), "flows_fully_delivered": sum(got[l["src"]] == l["sent"] for l in L), "packets_after_5th_delivered_pct": round(100 * sum(after) / max(tail, 1), 2), "median_packets_leaked_after_5th": float(np.median(after)) if after else None}
    if log:
        r["decided"] = sum(l["src"] in log for l in L); r["verdicts"] = dict(collections.Counter(log[l["src"]]["verdict"] for l in L if l["src"] in log))
        r["clear_decision_equals_server"] = sum(log[l["src"]]["clear"] == l["server_F_clear" if a.mode == "F" else "server_gate_clear"] for l in L if l["src"] in log)
    res[g] = r
if log:
    d = np.array([(r["t_decide"] - r["t5"], r["t_rule"] - r["t5"]) for r in log.values()]) * 1e3
    res["vm_ms_from_5th_packet"] = {"decision_median": float(np.median(d[:, 0])), "rule_active_median": float(np.median(d[:, 1])), "rule_active_p95": float(np.percentile(d[:, 1], 95))}
json.dump(res, open(a.out, "w"), indent=1); print(json.dumps(res, indent=1))
