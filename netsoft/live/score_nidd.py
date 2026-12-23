"""Per-flow comparison of sent and received traffic for the 5G-NIDD live replay."""
import argparse, collections, json, sys
from pathlib import Path
import dpkt, numpy as np
ap = argparse.ArgumentParser()
for x in ("labels", "sent", "recv", "trace", "mode", "out", "code"): ap.add_argument("--" + x, required=True)
ap.add_argument("--log"); a = ap.parse_args()
sys.path.insert(0, str(Path(a.code) / "fiveg"))
import convert as C  # same packet reader as the datasets (fragments have ports 0)
def norm(p, s, sp, d, dp): return (p, *sorted([(s, sp), (d, dp)]))
def count(path):
    c = collections.Counter()
    with open(path, "rb") as fh:
        for _, b in dpkt.pcap.Reader(fh):
            ip = C.link_to_ip(1, b); p = C.parse_ip(ip) if ip else None
            if p is None: c["unparsed"] += 1; continue
            c[norm(p["proto"], p["src"], p["sport"], p["dst"], p["dport"])] += 1
    return c
lab = json.load(open(a.labels)); sent, got = count(a.sent), count(a.recv)
log = {norm(*r["key"]): r for r in map(json.loads, open(a.log))} if a.log else {}
for l in lab: l["k"] = norm(*l["key"]); l["got"] = got[l["k"]]; l["r"] = log.get(l["k"]); assert sent[l["k"]] == l["sent"], (l, sent[l["k"]])
assert sum(sent.values()) == sum(l["sent"] for l in lab)
pc = lambda x, y: round(100 * x / y, 3) if y else None
def rep(L):
    P = sum(l["sent"] for l in L); E = [l for l in L if l["sent"] > 5]; T = sum(l["sent"] - 5 for l in E); D = [l for l in L if l["r"]]
    r = {"flows": len(L), "packets": P, "packets_dropped_pct": pc(P - sum(l["got"] for l in L), P), "flows_over_5_packets": len(E),
         "of_those_delivered_in_full": sum(l["got"] == l["sent"] for l in E), "of_those_any_packet_dropped": sum(l["got"] < l["sent"] for l in E),
         "packets_after_5th_delivered_pct": pc(sum(max(0, l["got"] - 5) for l in E), T)}
    if log: r |= {"decided": len(D), "verdicts": dict(collections.Counter(l["r"]["verdict"] for l in D)), "clear_equals_server": sum(l["r"]["clear"] == l[a.trace]["F" if a.mode == "F" else "bag"] for l in D)}
    return r
res = {"trace": a.trace, "mode": a.mode, "malware": rep([l for l in lab if not l["benign"]]), "malware_reached_by_forging": rep([l for l in lab if l["reached"]]), "benign": rep([l for l in lab if l["benign"]]),
       "per_class": {c: rep([l for l in lab if l["class"] == c]) for c in sorted({l["class"] for l in lab})}}
if log:
    d = np.array([(r["t_decide"] - r["t5"], r["t_rule"] - r["t5"]) for r in log.values()]) * 1e3
    res["ms_from_5th_packet"] = {"decision_median": round(float(np.median(d[:, 0])), 1), "rule_median": round(float(np.median(d[:, 1])), 1), "rule_p95": round(float(np.percentile(d[:, 1], 95)), 1), "rule_max": round(float(d[:, 1].max()), 1)}
json.dump(res, open(a.out, "w"), indent=1)
m, f, b = res["malware"], res["malware_reached_by_forging"], res["benign"]
print(a.trace, a.mode, "| malware pkts dropped %s%%, >5pkt flows in full %s/%s | forged-reached in full %s/%s | benign pkts dropped %s%%, >5pkt flows hit %s/%s |" % (m["packets_dropped_pct"], m["of_those_delivered_in_full"], m["flows_over_5_packets"], f["of_those_delivered_in_full"], f["flows_over_5_packets"], b["packets_dropped_pct"], b["of_those_any_packet_dropped"], b["flows_over_5_packets"]), b.get("verdicts"), "eq", [(r.get("clear_equals_server"), r.get("decided")) for r in (m, b)], res.get("ms_from_5th_packet"))
