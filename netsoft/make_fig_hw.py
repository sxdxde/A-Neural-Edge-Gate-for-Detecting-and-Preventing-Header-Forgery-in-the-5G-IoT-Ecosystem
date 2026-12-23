"""Three-panel Raspberry Pi strip from the measured pi_*.json files."""
import json
import numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
D = "pi_results/"
J = {t: json.load(open(f"{D}pi_{t}.json")) for t in ("pi_4t", "pi_4t_run2")}  # pi_1t excluded: prev/sprint/common.py reset its thread count to all cores
plt.rcParams.update({"font.family": "sans-serif", "font.size": 6, "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": .5,
                     "axes.grid": True, "axes.axisbelow": True, "grid.color": "#e6e6e6", "grid.linewidth": .4, "pdf.fonttype": 42,
                     "xtick.major.size": 2, "ytick.major.size": 2, "xtick.major.pad": 1.5, "ytick.major.pad": 1.5})
RED, GRN, BLU, AMB, GRY = "#D62828", "#2E9B4A", "#1F6FD1", "#E08A00", "#9aa0a6"
fig, axs = plt.subplots(2, 2, figsize=(3.45, 3.3)); ax = [axs[0,0], axs[0,1], axs[1,0], axs[1,1]]
def tag(a, t): a.set_title(t, loc="left", fontsize=6.4, fontweight="bold", pad=2)
def med(j, m): return j["latency_per_flow_batch1"][m]["median_ms"]
mem = ["F", "B", "C", "gate"]
srv = [12.4, 12.5, 0.8, 25.6]
p4 = [np.mean([med(J["pi_4t"], m), med(J["pi_4t_run2"], m)]) for m in mem]
a = ax[0]; x = np.arange(4); w = .38
for o, v, c, l in ((-w/2, srv, GRN, "server CPU"), (w/2, p4, RED, "Pi 4")):
    b = a.bar(x + o, v, w, color=c, label=l)
    for xi, vi in zip(x + o, v):
        if vi >= 5: a.text(xi, vi + 1.5, f"{vi:.0f}" if vi >= 10 else f"{vi:.1f}", ha="center", fontsize=4.6)
a.set_xticks(x); a.set_xticklabels(["$F$", "$B$", "$C$", "gate"]); a.set_ylabel("median latency per flow (ms)"); a.set_ylim(0, 125)
a.legend(frameon=False, fontsize=5.4, loc="upper left", handlelength=1, borderpad=0, labelspacing=.2); tag(a, "(a) Latency, batch 1")
a = ax[1]
for t, c, l in (("pi_4t", RED, "run 1"), ("pi_4t_run2", BLU, "run 2")):
    s = [q["temp_c"] for q in J[t]["sustained"]["thermal_samples"]]
    a.plot(np.arange(len(s)), s, marker="o", ms=2, lw=.9, color=c, label=l)
a.set_xlabel("sample during 120 s load", labelpad=1); a.set_ylabel("CPU temperature (°C)"); a.set_ylim(70, 92)
a.legend(frameon=False, fontsize=5.2, loc="lower left", handlelength=1, borderpad=0, labelspacing=.2); tag(a, "(b) Temperature")
a = ax[3]
f = J["pi_4t"]["forged_cleared_pct"]
a.bar([0, 1], [f["F_only_gateway"], max(f["BAG_gateway"], .6)], .55, color=[RED, GRN])
a.text(0, f["F_only_gateway"] + 1.5, f"{f['F_only_gateway']:.1f}", ha="center", fontsize=5); a.text(1, 2.4, "0.0", ha="center", fontsize=5)
a.set_xticks([0, 1]); a.set_xticklabels(["$F$ only", "BAG"]); a.set_ylabel("% forged flows cleared"); a.set_ylim(0, 48)
tag(a, "(d) Forged-flow verdicts")
a = ax[2]
labs = ["run 1", "run 2"]; tg = ["pi_4t", "pi_4t_run2"]
b64 = [J[t]["throughput_batch64"]["flows_per_s"] for t in tg]; sus = [J[t]["sustained"]["flows_per_s"] for t in tg]
x = np.arange(2); w = .38
a.bar(x - w/2, b64, w, color=BLU, label="batch 64"); a.bar(x + w/2, sus, w, color=AMB, label="120 s sustained")
for xi, v in zip(x - w/2, b64): a.text(xi, v + .6, f"{v:.0f}", ha="center", fontsize=4.6)
for xi, v in zip(x + w/2, sus): a.text(xi, v + .6, f"{v:.0f}", ha="center", fontsize=4.6)
a.set_xticks(x); a.set_xticklabels(labs, fontsize=5); a.set_ylabel("flows per second"); a.set_ylim(0, 58)
a.legend(frameon=False, fontsize=5.2, loc="upper right", handlelength=1, borderpad=0, labelspacing=.2); tag(a, "(c) Throughput")
fig.subplots_adjust(left=.12, right=.99, bottom=.1, top=.94, wspace=.38, hspace=.55)
fig.savefig("figs/fig_hw.pdf"); fig.savefig("figs/fig_hw.png", dpi=200)
