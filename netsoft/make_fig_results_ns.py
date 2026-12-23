"""Wide four-panel results strip for the two-column NetSoft paper (reads synced result files)."""
import json
import numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
R = "remote_mirror/results/"
plt.rcParams.update({"font.family": "sans-serif", "font.size": 6, "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": .5,
                     "axes.grid": True, "axes.axisbelow": True, "grid.color": "#e6e6e6", "grid.linewidth": .4, "pdf.fonttype": 42,
                     "xtick.major.size": 2, "ytick.major.size": 2, "xtick.major.pad": 1.5, "ytick.major.pad": 1.5})
RED, GRN, BLU, AMB, GRY = "#D62828", "#2E9B4A", "#1F6FD1", "#E08A00", "#9aa0a6"
fig, ax = plt.subplots(1, 4, figsize=(7.16, 1.95))
def tag(a, t): a.set_title(t, loc="left", fontsize=6.4, fontweight="bold", pad=2)
# (a) Table I, attack b
names = ["5GAD", "CIC", "IoT23", "MCFP", "MCFPs", "NIDD", "TII", "PFCP", "SAGE"]
Fb = [100, 99, 70, 96, 96, 91, 17, 15, 45]; Bb = [.04, .03, .05, 0, 0, .07, 0, .95, 1.30]
a = ax[0]; x = np.arange(9); w = .4
a.bar(x - w/2, Fb, w, color=RED, label="full model $F$"); a.bar(x + w/2, np.maximum(Bb, .6), w, color=GRN, label="BAG (at most 1.3)")
a.set_xticks(x); a.set_xticklabels(names, rotation=60, ha="right"); a.set_ylabel("% malware cleared"); a.set_ylim(0, 135)
a.legend(frameon=False, fontsize=5.4, loc="upper right", handlelength=1, borderpad=0, labelspacing=.2); tag(a, "(a) Header forgery, attack b")
# (b) occlusion
ds = ["5gad2022", "ciciot2022", "iot23", "mcfp", "mcfp_strict", "nidd", "tii_ssrc23", "ustc"]
lab = ["5GAD", "CIC", "IoT23", "MCFP", "MCFPs", "NIDD", "TII", "USTC"]
occ = {m: [json.load(open(f"{R}q_occl_{d}_s6.json"))[m] for d in ds] for m in ("F", "B")}
a = ax[1]; y = np.arange(len(ds)); h = .38
for k, (m, off) in enumerate((("F", -h/2), ("B", h/2))):
    M = np.array([o["mass_in_M"] for o in occ[m]]) * 100; H = np.array([o["mass_header_0_79"] for o in occ[m]]) * 100 - M; P = np.array([o["mass_payload"] for o in occ[m]]) * 100
    a.barh(y + off, M, h, color=RED, label="mutable bytes" if k == 0 else None); a.barh(y + off, H, h, left=M, color=AMB, label="other header" if k == 0 else None)
    a.barh(y + off, P, h, left=M + H, color=GRY, label="payload" if k == 0 else None)
a.set_yticks(y); a.set_yticklabels(lab); a.invert_yaxis(); a.set_xlim(0, 100); a.set_xlabel("% importance (top $F$, bottom $B$)", labelpad=1)
a.legend(frameon=False, fontsize=5.4, loc="upper center", bbox_to_anchor=(.5, 1.0), ncol=3, handlelength=.8, columnspacing=.6, borderpad=0)
a.set_ylim(len(ds) - .4, -1.6); tag(a, "(b) Where the models look")
# (c) site adaptation
sd = ["IoT23", "MCFP", "MCFPs", "TII"]; base = [74.3, 35.9, 54.3, 30.0]; s5 = [79.6, 55.4, 87.6, 32.2]; s10 = [80.8, 57.7, 88.6, 59.2]; s20 = [82.3, 68.2, 91.3, 71.2]
a = ax[2]; x = np.arange(4); w = .2
for i, (v, c, l) in enumerate(((base, GRY, "none"), (s5, "#f3c27a", "5%"), (s10, "#eda03a", "10%"), (s20, AMB, "20%"))):
    a.bar(x + (i - 1.5) * w, v, w, color=c, label=l)
a.set_xticks(x); a.set_xticklabels(sd); a.set_ylabel("benign recall, unseen hosts (%)"); a.set_ylim(0, 128)
a.legend(frameon=False, fontsize=5.4, ncol=4, loc="upper center", title="site capture", title_fontsize=5.4, handlelength=.8, columnspacing=.6, borderpad=0, labelspacing=.2)
tag(a, "(c) Site adaptation")
# (d) length matching (seed 6)
dd = ["ciciot2022", "iot23", "tii_ssrc23", "mcfp", "nidd", "5gad2022"]; dl = ["CIC", "IoT23", "TII", "MCFP", "NIDD", "5GAD"]
std = [json.load(open(f"{R}q_blindatk_{d}_s6.json"))["match"] for d in dd]; aug = [json.load(open(f"{R}q_blindatk_aug_{d}_s6.json"))["match"] for d in dd]
a = ax[3]; x = np.arange(6); w = .27
a.bar(x - w, [s["F"] for s in std], w, color=RED, label="$F$"); a.bar(x, [s["F"] for s in aug], w, color=BLU, label="$F$ aug.")
a.bar(x + w, [max(s["blind"], .6) for s in std], w, color=GRN, label="blind pair")
a.set_xticks(x); a.set_xticklabels(dl, rotation=60, ha="right"); a.set_ylabel("% malware cleared"); a.set_ylim(0, 150)
a.legend(frameon=False, fontsize=5.4, ncol=3, loc="upper center", handlelength=.8, columnspacing=.6, borderpad=0); tag(a, "(d) Length matching")
fig.tight_layout(w_pad=0.7, pad=0.3)
fig.savefig("netsoft/figs/fig_results_ns.pdf"); fig.savefig("netsoft/figs/fig_results_ns.png", dpi=220)
