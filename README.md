# A Neural Edge Gate for Detecting and Preventing Header Forgery in the 5G-IoT Ecosystem

Neural classifiers that read raw packet bytes can be fooled by header fields a compromised device rewrites freely. The Bounded-Acquittal Gate (BAG) lets headers convict a flow but never acquit it: a flow passes only when the full model (F), a header-blind copy (B) and a packet-length model (C) all agree.

![Detection pipeline](netsoft/figs/fig_arch.png)

![Placement in a 5G-IoT network (intended, not measured behind a 5G core)](netsoft/figs/fig_scenario.png)

![Evaluation results](netsoft/figs/fig_results_ns.png)

![Raspberry Pi 4 measurements](netsoft/figs/fig_hw.png)

![Raspberry Pi 4 testbed](netsoft/figs/fig_pi.png)

## Edge benchmark on a Raspberry Pi

On-device benchmark of the bounded-acquittal gate (BAG) for the 5G-IoT edge. The gate clears a flow only if three members agree: the full MobileNetV2 on the flow image (F), the same network on the image with sender-editable bytes zeroed (B), and an XGBoost model on length features (C).

This repository holds the code behind the paper, the trained edge bundle and the benchmark. Everything runs on the Pi itself; no second machine is needed after the clone.

## What it measures
- Peak memory, model sizes, parameter count
- Per-flow latency (median, p95, p99) for F, B, C and the full gate at batch 1; throughput at batch 64
- Sustained load with temperature and clock logged, to catch thermal throttling
- Whether the Pi reaches the same decisions as the server on the same flows
- Forged-clearance test: share of header-forged malware flows cleared by an F-only gate versus BAG

## Run it (Ubuntu or Raspberry Pi OS, 64-bit)

```bash
# 0. Device info (send this with your results)
cat /proc/device-tree/model; uname -m; free -h | head -2; lsb_release -d; python3 --version; vcgencmd measure_temp

# 1. Get the code
sudo apt update && sudo apt install -y git python3-venv python3-pip libgomp1
git clone https://github.com/sxdxde/A-Neural-Edge-Gate-for-Detecting-and-Preventing-Header-Forgery-in-the-5G-IoT-Ecosystem.git CNS-PROJECT && cd CNS-PROJECT

# 2. Install (10-30 minutes; torch is about 100 MB)
python3 -m venv env && source env/bin/activate
pip install --upgrade pip
pip install numpy pandas scikit-learn scipy einops xgboost torch
python code/pi/pi_check.py          # must print: all imports ok

# 3. Fix the clock and note the throttle flag
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
vcgencmd get_throttled              # 0x0 means no throttling so far

# 4. Benchmark (3-5 minutes each; close other programs, use wired network)
python code/pi/pi_bench.py --bundle edge_bundle_iot23 --tag pi_4t --threads 4 --sustain 120
python code/pi/pi_bench.py --bundle edge_bundle_iot23 --tag pi_1t --threads 1 --sustain 120
python code/pi/pi_bench.py --bundle edge_bundle_iot23 --tag pi_4t_run2 --threads 4

# 5. Collect results
vcgencmd get_throttled
cat edge_bundle_iot23/pi_*.json
```

Each run prints a JSON and saves it as `edge_bundle_iot23/pi_<tag>.json`. The first call is slow while PyTorch warms up.

Open a second terminal on the Pi and run `watch -n 1 'vcgencmd measure_temp; vcgencmd measure_clock arm; vcgencmd get_throttled; free -m | head -2'`. For per-core load, run `htop` (`sudo apt install htop`).

Optional: with a USB-C power meter, note the idle watts (one minute after boot, nothing running) and the watts at the 60 s mark of each `--sustain` run.

## Troubleshooting

### `ModuleNotFoundError: No module named 'torch'`
1. Check the venv is active. The prompt should start with `(env)`:
   ```bash
   cd ~/CNS-PROJECT && source env/bin/activate
   which python    # should end in CNS-PROJECT/env/bin/python
   ```
   A new terminal drops the venv, so activate it again each time. Do not run the benchmark with `sudo`, which bypasses the venv.
2. Check torch is installed:
   ```bash
   pip list 2>/dev/null | grep -i -E "torch|numpy|xgboost"
   pip install torch      # if missing; read the output
   ```
   - `Killed` or `No space left on device`: check `df -h /` and `free -h`; retry with `pip install --no-cache-dir torch`.
   - `No matching distribution found`: run `uname -m`. It must say `aarch64`. If it says `armv7l`, the OS is 32-bit and has no torch wheel; use a 64-bit OS.
3. Check the Python version with `python3 --version`. Python 3.13 or later may lack torch wheels; use 3.10 to 3.12.
4. Confirm with `python code/pi/pi_check.py` (must print `all imports ok`).

### Other failures
Send the output of `uname -m`, `python3 --version`, `which python`, and the last 20 lines of the error. If torch cannot be installed at all, the Pi side can be switched to ONNX Runtime.

## Layout
| Path | Content |
|---|---|
| `edge_bundle_iot23/` | Trained F, B, C, 300 clean and 300 header-forged flow images, server decisions for comparison |
| `code/pi/pi_bench.py` | The benchmark |
| `code/pi/pi_check.py` | Import check |
| `code/pi/export_edge_bundle.py` | Builds the bundle on the training server |
| `code/pi/forge_pcap.py`, `bag_edge.py` | Header-forging tool and early inline gate skeleton (not exercised in this benchmark) |
| `code/bi/` | Training and evaluation code behind the paper, including the every-window gate BAG-W (`w_build.py`, `w_gate.py`) |
| `code/fiveg/` | 5G dataset builders and the mutable-field definitions |
| `netsoft/live/` | Inline gateway, virtual-network scripts, scoring code and summary results of the replay |
| `netsoft/pi_results/` | Measured Raspberry Pi results and frozen package versions |
| `netsoft/figs/`, `netsoft/make_fig_*.py` | Diagrams and figure scripts |
| `remote_mirror/results/` | Result files read by `make_fig_results_ns.py` |

## Inline replay
`netsoft/live/run_nidd.sh` and `run_live.sh` need Linux with root, network namespaces, nftables, tcpdump and tcpreplay. Usage is in the first lines of each script. The packet captures and the 5G-NIDD data are not included.

## Scope
The Pi benchmark measures the gate on flow images already extracted from the first five packets. It does not run a live packet path. The inline replay runs a live packet path in a virtual network. Neither uses a 5G core or radio-attached sensors.

## Authors
Sudarshan Sudhakar, Deetya Ashish Mehta, Madhu Amarnath, Vijaya Kumar Sundar, Bhale Pradeepkumar Gajendra. Department of Computer Science and Engineering, IIITDM Kancheepuram.
