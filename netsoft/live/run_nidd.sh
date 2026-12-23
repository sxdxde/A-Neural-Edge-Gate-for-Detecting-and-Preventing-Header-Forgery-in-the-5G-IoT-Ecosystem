#!/usr/bin/env bash
# sudo ./run_nidd.sh <data dir> <code dir> <outdir> "<traces>" "<modes>" [slow_ms]
set -e; trap 'kill $(jobs -p) 2>/dev/null || true' EXIT; cd "$(dirname "$0")"; D=$1 C=$2 O=$3; PY=${PY:-python3}; mkdir -p "$O"; ./topo.sh up
for w in $4; do for m in $5; do t=${w}_$m; P=$D/nidd_$w.pcap; ./topo.sh reset
  ip netns exec bag_rcv tcpdump -i r0 -B 65536 -U -w "$O/recv_$t.pcap" ip 2> "$O/tcpdump_$t.txt" & TD=$!
  L=""; if [ $m != none ]; then ip netns exec bag_gw $PY bag_gateway.py --bundle "$D/edge_bundle_nidd" --code "$C" --mode $m --threads ${THREADS:-1} --tau 0.5 --slow-ms ${6:-0} --log "$O/log_$t.jsonl" > "$O/gw_$t.txt" 2>&1 & GW=$!
    for i in $(seq 120); do grep -q ready "$O/gw_$t.txt" && break; sleep 1; done; grep -q ready "$O/gw_$t.txt" || { cat "$O/gw_$t.txt"; exit 1; }; L="--log $O/log_$t.jsonl"; fi
  sleep 1; ip netns exec bag_snd tcpreplay -i s0 "$P" > "$O/replay_$t.txt" 2>&1; sleep 4
  ip netns exec bag_gw nft list counters > "$O/counters_$t.txt"
  [ $m != none ] && { kill -TERM $(pgrep -f "bag_gateway.py.*--mode $m " | xargs -n1 ps -o pid=,comm= -p | awk '/python/{print $1; exit}'); wait $GW || true; }
  kill -INT $TD; wait $TD || true
  $PY score_nidd.py --code "$C" --labels "$D/nidd_labels.json" --sent "$P" --recv "$O/recv_$t.pcap" --trace $w --mode $m $L --out "$O/result_$t.json"; done; done
./topo.sh down; echo ALLDONE
