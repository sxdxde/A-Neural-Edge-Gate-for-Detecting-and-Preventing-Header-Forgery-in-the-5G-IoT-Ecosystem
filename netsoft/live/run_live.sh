#!/usr/bin/env bash
# sudo ./run_live.sh <bundle> <code dir> <pcap> <tau> <outdir>    runs: none, F, bag
set -e; trap 'kill $(jobs -p) 2>/dev/null || true' EXIT; cd "$(dirname "$0")"; B=$1 C=$2 P=$3 TAU=$4 O=$5; PY=${PY:-python3}; mkdir -p "$O"; ./topo.sh up
for m in none F bag; do ./topo.sh reset
  ip netns exec bag_rcv tcpdump -i r0 -B 65536 -U -w "$O/recv_$m.pcap" ip 2> "$O/tcpdump_$m.txt" & TD=$!
  L=""; if [ $m != none ]; then ip netns exec bag_gw $PY bag_gateway.py --bundle "$B" --code "$C" --mode $m --threads ${THREADS:-4} --tau $TAU --log "$O/log_$m.jsonl" > "$O/gw_$m.txt" 2>&1 & GW=$!
    for i in $(seq 120); do grep -q ready "$O/gw_$m.txt" && break; sleep 1; done; grep -q ready "$O/gw_$m.txt" || { cat "$O/gw_$m.txt"; exit 1; }; L="--log $O/log_$m.jsonl"; fi
  sleep 1; ip netns exec bag_snd tcpreplay -i s0 "$P" > "$O/replay_$m.txt" 2>&1; sleep 3
  ip netns exec bag_gw nft list counters > "$O/counters_$m.txt"
  [ $m != none ] && { kill -TERM $(pgrep -f "bag_gateway.py.*--mode $m" | head -1) ; wait $GW || true; tail -1 "$O/gw_$m.txt"; }
  kill -INT $TD; wait $TD || true
  $PY score.py --labels "${P%.pcap}.json" --recv "$O/recv_$m.pcap" --mode $m $L --out "$O/result_$m.json"
done; ./topo.sh down
