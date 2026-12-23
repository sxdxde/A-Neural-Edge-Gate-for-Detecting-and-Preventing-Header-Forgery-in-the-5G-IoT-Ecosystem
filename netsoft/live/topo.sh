#!/usr/bin/env bash
# Virtual testbed (run as root): namespace snd -- [gw: transparent bridge + nftables] -- namespace rcv
#   ./topo.sh up | reset | down
set -e
down(){ for n in snd gw rcv; do ip netns del bag_$n 2>/dev/null || true; done; }
rules(){ ip netns exec bag_gw nft -f - <<'N'
flush ruleset
table bridge bag {
  set blocked    { type ipv4_addr . inet_proto . inet_service . ipv4_addr . inet_service; flags timeout; timeout 120s; size 65536; }
  set restricted { type ipv4_addr . inet_proto . inet_service . ipv4_addr . inet_service; flags timeout; timeout 120s; size 65536; }
  set blocked_np    { type ipv4_addr . inet_proto . ipv4_addr; flags timeout; timeout 120s; size 65536; }
  set restricted_np { type ipv4_addr . inet_proto . ipv4_addr; flags timeout; timeout 120s; size 65536; }
  set blocked_src { type ipv4_addr; flags timeout; timeout 600s; size 65536; }
  set rl    { type ipv4_addr . inet_proto . inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 120s; size 65536; }
  set rl_np { type ipv4_addr . inet_proto . ipv4_addr; flags dynamic,timeout; timeout 120s; size 65536; }
  counter c_block { }
  counter c_src { }
  counter c_restrict { }
  chain forward {
    type filter hook forward priority 0; policy accept;
    ether type ip ip saddr @blocked_src counter name c_src drop
    ether type ip ip daddr @blocked_src counter name c_src drop
    ether type ip meta l4proto { tcp, udp } ip saddr . ip protocol . th sport . ip daddr . th dport @blocked counter name c_block drop
    ether type ip ip saddr . ip protocol . ip daddr @blocked_np counter name c_block drop
    ether type ip meta l4proto { tcp, udp } ip saddr . ip protocol . th sport . ip daddr . th dport @restricted update @rl { ip saddr . ip protocol . th sport . ip daddr . th dport limit rate over 2/second burst 1 packets } counter name c_restrict drop
    ether type ip ip saddr . ip protocol . ip daddr @restricted_np update @rl_np { ip saddr . ip protocol . ip daddr limit rate over 2/second burst 1 packets } counter name c_restrict drop
  }
}
N
}
up(){ down
  for n in snd gw rcv; do ip netns add bag_$n; ip netns exec bag_$n sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1; done
  ip link add s0 netns bag_snd type veth peer name g_in netns bag_gw
  ip link add r0 netns bag_rcv type veth peer name g_out netns bag_gw
  ip netns exec bag_gw ip link add br0 type bridge mcast_snooping 0
  for d in g_in g_out; do ip netns exec bag_gw ip link set $d mtu 9000 master br0; ip netns exec bag_gw ip link set $d up; done
  ip netns exec bag_gw ip link set br0 up
  ip netns exec bag_snd ip link set s0 mtu 9000 up; ip netns exec bag_rcv ip link set r0 mtu 9000 promisc on up
  rules; sleep 2; }
case "$1" in up) up;; reset) rules;; down) down;; *) echo "up|reset|down"; exit 1;; esac
