"""Rewrite the sender-editable header fields of a pcap (the paper's attack a/b: copy a benign donor's mutable bytes).

For every IPv4 TCP or UDP packet of the attack capture: set IP identification, TTL and type of service to the values of a
benign donor packet, set the TCP window and urgent pointer likewise, and re-base TCP sequence numbers. Checksums are
recomputed. Everything the flow image keeps outside the mutable set (protocol, lengths, flags, payload) is untouched.

  python forge_pcap.py --attack attack.pcap --donor benign.pcap --out attack_forged.pcap
Replay the result through the gateway with tcpreplay; compare how often an F-only gateway and BAG let it through.
"""
import argparse
import random
import struct

import dpkt


def read(path):
    with open(path, "rb") as f:
        return [(ts, buf) for ts, buf in dpkt.pcap.Reader(f)]


def donor_fields(donor):
    out = []
    for _, buf in donor:
        try:
            ip = dpkt.ethernet.Ethernet(buf).data
            if isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, (dpkt.tcp.TCP, dpkt.udp.UDP)):
                l4 = ip.data
                out.append((ip.id, ip.ttl, ip.tos, getattr(l4, "win", None), getattr(l4, "urp", None)))
        except Exception:
            continue
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", required=True)
    ap.add_argument("--donor", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    donors = donor_fields(read(a.donor))
    if not donors:
        raise SystemExit("no usable donor packets")
    seq_shift = {}
    out, n = [], 0
    for ts, buf in read(a.attack):
        try:
            eth = dpkt.ethernet.Ethernet(buf)
            ip = eth.data
            if not (isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, (dpkt.tcp.TCP, dpkt.udp.UDP))):
                out.append((ts, buf)); continue
            d = rng.choice(donors)  # one donor packet per attack packet (the paper draws a donor per flow; per-packet is stricter)
            ip.id, ip.ttl, ip.tos = d[0], d[1], d[2]
            l4 = ip.data
            if isinstance(l4, dpkt.tcp.TCP):
                key = (ip.src, ip.dst, l4.sport, l4.dport)
                shift = seq_shift.setdefault(key, rng.getrandbits(32))
                l4.seq = (l4.seq + shift) & 0xFFFFFFFF
                if d[3] is not None: l4.win = d[3]
                if d[4] is not None: l4.urp = d[4]
            ip.sum = 0
            l4.sum = 0
            out.append((ts, bytes(eth))); n += 1
        except Exception:
            out.append((ts, buf))
    with open(a.out, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, b in out: w.writepkt(b, ts)
    print(f"rewrote {n} packets of {len(out)} -> {a.out}")


if __name__ == "__main__":
    main()
