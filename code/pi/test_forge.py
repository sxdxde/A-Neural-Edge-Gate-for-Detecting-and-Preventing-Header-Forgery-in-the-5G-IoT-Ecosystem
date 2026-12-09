import dpkt, subprocess, sys, tempfile, os
d = tempfile.mkdtemp()
def pkt(ident, ttl, win, seq, sp=1234, dp=80):
    tcp = dpkt.tcp.TCP(sport=sp, dport=dp, seq=seq, ack=0, flags=dpkt.tcp.TH_SYN, win=win, data=b"hello")
    ip = dpkt.ip.IP(src=b"\x0a\x00\x00\x01", dst=b"\x0a\x00\x00\x02", p=6, id=ident, ttl=ttl, data=tcp); ip.len += len(ip.data)
    return bytes(dpkt.ethernet.Ethernet(src=b"\0"*6, dst=b"\1"*6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))
with open(d+"/atk.pcap","wb") as f:
    w = dpkt.pcap.Writer(f); [w.writepkt(pkt(i, 64, 1024, 1000+i), 1.0+i) for i in range(3)]
with open(d+"/don.pcap","wb") as f:
    w = dpkt.pcap.Writer(f); w.writepkt(pkt(777, 128, 65535, 5), 1.0)
subprocess.check_call([sys.executable, os.path.join(os.path.dirname(__file__), "forge_pcap.py"), "--attack", d+"/atk.pcap", "--donor", d+"/don.pcap", "--out", d+"/out.pcap"])
for ts, buf in dpkt.pcap.Reader(open(d+"/out.pcap","rb")):
    e = dpkt.ethernet.Ethernet(buf); ip = e.data; t = ip.data
    ok = dpkt.in_cksum(ip.pack_hdr()) == 0 if hasattr(ip, "pack_hdr") else None
    print("id", ip.id, "ttl", ip.ttl, "win", t.win, "seq", t.seq, "payload", t.data, "ip checksum valid", ok)
