#!/usr/bin/env python3
"""
split_pcap.py — split one long PCAP into fixed-length time windows (raw record copy, no parsing).

  python3 scripts/split_pcap.py data/capture_8hours.pcap --prefix iotzoo --window-min 15 --out data/

writes data/iotzoo_w01.pcap, iotzoo_w02.pcap, ... (window k = [t0 + (k-1)*W, t0 + k*W)),
plus data/iotzoo_windows.csv (window, start_epoch, end_epoch, packets, bytes).
Classic pcap only (µs or ns, either byte order); pcapng is rejected with a hint.
"""
import argparse, os, struct, sys

ap = argparse.ArgumentParser()
ap.add_argument('pcap')
ap.add_argument('--prefix', required=True)
ap.add_argument('--window-min', type=float, default=15)
ap.add_argument('--out', default='.')
a = ap.parse_args()
W = a.window_min * 60

f = open(a.pcap, 'rb')
gh = f.read(24)
magic = gh[:4]
if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
    e = '<'
elif magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
    e = '>'
elif magic == b'\x0a\x0d\x0d\x0a':
    sys.exit('pcapng file: convert first with  editcap -F pcap in.pcapng out.pcap')
else:
    sys.exit('not a pcap file')
nano = magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
div = 1e9 if nano else 1e6
linktype = struct.unpack(e + 'I', gh[20:24])[0]
snaplen = struct.unpack(e + 'I', gh[16:20])[0]
print(f'linktype={linktype} (1=Ethernet)  snaplen={snaplen}  {"ns" if nano else "us"} timestamps')
# NFStream cannot read Linux cooked v2 (SLL2, 276). Convert each record losslessly to SLL v1 (113), which both
# dpkt and NFStream read: same packets, same IP payload; only the 4-byte interface index of SLL2 is dropped.
to_sll1 = linktype == 276
if to_sll1:
    gh = gh[:20] + struct.pack(e + 'I', 113)
    print('SLL2 -> SLL v1 conversion enabled (NFStream does not support SLL2)')
sll2 = struct.Struct('>HHIHBB8s')   # proto, reserved, ifindex, hatype, pkttype, halen, addr

os.makedirs(a.out, exist_ok=True)
outs, stats, t0, n = {}, {}, None, 0
rec = struct.Struct(e + 'IIII')
trunc = 0
while True:
    h = f.read(16)
    if len(h) < 16:
        break
    ts_s, ts_f, incl, orig = rec.unpack(h)
    data = f.read(incl)
    if len(data) < incl:
        break
    if to_sll1:
        if len(data) < 20:
            continue
        proto, _r, _if, hatype, pkttype, halen, addr = sll2.unpack(data[:20])
        data = struct.pack('>HHH8sH', pkttype, hatype, halen, addr, proto) + data[20:]
        incl, orig = len(data), orig - 4
        h = rec.pack(ts_s, ts_f, incl, orig)
    ts = ts_s + ts_f / div
    if t0 is None:
        t0 = ts
    k = int((ts - t0) // W) + 1
    if k not in outs:
        path = os.path.join(a.out, f'{a.prefix}_w{k:02d}.pcap')
        outs[k] = open(path, 'wb')
        outs[k].write(gh)
        stats[k] = [t0 + (k - 1) * W, t0 + k * W, 0, 0]
    outs[k].write(h)
    outs[k].write(data)
    stats[k][2] += 1
    stats[k][3] += orig
    trunc += incl < orig
    n += 1
    if n % 5_000_000 == 0:
        print(f'  {n:,} packets, window {k}', flush=True)
for o in outs.values():
    o.close()
with open(os.path.join(a.out, f'{a.prefix}_windows.csv'), 'w') as w:
    w.write('window,start_epoch,end_epoch,packets,bytes\n')
    for k in sorted(stats):
        s = stats[k]
        w.write(f'{a.prefix}_w{k:02d},{s[0]:.6f},{s[1]:.6f},{s[2]},{s[3]}\n')
print(f'{n:,} packets -> {len(outs)} windows of {a.window_min:g} min; truncated packets: {trunc:,}')
for k in sorted(stats):
    print(f'  {a.prefix}_w{k:02d}: {stats[k][2]:,} packets')
