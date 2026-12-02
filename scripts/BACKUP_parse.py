"""
Standalone parser — run outside Jupyter so it survives disconnection.
Usage inside container:
  nohup python3 /workspace/scripts/parse.py > /workspace/data/parse.log 2>&1 &
  tail -f /workspace/data/parse.log
"""
import dpkt, socket, time, os, glob
import pyarrow as pa
import pyarrow.parquet as pq
import pyarrow.dataset as ds

DATA_DIR      = os.environ.get('DATA_DIR', '/workspace/data')
TRACE_DATE    = os.environ.get('TRACE_DATE', '202411191400')
PCAP_FILE     = f'{DATA_DIR}/{TRACE_DATE}.pcap'
final_parquet = f'{DATA_DIR}/{TRACE_DATE}_packets.parquet'
chunk_pattern = f'{DATA_DIR}/{TRACE_DATE}_chunk_*.parquet'
CHUNK_SIZE    = 5_000_000

print(f'DATA_DIR   : {DATA_DIR}')
print(f'TRACE_DATE : {TRACE_DATE}')
print(f'PCAP exists: {os.path.exists(PCAP_FILE)}')

if os.path.exists(final_parquet):
    print(f'Final Parquet already exists — delete to re-parse. Exiting.')
    exit(0)

for f in sorted(glob.glob(chunk_pattern)):
    os.remove(f)
    print(f'Deleted chunk: {f}')

PROTO_MAP = {6: 'TCP', 17: 'UDP', 1: 'ICMP', 58: 'ICMPv6'}
fields    = ['ts','src_ip','dst_ip','proto','proto_num',
             'src_port','dst_port','length','tcp_flags','ip_version']
schema    = pa.schema([
    ('ts',         pa.float64()),
    ('src_ip',     pa.string()),
    ('dst_ip',     pa.string()),
    ('proto',      pa.string()),
    ('proto_num',  pa.int32()),
    ('src_port',   pa.int32()),
    ('dst_port',   pa.int32()),
    ('length',     pa.int32()),
    ('tcp_flags',  pa.int32()),
    ('ip_version', pa.int32()),
])

def flush_chunk(rows, chunk_idx):
    path = f'{DATA_DIR}/{TRACE_DATE}_chunk_{chunk_idx:04d}.parquet'
    tbl  = pa.Table.from_pydict(
        {f: [r[i] for r in rows] for i, f in enumerate(fields)},
        schema=schema
    )
    pq.write_table(tbl, path)
    return path

rows, errors, chunk_idx, total_pkts = [], 0, 0, 0
chunk_files = []
t0 = time.time()

with open(PCAP_FILE, 'rb') as f:
    for ts, buf in dpkt.pcap.Reader(f):
        try:
            eth = dpkt.ethernet.Ethernet(buf)
            sport, dport, tcp_flags = 0, 0, 0

            if isinstance(eth.data, dpkt.ip.IP):
                ip        = eth.data
                src_ip    = socket.inet_ntoa(ip.src)
                dst_ip    = socket.inet_ntoa(ip.dst)
                ip_len    = ip.len
                proto_num = ip.p
                ip_ver    = 4
            elif isinstance(eth.data, dpkt.ip6.IP6):
                ip        = eth.data
                src_ip    = socket.inet_ntop(socket.AF_INET6, ip.src)
                dst_ip    = socket.inet_ntop(socket.AF_INET6, ip.dst)
                ip_len    = ip.plen
                proto_num = ip.nxt
                ip_ver    = 6
            else:
                continue

            if isinstance(ip.data, dpkt.tcp.TCP):
                sport, dport, tcp_flags = ip.data.sport, ip.data.dport, ip.data.flags
            elif isinstance(ip.data, dpkt.udp.UDP):
                sport, dport = ip.data.sport, ip.data.dport

            rows.append((float(ts), src_ip, dst_ip,
                         PROTO_MAP.get(proto_num, str(proto_num)),
                         proto_num, sport, dport, ip_len,
                         tcp_flags, ip_ver))
            total_pkts += 1

            if len(rows) >= CHUNK_SIZE:
                chunk_files.append(flush_chunk(rows, chunk_idx))
                elapsed = time.time() - t0
                print(f'[{time.strftime("%H:%M:%S")}] chunk {chunk_idx:04d} — '
                      f'{total_pkts:,} pkts — {total_pkts/elapsed:,.0f} pkts/sec',
                      flush=True)
                rows      = []
                chunk_idx += 1

        except Exception:
            errors += 1

if rows:
    chunk_files.append(flush_chunk(rows, chunk_idx))
    rows = []

elapsed = time.time() - t0
print(f'\nParse done: {total_pkts:,} packets in {elapsed:.1f}s')
print(f'Throughput : {total_pkts/elapsed:,.0f} pkts/sec')
print(f'Chunks     : {len(chunk_files)}')
print(f'Errors     : {errors:,}')

print('\nMerging chunks...')
t1 = time.time()
dataset = ds.dataset(sorted(glob.glob(chunk_pattern)), format='parquet')
ds.write_dataset(dataset, final_parquet, format='parquet',
                 existing_data_behavior='overwrite_or_ignore')
print(f'Merged in {time.time()-t1:.1f}s — {os.path.getsize(final_parquet)/1e9:.2f} GB')

for f in sorted(glob.glob(chunk_pattern)):
    os.remove(f)
print('Chunks deleted')

tbl = pq.read_table(final_parquet, columns=['ip_version'])
pdf = tbl.to_pandas()
v4  = (pdf['ip_version'] == 4).sum()
v6  = (pdf['ip_version'] == 6).sum()
print(f'\nValidation:')
print(f'  IPv4 : {v4:,} ({100*v4/len(pdf):.1f}%) — expected 252,428,602 (76.4%)')
print(f'  IPv6 : {v6:,} ({100*v6/len(pdf):.1f}%) — expected ~77,547,328 (23.5%)')
print(f'  Total: {len(pdf):,} — expected ~330,320,695')
print('\nDone.')
