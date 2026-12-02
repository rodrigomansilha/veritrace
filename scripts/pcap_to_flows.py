"""
Step 1b: PCAP → NFStream flows → Parquet chunks → merged Parquet
Runs outside Jupyter — survives disconnection.

Usage:
  python3 /workspace/scripts/pcap_to_flows.py

Environment:
  DATA_DIR   — default /workspace/data
  TRACE_DATE — default 202411191400
  DB_PATH    — default /workspace/db/mawi.duckdb
  CHUNK_SIZE — default 1000000 (flows per chunk)
"""
import os, glob, time
import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

DATA_DIR      = os.environ.get('DATA_DIR',   'data/')
TRACE_DATE    = os.environ.get('TRACE_DATE', '202411191400')
DB_PATH       = os.environ.get('DB_PATH',    'db/mawi.duckdb')
CHUNK_SIZE    = int(os.environ.get('CHUNK_SIZE', '1000000'))
PCAP_FILE     = f'{DATA_DIR}/{TRACE_DATE}.pcap'
final_parquet = f'{DATA_DIR}/{TRACE_DATE}_flows.parquet'
chunk_pattern = f'{DATA_DIR}/{TRACE_DATE}_flow_chunk_*.parquet'

print(f'[{time.strftime("%H:%M:%S")}] pcap_to_flows starting')
print(f'  PCAP       : {PCAP_FILE}')
print(f'  exists     : {os.path.exists(PCAP_FILE)}')
print(f'  size       : {os.path.getsize(PCAP_FILE)/1e9:.1f} GB')
print(f'  CHUNK_SIZE : {CHUNK_SIZE:,} flows')

if not os.path.exists(PCAP_FILE):
    print(f'\nERROR: PCAP file not found: {PCAP_FILE}')
    print(f'Run: ls {DATA_DIR}/*.pcap')
    exit(1)

# ── Check existing ────────────────────────────────────────────────
if os.path.exists(final_parquet):
    size = os.path.getsize(final_parquet) / 1e9
    print(f'\nFinal flow Parquet already exists: {final_parquet} ({size:.2f} GB)')
    print('Delete it to re-generate:')
    print(f'  rm {final_parquet}')
    exit(0)

existing_chunks = sorted(glob.glob(chunk_pattern))
if existing_chunks:
    total_size = sum(os.path.getsize(f) for f in existing_chunks) / 1e9
    print(f'\nFound {len(existing_chunks)} existing flow chunks ({total_size:.1f} GB)')
    print('Skipping NFStream — going straight to merge')
    print('Delete chunks to re-generate:')
    print(f'  rm {DATA_DIR}/{TRACE_DATE}_flow_chunk_*.parquet')
else:
    # ── NFStream schema ───────────────────────────────────────────
    try:
        from nfstream import NFStreamer
    except ImportError:
        print('\nERROR: nfstream not installed.')
        print('Run: pip install nfstream')
        exit(1)

    schema = pa.schema([
        ('src_ip',             pa.string()),
        ('dst_ip',             pa.string()),
        ('src_port',           pa.int32()),
        ('dst_port',           pa.int32()),
        ('proto',              pa.int32()),
        ('proto_name',         pa.string()),
        ('bidirectional_pkts', pa.int64()),
        ('bidirectional_bytes',pa.int64()),
        ('src2dst_pkts',       pa.int64()),
        ('dst2src_pkts',       pa.int64()),
        ('src2dst_bytes',      pa.int64()),
        ('dst2src_bytes',      pa.int64()),
        ('flow_start',         pa.float64()),
        ('flow_end',           pa.float64()),
        ('duration_ms',        pa.int64()),
        ('src2dst_syn',        pa.int32()),
        ('src2dst_ack',        pa.int32()),
        ('dst2src_syn',        pa.int32()),
        ('dst2src_ack',        pa.int32()),
    ])
    fields = [f.name for f in schema]

    def flush_chunk(rows, chunk_idx):
        path = f'{DATA_DIR}/{TRACE_DATE}_flow_chunk_{chunk_idx:04d}.parquet'
        tbl  = pa.Table.from_pydict(
            {f: [r[i] for r in rows] for i, f in enumerate(fields)},
            schema=schema
        )
        pq.write_table(tbl, path)
        return path

    def get_attr(flow, attr, default=0):
        return getattr(flow, attr, default) or default

    # ── Stream flows ──────────────────────────────────────────────
    print(f'\n[{time.strftime("%H:%M:%S")}] Starting NFStream...')
    t0 = time.time()
    streamer = NFStreamer(
        source=PCAP_FILE,
        decode_tunnels=True,
        statistical_analysis=True,
        splt_analysis=0,
        n_dissections=20,
        idle_timeout=15,
        active_timeout=30,
        n_meters=2
    )

    rows, chunk_idx, total_flows = [], 0, 0
    chunk_files = []

    for flow in streamer:
        rows.append((
            flow.src_ip, flow.dst_ip,
            flow.src_port, flow.dst_port,
            flow.protocol,
            flow.application_name or '',
            flow.bidirectional_packets,
            flow.bidirectional_bytes,
            flow.src2dst_packets,
            flow.dst2src_packets,
            flow.src2dst_bytes,
            flow.dst2src_bytes,
            flow.bidirectional_first_seen_ms / 1000.0,
            flow.bidirectional_last_seen_ms  / 1000.0,
            flow.bidirectional_duration_ms,
            get_attr(flow, 'src2dst_syn_packets'),
            get_attr(flow, 'src2dst_ack_packets'),
            get_attr(flow, 'dst2src_syn_packets'),
            get_attr(flow, 'dst2src_ack_packets'),
        ))
        total_flows += 1

        if len(rows) >= CHUNK_SIZE:
            path = flush_chunk(rows, chunk_idx)
            chunk_files.append(path)
            elapsed = time.time() - t0
            print(f'[{time.strftime("%H:%M:%S")}] chunk {chunk_idx:04d} — '
                  f'{total_flows:,} flows — {total_flows/elapsed:,.0f} flows/sec',
                  flush=True)
            rows      = []
            chunk_idx += 1

    if rows:
        chunk_files.append(flush_chunk(rows, chunk_idx))
        rows = []

    elapsed = time.time() - t0
    print(f'\n[{time.strftime("%H:%M:%S")}] NFStream done')
    print(f'  Flows      : {total_flows:,}')
    print(f'  Throughput : {total_flows/elapsed:,.0f} flows/sec')
    print(f'  Chunks     : {len(chunk_files)}')
    print(f'  Duration   : {elapsed:.1f}s')

# ── Merge chunks with DuckDB ──────────────────────────────────────
chunks = sorted(glob.glob(chunk_pattern))
if not chunks:
    print('No chunks found — something went wrong')
    exit(1)

print(f'\n[{time.strftime("%H:%M:%S")}] Merging {len(chunks)} chunks with DuckDB...')
t1  = time.time()
con = duckdb.connect()
con.execute(f"""
    COPY (SELECT * FROM read_parquet('{chunk_pattern}') ORDER BY flow_start)
    TO '{final_parquet}' (FORMAT PARQUET, COMPRESSION SNAPPY)
""")
con.close()
size_gb = os.path.getsize(final_parquet) / 1e9
print(f'[{time.strftime("%H:%M:%S")}] Merge done in {time.time()-t1:.1f}s — {size_gb:.2f} GB')

# ── Validate ─────────────────────────────────────────────────────
tbl   = pq.read_table(final_parquet, columns=['src_ip'])
total = len(tbl)
print(f'\nValidation: {total:,} flows in final Parquet')

# clean up chunks
#answer = input('Delete chunk files? (yes/no): ').strip().lower()
#if answer == 'yes':
#    for f in chunks:
#        os.remove(f)
#    print(f'Deleted {len(chunks)} chunk files')

print(f'\nDone. Load flows with:')
print(f'  SELECT COUNT(*) FROM read_parquet(\'{final_parquet}\')')
