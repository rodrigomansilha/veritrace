"""
Step 2: Merge Parquet chunks into one final Parquet file using DuckDB.
No RAM pressure — DuckDB streams chunks directly.

Usage:
  python3 /workspace/scripts/chunks_to_parquet.py

Environment:
  DATA_DIR   — default /workspace/data
  TRACE_DATE — default 202411191400
  DB_PATH    — default /workspace/db/mawi.duckdb
"""
import os, glob, time
import duckdb
import pyarrow.parquet as pq

DATA_DIR      = os.environ.get('DATA_DIR',   '/workspace/data')
TRACE_DATE    = os.environ.get('TRACE_DATE', '202411191400')
DB_PATH       = os.environ.get('DB_PATH',    '/workspace/db/mawi.duckdb')
chunk_pattern = f'{DATA_DIR}/{TRACE_DATE}_chunk_*.parquet'
final_parquet = f'{DATA_DIR}/{TRACE_DATE}_packets.parquet'

print(f'[{time.strftime("%H:%M:%S")}] chunks_to_parquet starting')
print(f'  DATA_DIR   : {DATA_DIR}')
print(f'  TRACE_DATE : {TRACE_DATE}')

# ── Check chunks ──────────────────────────────────────────────────
chunks = sorted(glob.glob(chunk_pattern))
if not chunks:
    print('No chunks found. Run pcap_to_chunks.py first.')
    exit(1)

total_size = sum(os.path.getsize(f) for f in chunks) / 1e9
print(f'  Chunks     : {len(chunks)} files ({total_size:.1f} GB)')

# ── Check existing final Parquet ──────────────────────────────────
if os.path.exists(final_parquet):
    size = os.path.getsize(final_parquet) / 1e9
    print(f'\nFinal Parquet already exists: {final_parquet} ({size:.2f} GB)')
    answer = input('Overwrite? (yes/no): ').strip().lower()
    if answer != 'yes':
        print('Exiting.')
        exit(0)
    os.remove(final_parquet)

# ── Merge with DuckDB — no RAM pressure ───────────────────────────
print(f'\n[{time.strftime("%H:%M:%S")}] Merging {len(chunks)} chunks with DuckDB...')
t0  = time.time()
con = duckdb.connect()  # in-memory, no lock conflict
con.execute(f"""
    COPY (
        SELECT * FROM read_parquet('{chunk_pattern}')
        ORDER BY ts
    )
    TO '{final_parquet}'
    (FORMAT PARQUET, COMPRESSION SNAPPY)
""")
con.close()

elapsed  = time.time() - t0
size_gb  = os.path.getsize(final_parquet) / 1e9
print(f'[{time.strftime("%H:%M:%S")}] Merge done in {elapsed:.1f}s — {size_gb:.2f} GB')

# ── Validate ─────────────────────────────────────────────────────
print(f'\nValidating...')
tbl = pq.read_table(final_parquet, columns=['ip_version'])
pdf = tbl.to_pandas()
v4  = (pdf['ip_version'] == 4).sum()
v6  = (pdf['ip_version'] == 6).sum()
tot = len(pdf)
print(f'  IPv4   : {v4:,} ({100*v4/tot:.1f}%) — expected 252,428,602 (76.4%)')
print(f'  IPv6   : {v6:,} ({100*v6/tot:.1f}%) — expected  77,547,328 (23.5%)')
print(f'  Total  : {tot:,} — expected 329,975,919')

if abs(tot - 329975919) < 1000:
    print('\n✓ Packet count matches — merge successful')
    # clean up chunks
    answer = input('Delete chunk files? (yes/no): ').strip().lower()
    if answer == 'yes':
        for f in chunks:
            os.remove(f)
        print(f'Deleted {len(chunks)} chunk files')
else:
    print(f'\n⚠ Count mismatch — keeping chunks for inspection')
    print(f'  Expected ~329,975,919 — got {tot:,}')

print(f'\nNext step:')
print(f'  Load into DuckDB with notebook 01 DuckDB load cell')
print(f'  or: SELECT COUNT(*) FROM read_parquet(\'{final_parquet}\')')
