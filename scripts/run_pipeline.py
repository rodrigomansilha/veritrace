#!/usr/bin/env python3
"""
run_pipeline.py — end-to-end PCAP -> SQL facts -> LLM -> evaluation, for a list of MAWI traces.

Implements the fixes in claude/pipeline_modifications.md:
  parse : pcap_to_chunks.py v2 (resumable, fragment-safe) -> DuckDB `packets`
  flows : PCAP -> NFStream (same starting point as the packet level). Main profile: inactive 15 s,
          active 60 s (bounded flow state); sensitivity profile 15 s / 1800 s (Cisco defaults) on
          selected traces. One parquet + DuckDB table per profile, reused unless parameters change;
          per-protocol coverage reconciliation
  sql   : schema-ALIGNED packet/flow facts
          Q1 packets *sent* (both flow directions), Q3 packets *to* port (both directions),
          Q4 fan-out over sent packets, Q5 per-4-tuple unanswered SYN attempts,
          Q6 bursts (flow: packets spread uniformly over flow lifetime),
          Q7 behaviour features for candidates (distinct_dports, pkts_per_dst,
          dominant_proto, rate_cv, steady_sweep flag), rank / pct columns, behavioural hint
  llm   : Ollama /api/chat, Q9 free text + Q10 structured JSON (schema), N seeds,
          done_reason + prompt/output tokens + durations logged
  eval  : MAWILab precision/recall (SQL baseline vs LLM-packet vs LLM-flow), recall vs context,
          invented IPs, truncation rate, numeric faithfulness of Q9, SQL Jaccard packet vs flow

Usage:
  python3 run_pipeline.py 202201131400 202308031400 202411191400
  python3 run_pipeline.py 202411191400 --stages sql,llm,eval --models qwen3.8:latest gemma4:31b --seeds 5
  python3 run_pipeline.py --dates-file dates.txt --force sql
  python3 run_pipeline.py 202201131400 202308031400 202411191400 --sensitivity-dates 202308031400

Environment: DATA_DIR, DB_DIR, RESULTS_DIR (default: <repo>/data, <repo>/db, <repo>/results),
             OLLAMA_HOST (http://localhost:11434)
Needs: duckdb, pandas, pyarrow, nfstream, dpkt   (pcap_to_chunks.py must sit next to this file)
"""
import argparse, glob, json, math, os, re, statistics, subprocess, sys, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path

import duckdb
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

HERE = Path(__file__).resolve().parent
REPO = HERE.parent                       # scripts/ lives in the repo root -> defaults: <repo>/data, db, results
STAGES = ['parse', 'flows', 'sql', 'llm', 'eval']
PIPELINE_VERSION = '2.0'

# ════════════════════════════════════════════════════════════════════
# Config
# ════════════════════════════════════════════════════════════════════
def get_args():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('dates', nargs='*', help='trace ids, e.g. 202411191400 (YYYYMMDDhhmm, JST as in MAWI)')
    ap.add_argument('--dates-file', help='file with one trace id per line')
    ap.add_argument('--dataset', choices=['mawi', 'iotzoo'], default='mawi',
                    help='mawi: MAWI samplepoint-F traces (ids YYYYMMDDhhmm, MAWILab labels); '
                         'iotzoo: windows of the IoT-Zoo capture (ids like iotzoo_w01; benign control, false-alarm metrics)')
    ap.add_argument('--stages', default=','.join(STAGES), help=f'comma list from {STAGES}')
    ap.add_argument('--force', default='', help='comma list of stages to recompute even if outputs exist')
    ap.add_argument('--data-dir', default=os.environ.get('DATA_DIR', str(REPO / 'data')))
    ap.add_argument('--db-dir', default=os.environ.get('DB_DIR', str(REPO / 'db')))
    ap.add_argument('--results-dir', default=os.environ.get('RESULTS_DIR', str(REPO / 'results')))
    ap.add_argument('--ollama-host', default=os.environ.get('OLLAMA_HOST', 'http://localhost:11434'))
    ap.add_argument('--models', nargs='+', default=['qwen3.8:latest'])
    ap.add_argument('--seeds', type=int, default=5)
    ap.add_argument('--temperature', type=float, default=0.1)
    ap.add_argument('--num-predict', type=int, default=4096)
    ap.add_argument('--num-ctx', type=int, default=8192)
    ap.add_argument('--llm-timeout', type=int, default=600)
    ap.add_argument('--top-k', type=int, default=10)
    ap.add_argument('--chunk-size', type=int, default=5_000_000)
    # NFStream
    ap.add_argument('--flow-source', choices=['nfstream', 'legacy'], default='nfstream',
                    help='nfstream: PCAP -> NFStream (default; reused if parameters unchanged). '
                         'legacy: old {date}_flows.parquet (NFStream 120/1800 s) — not comparable with new runs.')
    ap.add_argument('--decode-tunnels', action='store_true',
                    help='NFStream decode_tunnels (default off: keeps GRE as GRE, comparable to packet level)')
    ap.add_argument('--flow-profiles', default='15:60',
                    help='idle:active NFStream timeouts for ALL traces; the first is the main flow level '
                         '(default 15:60: inactive 15 s, active 60 s — bounded flow state, fits the 2024 trace)')
    ap.add_argument('--sensitivity-profiles', default='15:1800',
                    help='extra idle:active profiles run only on --sensitivity-dates (default 15:1800, Cisco defaults)')
    ap.add_argument('--sensitivity-dates', default='',
                    help='comma list of trace ids that also get the sensitivity profiles (e.g. 202308031400)')
    ap.add_argument('--n-meters', type=int, default=1, help='NFStream workers (1: no gain from more on files)')
    ap.add_argument('--n-dissections', type=int, default=0, help='nDPI dissection depth (0 = off, faster)')
    ap.add_argument('--flow-batch', type=int, default=200_000, help='log NFStream progress every N flows')
    ap.add_argument('--nfstream-retries', type=int, default=1, help='automatic NFStream retries if a worker dies')
    ap.add_argument('--allow-ipv6-drop', action='store_true',
                    help='run even if NFStream drops truncated IPv6 packets (not recommended)')
    ap.add_argument('--nfstream-stall-min', type=int, default=20,
                    help='abort NFStream if no flow arrives for this many minutes')
    ap.add_argument('--min-coverage', type=float, default=99.0,
                    help='warn (and flag in results) if flow packet coverage %% is below this')
    # DuckDB
    ap.add_argument('--duckdb-memory', default=os.environ.get('DUCKDB_MEMORY', '64GB'))
    ap.add_argument('--duckdb-threads', type=int, default=int(os.environ.get('DUCKDB_THREADS', '0')))
    a = ap.parse_args()
    dates = list(a.dates)
    if a.dates_file:
        dates += [l.strip() for l in open(a.dates_file) if l.strip() and not l.startswith('#')]
    if not dates:
        ap.error('give at least one trace id')
    for d in dates:
        if a.dataset == 'mawi' and not re.fullmatch(r'\d{12}', d):
            ap.error(f'bad trace id {d!r} (expected YYYYMMDDhhmm)')
        if a.dataset != 'mawi' and not re.fullmatch(r'[A-Za-z0-9_.-]+', d):
            ap.error(f'bad trace id {d!r}')
    a.dates = list(dict.fromkeys(dates))
    parse_prof = lambda txt: [tuple(int(x) for x in p.split(':')) for p in txt.split(',') if p.strip()]
    try:
        a.flow_profiles = parse_prof(a.flow_profiles)
        a.sensitivity_profiles = parse_prof(a.sensitivity_profiles)
    except ValueError:
        ap.error('profiles must look like 15:1800,15:60')
    if not a.flow_profiles:
        ap.error('need at least one --flow-profiles entry')
    a.sensitivity_dates = {d.strip() for d in a.sensitivity_dates.split(',') if d.strip()}
    a.stages = [s for s in a.stages.split(',') if s]
    a.force = set(s for s in a.force.split(',') if s)
    bad = [s for s in a.stages + list(a.force) if s not in STAGES]
    if bad:
        ap.error(f'unknown stage(s) {bad}')
    return a


class Trace:
    """Paths and bookkeeping for one trace id."""
    def __init__(self, date, a):
        self.date, self.a = date, a
        self.data = Path(a.data_dir)
        self.pcap = next((p for p in (self.data / f'{date}.pcap', self.data / f'{date}.pcap.gz') if p.exists()), None)
        self.chunks_glob = str(self.data / f'{date}_chunk_*.parquet')
        self.chunks_manifest = self.data / f'{date}_chunks_manifest.json'
        profs = list(a.flow_profiles)
        if date in a.sensitivity_dates:
            profs += [p for p in a.sensitivity_profiles if p not in profs]
        self.profiles = []
        for i, (idle, active) in enumerate(profs):
            tag = f'i{idle}_a{active}'
            self.profiles.append({'idle': idle, 'active': active, 'tag': tag,
                                  'level': 'flow' if i == 0 else f'flow_{tag}',
                                  'table': 'flows' if i == 0 else f'flows_{tag}',
                                  'parquet': self.data / f'{date}_flows_{tag}.parquet',
                                  'meta': self.data / f'{date}_flows_{tag}.json'})
        self.labels = self.data / f'{date[:8]}_anomalous_suspicious.csv'
        self.db = Path(a.db_dir) / (f'mawi_{date}.duckdb' if a.dataset == 'mawi' else f'{date}.duckdb')
        self.out = Path(a.results_dir) / date
        self.out.mkdir(parents=True, exist_ok=True)
        Path(a.db_dir).mkdir(parents=True, exist_ok=True)
        self.timings_path = self.out / 'timings.json'
        self.timings = json.loads(self.timings_path.read_text()) if self.timings_path.exists() else {}
        d = date
        if a.dataset == 'mawi':
            self.info = (f'MAWI samplepoint-F, {d[:4]}-{d[4:6]}-{d[6:8]} {d[8:10]}:{d[10:]} JST, '
                         f'backbone transit link, 15 minutes')
        else:  # IoT testbed window; no hint about the traffic being benign
            self.info = (f'IoT testbed (emulated IoT devices on a Docker bridge network: urban, industrial, '
                         f'e-health, smart farming), capture window {d}, 15 minutes')

    def time(self, key, seconds):
        self.timings[key] = round(seconds, 3)
        self.timings_path.write_text(json.dumps(self.timings, indent=2))

    def connect(self, read_only=False):
        con = duckdb.connect(str(self.db), read_only=read_only)
        con.execute(f"SET memory_limit='{self.a.duckdb_memory}'")
        if self.a.duckdb_threads:
            con.execute(f'SET threads={self.a.duckdb_threads}')
        tmp = Path(self.a.db_dir) / 'tmp'
        tmp.mkdir(exist_ok=True)
        con.execute(f"SET temp_directory='{tmp}'")
        con.execute('SET preserve_insertion_order=false')
        return con


def log(date, msg):
    print(f'[{time.strftime("%H:%M:%S")}] [{date}] {msg}', flush=True)


def table_exists(con, name):
    return con.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_name=?", [name]).fetchone()[0] > 0


def meta_get(con, key):
    if not table_exists(con, 'pipeline_meta'):
        return None
    r = con.execute('SELECT v FROM pipeline_meta WHERE k=?', [key]).fetchone()
    return r[0] if r else None


def meta_set(con, key, val):
    con.execute('CREATE TABLE IF NOT EXISTS pipeline_meta (k VARCHAR PRIMARY KEY, v VARCHAR)')
    con.execute('INSERT OR REPLACE INTO pipeline_meta VALUES (?, ?)', [key, str(val)])

# ════════════════════════════════════════════════════════════════════
# Stage 1 — parse
# ════════════════════════════════════════════════════════════════════
def stage_parse(t):
    a = t.a
    if t.pcap is None and not glob.glob(t.chunks_glob):
        raise FileNotFoundError(f'no pcap and no chunks for {t.date} in {t.data}')
    if t.pcap is not None:
        env = dict(os.environ, DATA_DIR=str(t.data), TRACE_DATE=t.date, CHUNK_SIZE=str(a.chunk_size))
        if 'parse' in a.force:
            env['FORCE'] = '1'
        t0 = time.time()
        r = subprocess.run([sys.executable, str(HERE / 'pcap_to_chunks.py')], env=env)
        if r.returncode != 0:
            raise RuntimeError('pcap_to_chunks.py failed')
        t.time('parse_wall_s', time.time() - t0)
    man = json.loads(t.chunks_manifest.read_text()) if t.chunks_manifest.exists() else {}
    if man and not man.get('complete'):
        raise RuntimeError('chunk manifest incomplete — re-run parse')
    stamp = f"{man.get('version')}:{len(man.get('chunks', []))}:{man.get('counters', {}).get('rows')}"
    con = t.connect()
    if table_exists(con, 'packets') and meta_get(con, 'packets_stamp') is None \
            and man.get('version') == 'legacy-v1' and 'parse' not in a.force:
        meta_set(con, 'packets_stamp', stamp)              # table built by the old notebooks: keep it
        log(t.date, 'adopted existing packets table (legacy v1)')
    elif table_exists(con, 'packets') and meta_get(con, 'packets_stamp') == stamp and 'parse' not in a.force:
        log(t.date, 'packets table up to date')
    else:
        log(t.date, 'loading chunks into DuckDB ...')
        t0 = time.time()
        con.execute('DROP TABLE IF EXISTS packets')
        con.execute(f"CREATE TABLE packets AS SELECT * FROM read_parquet('{t.chunks_glob}')")
        meta_set(con, 'packets_stamp', stamp)
        t.time('duckdb_load_packets_s', time.time() - t0)
    n = con.execute('SELECT COUNT(*) FROM packets').fetchone()[0]
    con.close()
    if man:
        t.time('parse_cpu_s', man.get('parse_seconds', 0))
    log(t.date, f'packets: {n:,}')

# ════════════════════════════════════════════════════════════════════
# Stage 2 — flows
# ════════════════════════════════════════════════════════════════════
FLOW_SCHEMA = pa.schema([
    ('src_ip', pa.string()), ('dst_ip', pa.string()), ('src_port', pa.int32()), ('dst_port', pa.int32()),
    ('proto', pa.int16()), ('ip_version', pa.int8()), ('app', pa.string()),
    ('bidirectional_pkts', pa.int64()), ('bidirectional_bytes', pa.int64()),
    ('src2dst_pkts', pa.int64()), ('dst2src_pkts', pa.int64()),
    ('src2dst_bytes', pa.int64()), ('dst2src_bytes', pa.int64()),
    ('flow_start', pa.float64()), ('flow_end', pa.float64()), ('duration_ms', pa.int64()),
    ('src2dst_syn', pa.int32()), ('src2dst_ack', pa.int32()), ('dst2src_syn', pa.int32()), ('dst2src_ack', pa.int32()),
])
FLOW_MAP = [('src_ip', 'src_ip'), ('dst_ip', 'dst_ip'), ('src_port', 'src_port'), ('dst_port', 'dst_port'),
            ('proto', 'protocol'), ('ip_version', 'ip_version'), ('app', 'application_name'),
            ('bidirectional_pkts', 'bidirectional_packets'), ('bidirectional_bytes', 'bidirectional_bytes'),
            ('src2dst_pkts', 'src2dst_packets'), ('dst2src_pkts', 'dst2src_packets'),
            ('src2dst_bytes', 'src2dst_bytes'), ('dst2src_bytes', 'dst2src_bytes'),
            ('duration_ms', 'bidirectional_duration_ms'),
            ('src2dst_syn', 'src2dst_syn_packets'), ('src2dst_ack', 'src2dst_ack_packets'),
            ('dst2src_syn', 'dst2src_syn_packets'), ('dst2src_ack', 'dst2src_ack_packets')]


_IPV6_OK = None


def nfstream_keeps_truncated_ipv6():
    """Self-test: stock NFStream drops IPv6 packets whose capture is shorter than the IPv6 payload length
    (lib_engine.c checks caplen >= 40 + plen; IPv4 has no such check). MAWI captures are truncated, so stock
    NFStream silently loses most IPv6 traffic. The patched build (nfstream_ipv6_truncation.patch) keeps them."""
    global _IPV6_OK
    if _IPV6_OK is not None:
        return _IPV6_OK
    import struct, socket, tempfile
    import dpkt
    from nfstream import NFStreamer
    path = Path(tempfile.mkdtemp()) / 'v6trunc.pcap'
    with open(path, 'wb') as out:
        out.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        tcp = bytes(dpkt.tcp.TCP(sport=1000, dport=443, flags=16, data=b'x' * 1200))
        ip6 = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, '2001:db8::1'),
                           dst=socket.inet_pton(socket.AF_INET6, '2001:db8::2'), nxt=6, hlim=64)
        ip6.data, ip6.plen = tcp, len(tcp)
        frame = bytes(dpkt.ethernet.Ethernet(src=b'\0' * 6, dst=b'\1' * 6, type=0x86dd, data=bytes(ip6)))
        for i in range(3):
            cap = frame[:96]                                   # truncated like MAWI
            out.write(struct.pack('<IIII', 1 + i, 0, len(cap), len(frame)))
            out.write(cap)
    n = sum(1 for _ in NFStreamer(source=str(path), n_meters=1, n_dissections=0))
    _IPV6_OK = n > 0
    return _IPV6_OK


def nfstream_params(a, prof):
    """Timeouts from the profile (main: inactive 15 s / active 60 s)."""
    return dict(decode_tunnels=a.decode_tunnels, bpf_filter=None, idle_timeout=prof['idle'],
                active_timeout=prof['active'], accounting_mode=1,      # 1 = IP-layer bytes (= packets.length)
                n_dissections=a.n_dissections, statistical_analysis=True,  # needed for per-direction SYN/ACK counts
                splt_analysis=0, n_meters=a.n_meters, snapshot_length=65535,
                keeps_truncated_ipv6=nfstream_keeps_truncated_ipv6())


def same_flows(old, new):
    """Parameters that change the flow records (n_meters = number of workers does not)."""
    if not isinstance(old, dict):
        return False
    strip = lambda d: {k: v for k, v in d.items() if k != 'n_meters'}
    return strip(old) == strip(new)


def stage_flows(t):
    for prof in t.profiles:
        flows_for_profile(t, prof)


def flows_for_profile(t, prof):
    """Flows always come from the PCAP through NFStream (same starting point as the packet level).
    Each timeout profile has its own parquet + DuckDB table; re-run only if its parameters change."""
    a = t.a
    params = nfstream_params(a, prof)
    pq_path, meta_path, table = prof['parquet'], prof['meta'], prof['table']
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    legacy = t.data / f'{t.date}_flows.parquet'
    t0 = time.time()
    log(t.date, f'[{prof["level"]}] idle {prof["idle"]}s / active {prof["active"]}s')
    if a.flow_source == 'legacy' and prof['level'] == 'flow':
        if not legacy.exists():
            raise FileNotFoundError(legacy)
        log(t.date, f'using legacy {legacy.name} (old pcap_to_flows.py, NFStream defaults 120 s / 1800 s)')
        c = duckdb.connect()
        c.execute(f"""COPY (SELECT src_ip, dst_ip, src_port, dst_port, proto::SMALLINT AS proto,
                       (CASE WHEN src_ip LIKE '%:%' THEN 6 ELSE 4 END)::TINYINT AS ip_version, proto_name AS app,
                       bidirectional_pkts, bidirectional_bytes, src2dst_pkts, dst2src_pkts, src2dst_bytes, dst2src_bytes,
                       flow_start, flow_end, duration_ms, src2dst_syn, src2dst_ack, dst2src_syn, dst2src_ack
                    FROM read_parquet('{legacy}')) TO '{pq_path}' (FORMAT parquet, COMPRESSION zstd)""")
        c.close()
        meta_path.write_text(json.dumps({'source': 'legacy', 'params': 'NFStream defaults: idle 120, active 1800, '
                                         'decode_tunnels=True, accounting_mode=0'}, indent=2))
    elif pq_path.exists() and meta.get('source') == 'nfstream' and same_flows(meta.get('params'), params) \
            and 'flows' not in a.force:
        log(t.date, f'[{prof["level"]}] NFStream flows up to date — not recomputed')
    else:
        if meta.get('params') and not same_flows(meta.get('params'), params):
            log(t.date, f'[{prof["level"]}] NFStream parameters changed — regenerating')
        for attempt in range(1, a.nfstream_retries + 2):
            try:
                run_nfstream(t, params, prof)
                break
            except RuntimeError as e:
                if attempt > a.nfstream_retries:
                    raise
                log(t.date, f'[{prof["level"]}] {e} — retrying automatically ({attempt}/{a.nfstream_retries})')

    con = t.connect()
    stamp = meta_path.read_text()
    if not (table_exists(con, table) and meta_get(con, f'{table}_stamp') == stamp) or 'flows' in a.force:
        t1 = time.time()
        con.execute(f"CREATE OR REPLACE TABLE {table} AS SELECT * FROM read_parquet('{pq_path}')")
        meta_set(con, f'{table}_stamp', stamp)
        t.time(f'duckdb_load_{table}_s', time.time() - t1)
    n = con.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
    if n == 0:
        con.close()
        raise RuntimeError('NFStream produced no flows. Unsupported link type? NFStream does not read Linux cooked v2 '
                           '(SLL2, 276); re-split the capture with scripts/split_pcap.py, which converts it to SLL v1.')
    cov = coverage_table(con, table)
    con.close()
    cov.to_csv(t.out / f'flow_coverage_by_proto_{prof["tag"]}.csv', index=False)
    tot = 100 * cov.flow_pkts.sum() / cov.pkts.sum()
    log(t.date, f'[{prof["level"]}] flows: {n:,}  packet coverage {tot:.2f}%  ({time.time() - t0:.0f}s)')
    if tot < a.min_coverage:
        log(t.date, f'WARNING coverage below {a.min_coverage}% — see flow_coverage_by_proto_{prof["tag"]}.csv')
        print(cov.head(12).to_string(index=False))


def run_nfstream(t, params, prof):
    """PCAP -> NFStream -> parquet (streamed in batches, written atomically)."""
    a = t.a
    if t.pcap is None:
        raise FileNotFoundError('pcap needed for NFStream')
    if not params.get('keeps_truncated_ipv6') and not a.allow_ipv6_drop:
        raise RuntimeError('this NFStream build drops truncated IPv6 packets (most IPv6 traffic in MAWI). '
                           'Install the patched build: bash scripts/build_nfstream_patched.sh  '
                           '(or pass --allow-ipv6-drop to proceed anyway)')
    from nfstream import NFStreamer
    ns_params = {k: v for k, v in params.items() if k != 'keeps_truncated_ipv6'}
    log(t.date, f'NFStream {params} ...')
    t0, n = time.time(), 0
    tmp = str(prof['parquet']) + '.tmp'
    writer = pq.ParquetWriter(tmp, FLOW_SCHEMA, compression='zstd')
    cols = {k: [] for k in FLOW_SCHEMA.names}

    def flush():
        writer.write_table(pa.Table.from_pydict(cols, schema=FLOW_SCHEMA))
        for v in cols.values():
            v.clear()

    pairs = [(cols[dst].append, src) for dst, src in FLOW_MAP if src != 'application_name']
    app_append, fs_append, fe_append = cols['app'].append, cols['flow_start'].append, cols['flow_end'].append

    # Watchdog: if NFStream's worker processes die (zombie/defunct), the main process would block on the
    # queue forever (seen on the 2024 trace). Detect it and abort with a clear error instead of hanging.
    import signal, threading, psutil

    class WorkerDied(RuntimeError):
        pass

    state = {'last': time.time(), 'n': 0, 'dead': None}
    stop = threading.Event()
    me = psutil.Process()

    def watchdog():
        while not stop.wait(30):
            kids = [k for k in me.children(recursive=True) if k.is_running()]
            alive = []
            for k in kids:
                try:
                    if k.status() != psutil.STATUS_ZOMBIE:
                        alive.append(k)
                except psutil.NoSuchProcess:
                    pass
            if not alive and time.time() - state['last'] > 60:
                codes = []
                for k in kids:
                    try:
                        codes.append(f'pid {k.pid}: {k.status()}')
                    except psutil.NoSuchProcess:
                        pass
                state['dead'] = f'all NFStream workers exited/defunct ({", ".join(codes) or "none left"}) ' \
                                f'after {state["n"]:,} flows'
                os.kill(os.getpid(), signal.SIGUSR1)
                return
            if time.time() - state['last'] > a.nfstream_stall_min * 60:
                state['dead'] = f'no flow received for {a.nfstream_stall_min} min (after {state["n"]:,} flows)'
                os.kill(os.getpid(), signal.SIGUSR1)
                return

    def on_usr1(signum, frame):
        raise WorkerDied(state['dead'] or 'NFStream watchdog')

    old_handler = signal.signal(signal.SIGUSR1, on_usr1)
    threading.Thread(target=watchdog, daemon=True).start()
    try:
        for f in NFStreamer(source=str(t.pcap), **ns_params):
            for append, src in pairs:
                append(getattr(f, src))
            app_append(getattr(f, 'application_name', None))
            fs_append(f.bidirectional_first_seen_ms / 1000.0)
            fe_append(f.bidirectional_last_seen_ms / 1000.0)
            n += 1
            state['last'], state['n'] = time.time(), n
            if n % a.flow_batch == 0:
                flush()
                log(t.date, f'  {n:,} flows ({n / (time.time() - t0):,.0f}/s)')
    except WorkerDied as e:
        writer.close()
        for k in me.children(recursive=True):
            try:
                k.kill()
            except psutil.NoSuchProcess:
                pass
        raise RuntimeError(f'NFStream failed: {e}. Check `sudo dmesg -T | tail` for a segfault/OOM. '
                           f'Partial output left in {tmp}') from None
    finally:
        stop.set()
        signal.signal(signal.SIGUSR1, old_handler)
    if cols['src_ip']:
        flush()
    writer.close()
    os.replace(tmp, prof['parquet'])
    el = time.time() - t0
    prof['meta'].write_text(json.dumps({'source': 'nfstream', 'params': params, 'flows': n, 'seconds': el,
                                       'nfstream': __import__('nfstream').__version__}, indent=2))
    t.time(f'nfstream_{prof["tag"]}_s', el)


def coverage_table(con, table='flows'):
    return con.execute(f"""
        WITH p AS (SELECT ip_version, proto_num, COUNT(*) pkts FROM packets GROUP BY ALL),
             q AS (SELECT ip_version, proto AS proto_num, SUM(bidirectional_pkts) pkts FROM {table} GROUP BY ALL)
        SELECT COALESCE(p.ip_version, q.ip_version) ip_version, COALESCE(p.proto_num, q.proto_num) proto_num,
               COALESCE(p.pkts, 0) pkts, COALESCE(q.pkts, 0) flow_pkts,
               ROUND(100.0 * COALESCE(q.pkts, 0) / NULLIF(p.pkts, 0), 2) coverage_pct
        FROM p FULL JOIN q ON p.ip_version = q.ip_version AND p.proto_num = q.proto_num
        ORDER BY pkts DESC""").df()

# ════════════════════════════════════════════════════════════════════
# Stage 3 — SQL facts (schema-aligned packet / flow)
# ════════════════════════════════════════════════════════════════════
PROTO_NAMES = {1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6'}


def pkt_queries(K):
    return {
        'Q1': f"""SELECT src_ip, COUNT(*) pkts_sent, SUM(length) bytes_sent
                  FROM packets GROUP BY src_ip ORDER BY pkts_sent DESC LIMIT {K}""",
        'Q2': """SELECT proto_num, COUNT(*) pkts, SUM(length) bytes FROM packets GROUP BY proto_num ORDER BY pkts DESC""",
        'Q3': """SELECT dst_port, COUNT(*) pkts FROM packets WHERE dst_port > 0
                 GROUP BY dst_port ORDER BY pkts DESC LIMIT 15""",
        'Q4': f"""SELECT src_ip, COUNT(DISTINCT dst_ip) distinct_dsts, COUNT(*) pkts_sent
                  FROM packets GROUP BY src_ip ORDER BY distinct_dsts DESC LIMIT {K}""",
        'Q5': f"""WITH syn AS (
                    SELECT src_ip, dst_ip, src_port, dst_port, COUNT(*) n_syn FROM packets
                    WHERE proto_num = 6 AND (tcp_flags & 18) = 2 GROUP BY ALL),
                  synack AS (
                    SELECT DISTINCT dst_ip AS src_ip, src_ip AS dst_ip, dst_port AS src_port, src_port AS dst_port
                    FROM packets WHERE proto_num = 6 AND (tcp_flags & 18) = 18)
                  SELECT s.src_ip, COUNT(*) unanswered_attempts, SUM(n_syn) unanswered_syn_pkts,
                         COUNT(DISTINCT s.dst_ip) distinct_dsts, COUNT(DISTINCT s.dst_port) distinct_dports
                  FROM syn s ANTI JOIN synack a USING (src_ip, dst_ip, src_port, dst_port)
                  GROUP BY s.src_ip ORDER BY unanswered_attempts DESC LIMIT {K}""",
        'Q6': """SELECT src_ip, FLOOR(ts / 5) * 5 window_start, COUNT(*) pkts_in_window
                 FROM packets GROUP BY ALL HAVING COUNT(*) > 500 ORDER BY pkts_in_window DESC LIMIT 10""",
    }


# flow-level "sent" view: each flow contributes to its initiator (src2dst) and responder (dst2src)
FLOW_SENT = """CREATE OR REPLACE TEMP VIEW sent AS
    SELECT src_ip AS ip, dst_ip AS peer, src_port AS sport, dst_port AS dport, proto,
           src2dst_pkts AS pkts, src2dst_bytes AS bytes, flow_start, flow_end FROM flows WHERE src2dst_pkts > 0
    UNION ALL
    SELECT dst_ip, src_ip, dst_port, src_port, proto,
           dst2src_pkts, dst2src_bytes, flow_start, flow_end FROM flows WHERE dst2src_pkts > 0"""


def flow_sent_sql(table):
    return FLOW_SENT.replace('FROM flows', f'FROM {table}')


def flow_queries(K, table='flows'):
    return {q: sql.replace('FROM flows', f'FROM {table}') for q, sql in _flow_queries(K).items()}


def _flow_queries(K):
    return {
        'Q1': f"""SELECT ip AS src_ip, SUM(pkts) pkts_sent, SUM(bytes) bytes_sent
                  FROM sent GROUP BY ip ORDER BY pkts_sent DESC LIMIT {K}""",
        'Q2': """SELECT proto AS proto_num, SUM(bidirectional_pkts) pkts, SUM(bidirectional_bytes) bytes
                 FROM flows GROUP BY proto ORDER BY pkts DESC""",
        'Q3': """SELECT dport AS dst_port, SUM(pkts) pkts FROM sent WHERE dport > 0
                 GROUP BY dport ORDER BY pkts DESC LIMIT 15""",
        'Q4': f"""SELECT ip AS src_ip, COUNT(DISTINCT peer) distinct_dsts, SUM(pkts) pkts_sent
                  FROM sent GROUP BY ip ORDER BY distinct_dsts DESC LIMIT {K}""",
        'Q5': f"""SELECT src_ip, COUNT(*) unanswered_attempts, SUM(src2dst_syn) unanswered_syn_pkts,
                         COUNT(DISTINCT dst_ip) distinct_dsts, COUNT(DISTINCT dst_port) distinct_dports
                  FROM flows WHERE proto = 6 AND src2dst_syn > 0 AND dst2src_syn = 0
                  GROUP BY src_ip ORDER BY unanswered_attempts DESC LIMIT {K}""",
        # bursts: single-window flows go to their window; multi-window flows are spread at a uniform rate
        # over their lifetime, i.e. each 5-s window gets the share of the flow's duration it overlaps
        'Q6': """WITH s AS (SELECT ip, pkts, flow_start, flow_end,
                           FLOOR(flow_start/5)*5 w0, FLOOR(flow_end/5)*5 w1 FROM sent),
                 one AS (SELECT ip, w0 AS w, pkts::DOUBLE AS p FROM s WHERE w0 = w1),
                 multi AS (SELECT ip, g.w,
                                  pkts * (LEAST(g.w + 5, flow_end) - GREATEST(g.w, flow_start))
                                       / (flow_end - flow_start) AS p
                           FROM s, generate_series(w0::BIGINT, w1::BIGINT, 5) AS g(w) WHERE w1 > w0)
                 SELECT ip AS src_ip, w AS window_start, ROUND(SUM(p))::BIGINT pkts_in_window
                 FROM (SELECT * FROM one UNION ALL SELECT * FROM multi)
                 GROUP BY ALL HAVING SUM(p) > 500 ORDER BY pkts_in_window DESC LIMIT 10""",
    }


def features(con, level, ips):
    """Q7 — behaviour features for candidate IPs (aligned columns at both levels)."""
    con.execute('CREATE OR REPLACE TEMP TABLE cand AS SELECT UNNEST(?) AS ip', [list(ips)])
    if level == 'packet':
        src = """SELECT src_ip AS ip, dst_ip AS peer, dst_port AS dport, proto_num AS proto,
                        1::DOUBLE AS pkts, FLOOR(ts/5)*5 AS w
                 FROM packets WHERE src_ip IN (SELECT ip FROM cand)"""
    else:
        src = """SELECT ip, peer, dport, proto, pkts::DOUBLE AS pkts, FLOOR(flow_start/5)*5 AS w
                 FROM sent WHERE ip IN (SELECT ip FROM cand) AND FLOOR(flow_end/5) = FLOOR(flow_start/5)
                 UNION ALL
                 SELECT ip, peer, dport, proto,
                        pkts * (LEAST(g.w + 5, flow_end) - GREATEST(g.w, flow_start)) / (flow_end - flow_start), g.w
                 FROM sent, generate_series((FLOOR(flow_start/5)*5)::BIGINT, (FLOOR(flow_end/5)*5)::BIGINT, 5) g(w)
                 WHERE ip IN (SELECT ip FROM cand) AND FLOOR(flow_end/5) > FLOOR(flow_start/5)"""
    con.execute(f'CREATE OR REPLACE TEMP TABLE fsrc AS {src}')
    return con.execute("""
        WITH base AS (SELECT ip, SUM(pkts) pkts_sent, COUNT(DISTINCT peer) distinct_dsts,
                             COUNT(DISTINCT dport) distinct_dports FROM fsrc GROUP BY ip),
             pr AS (SELECT ip, proto, SUM(pkts) n,
                           ROW_NUMBER() OVER (PARTITION BY ip ORDER BY SUM(pkts) DESC) rn FROM fsrc GROUP BY ip, proto),
             win AS (SELECT ip, w, SUM(pkts) c FROM fsrc GROUP BY ip, w),
             cv AS (SELECT ip, STDDEV_POP(c) / NULLIF(AVG(c), 0) rate_cv, COUNT(*) active_windows FROM win GROUP BY ip)
        SELECT b.ip AS src_ip, ROUND(b.pkts_sent)::BIGINT pkts_sent, b.distinct_dsts, b.distinct_dports,
               ROUND(b.pkts_sent / NULLIF(b.distinct_dsts, 0), 2) pkts_per_dst,
               pr.proto AS dominant_proto, ROUND(100.0 * pr.n / b.pkts_sent, 1) dominant_proto_pct,
               CASE WHEN cv.active_windows >= 3 THEN ROUND(cv.rate_cv, 3) END rate_cv, cv.active_windows
        FROM base b JOIN pr ON pr.ip = b.ip AND pr.rn = 1 JOIN cv ON cv.ip = b.ip
        ORDER BY b.distinct_dsts DESC""", ).df()


def decorate(df, name, totals):
    df = df.copy()
    df.insert(0, 'rank', range(1, len(df) + 1))
    if name == 'Q2':
        df['proto'] = df.proto_num.map(lambda p: PROTO_NAMES.get(int(p), str(int(p))))
        df['pkt_pct'] = (100 * df.pkts / df.pkts.sum()).round(2)
        df['byte_pct'] = (100 * df.bytes / df.bytes.sum()).round(2)
        df = df[['rank', 'proto', 'proto_num', 'pkts', 'pkt_pct', 'bytes', 'byte_pct']]
    if name in ('Q1', 'Q3', 'Q4'):
        col = 'pkts_sent' if 'pkts_sent' in df else 'pkts'
        df['pct_of_total_pkts'] = (100 * df[col] / totals['pkts']).round(2)
    if name == 'Q7':
        df['dominant_proto'] = df.dominant_proto.map(lambda p: PROTO_NAMES.get(int(p), str(int(p))))
        df['steady_sweep'] = ((df.pkts_per_dst < 1.5) & (df.rate_cv < 0.1) & (df.distinct_dsts > 100_000))
    for c in df.columns:
        if df[c].dtype.kind == 'f' and c not in ('pkt_pct', 'byte_pct', 'pct_of_total_pkts', 'pkts_per_dst',
                                                  'dominant_proto_pct', 'rate_cv'):
            if (df[c].dropna() % 1 == 0).all():
                df[c] = df[c].astype('Int64')
    return df


HINT_ANON = 'NOTE: IP addresses are anonymised; do not infer owners/organisations from them.\n'
HINT = ('NOTE: Internet measurement probers (e.g. USC/ANT census) typically send ICMP echo, ~1 packet per '
        'destination, at a near-constant rate (low rate_cv) to millions of destinations; Q7.steady_sweep flags this.\n'
        'NOTE: Q4 distinct_dsts counts destination IP addresses (not ports); distinct_dports counts ports.')


def build_context(t, level, tables, totals):
    hdr = ['NETWORK TRAFFIC ANALYSIS CONTEXT', '=' * 48,
           f'Trace      : {t.info}',
           f'Data level : {"PACKET-LEVEL (every packet)" if not level.startswith("flow") else "FLOW-LEVEL (bidirectional flow records; per-packet timing/flags not available)"}',
           f'Duration   : {totals["duration"]:.1f} s',
           f'Total pkts : {totals["pkts"]:,}' + ('' if not level.startswith('flow') else f'  (flow coverage {totals["coverage_pct"]:.1f}% of captured packets)'),
           (f'Total flows: {totals["flows"]:,}  (NFStream, inactive timeout {totals["idle_timeout"]} s, '
            f'active timeout {totals["active_timeout"]} s)') if level.startswith('flow') else 'Total flows: n/a',
           (HINT_ANON if t.a.dataset == 'mawi' else '') + HINT, '']
    titles = {
        'Q1': 'Q1 — Top source IPs by packets SENT',
        'Q2': 'Q2 — Protocol distribution',
        'Q3': 'Q3 — Top 15 destination ports (packets sent TO the port)',
        'Q4': 'Q4 — Top source IPs by distinct destination IPs (fan-out)',
        'Q5': 'Q5 — Top source IPs by unanswered TCP SYN attempts (SYN with no SYN-ACK on the same 4-tuple)',
        'Q6': 'Q6 — Top 5-second burst windows (>500 pkts)' + ('' if not level.startswith('flow') else ' [approximate: flow packets spread uniformly over flow lifetime]'),
        'Q7': 'Q7 — Behaviour features of candidate IPs (union of Q4 and Q5)',
    }
    body = []
    for q in ['Q1', 'Q2', 'Q3', 'Q4', 'Q5', 'Q6', 'Q7']:
        body += [titles[q] + ':', tables[q].to_string(index=False), '']
    return '\n'.join(hdr + body)


def stage_sql(t):
    a, K = t.a, t.a.top_k
    con = t.connect(read_only=False)
    ts_min, ts_max, n_pkts = con.execute('SELECT MIN(ts), MAX(ts), COUNT(*) FROM packets').fetchone()
    facts = {}
    levels = [('packet', None)]
    for prof in t.profiles:
        if table_exists(con, prof['table']):
            levels.append((prof['level'], prof))
        else:
            log(t.date, f'no {prof["table"]} table — run the flows stage; skipping {prof["level"]}')
    for level, prof in levels:
        qs = pkt_queries(K) if prof is None else flow_queries(K, prof['table'])
        if prof is not None:
            con.execute(flow_sent_sql(prof['table']))
            n_flows, f_pkts = con.execute(f'SELECT COUNT(*), SUM(bidirectional_pkts) FROM {prof["table"]}').fetchone()
            totals = dict(pkts=int(f_pkts), flows=int(n_flows), duration=ts_max - ts_min,
                          coverage_pct=100 * f_pkts / n_pkts, idle_timeout=prof['idle'], active_timeout=prof['active'])
        else:
            totals = dict(pkts=int(n_pkts), flows=None, duration=ts_max - ts_min, coverage_pct=100.0)
        raw, qt = {}, {}
        for q, sql in qs.items():
            t0 = time.time()
            raw[q] = con.execute(sql).df()
            qt[q] = round(time.time() - t0, 3)
            log(t.date, f'{level} {q} {qt[q]:.1f}s')
        cands = list(dict.fromkeys(list(raw['Q4'].src_ip) + list(raw['Q5'].src_ip)))
        t0 = time.time()
        raw['Q7'] = features(con, 'packet' if prof is None else 'flow', cands)
        qt['Q7'] = round(time.time() - t0, 3)
        tables = {q: decorate(df, q, totals) for q, df in raw.items()}
        ctx = build_context(t, level, tables, totals)
        (t.out / f'context_{level}.txt').write_text(ctx)
        facts[level] = {'totals': totals, 'query_seconds': qt, 'candidates': cands,
                        'tables': {q: json.loads(df.to_json(orient='records')) for q, df in tables.items()},
                        'context_chars': len(ctx)}
        for q, s in qt.items():
            t.time(f'sql_{level}_{q}_s', s)
    con.close()
    (t.out / 'facts.json').write_text(json.dumps(facts, indent=2, default=str))
    log(t.date, 'facts + contexts written')

# ════════════════════════════════════════════════════════════════════
# Stage 4 — LLM
# ════════════════════════════════════════════════════════════════════
SYSTEM_PROMPT = """You are an expert network security analyst.
You are given tables computed by SQL over a real network traffic capture; they are ground truth.
Answer strictly from the context. Every number you state must come from the context or be an explicit,
correct computation from it. Do not infer organisations, owners or locations from IP addresses.
If the context is insufficient, say so. Mark anything beyond the data as an inference."""

Q9 = ('Summarise the overall traffic pattern of this capture in plain language. '
      'What kind of traffic dominates? What is notable about this trace?')
Q10 = ('Which IP addresses look anomalous or suspicious? Return every such IP you can justify from the tables. '
       'For each, give the table(s) supporting it, a behaviour class, a confidence in [0,1] and a one-sentence rationale. '
       'Classes: host_sweep (many destination IPs, few ports), port_scan (many ports), syn_flood (many SYNs to few targets), '
       'volumetric_flood, measurement_probe, heavy_hitter_benign, tunnel, other.')
BEHAVIOURS = ['host_sweep', 'port_scan', 'syn_flood', 'volumetric_flood', 'measurement_probe',
              'heavy_hitter_benign', 'tunnel', 'other']
Q10_SCHEMA = {'type': 'object', 'required': ['findings'], 'properties': {'findings': {'type': 'array', 'items': {
    'type': 'object', 'required': ['ip', 'evidence', 'behaviour', 'confidence', 'rationale'],
    'properties': {'ip': {'type': 'string'},
                   'evidence': {'type': 'array', 'items': {'type': 'string', 'enum': ['Q1', 'Q2', 'Q3', 'Q4', 'Q5', 'Q6', 'Q7']}},
                   'behaviour': {'type': 'string', 'enum': BEHAVIOURS},
                   'confidence': {'type': 'number'},
                   'rationale': {'type': 'string'}}}}}}
MODEL_THINK = {'qwen3.8:latest': False, 'nemotron-3.5-lightning:30b': False, 'qwen3.6:35b-a3b': False}


def ollama_chat(a, model, context, question, seed, schema=None):
    msgs = [{'role': 'system', 'content': SYSTEM_PROMPT},
            {'role': 'user', 'content': f'Network traffic analysis context:\n\n{context}\n\nQuestion: {question}'}]
    body = {'model': model, 'messages': msgs, 'stream': False,
            'options': {'temperature': a.temperature, 'seed': seed, 'num_predict': a.num_predict, 'num_ctx': a.num_ctx}}
    if schema:
        body['format'] = schema
    if model in MODEL_THINK:
        body['think'] = MODEL_THINK[model]
    req = urllib.request.Request(f'{a.ollama_host}/api/chat', data=json.dumps(body).encode(),
                                 headers={'Content-Type': 'application/json'}, method='POST')
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=a.llm_timeout) as r:
        res = json.loads(r.read())
    msg = res.get('message', {})
    ns = 1e9
    return {'answer': msg.get('content') or msg.get('thinking', ''), 'wall_s': time.time() - t0,
            'done_reason': res.get('done_reason'), 'prompt_tokens': res.get('prompt_eval_count'),
            'output_tokens': res.get('eval_count'),
            'prompt_eval_s': (res.get('prompt_eval_duration') or 0) / ns, 'eval_s': (res.get('eval_duration') or 0) / ns,
            'load_s': (res.get('load_duration') or 0) / ns}


def model_info(a, model):
    try:
        req = urllib.request.Request(f'{a.ollama_host}/api/show', data=json.dumps({'model': model}).encode(),
                                     headers={'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req, timeout=30) as r:
            info = json.loads(r.read())
        return {'details': info.get('details'), 'modified_at': info.get('modified_at')}
    except Exception as e:
        return {'error': str(e)}


def stage_llm(t):
    a = t.a
    runs_path = t.out / 'llm_runs.jsonl'
    done = set()
    if runs_path.exists() and 'llm' not in a.force:
        for l in runs_path.read_text().splitlines():
            r = json.loads(l)
            if not r.get('error'):
                done.add((r['model'], r['level'], r['question'], r['seed'], r.get('context_sha'),
                          r.get('num_predict'), r.get('num_ctx')))
    elif runs_path.exists():
        runs_path.unlink()
    meta = {m: model_info(a, m) for m in a.models}
    (t.out / 'models.json').write_text(json.dumps(meta, indent=2, default=str))
    facts = json.loads((t.out / 'facts.json').read_text())
    levels = [lv for lv in facts if (t.out / f'context_{lv}.txt').exists()]
    with open(runs_path, 'a') as fout:
        for model in a.models:
            for level in levels:
                ctx = (t.out / f'context_{level}.txt').read_text()
                sha = __import__('hashlib').sha256(ctx.encode()).hexdigest()[:16]
                for qname, q, schema in [('Q9', Q9, None), ('Q10', Q10, Q10_SCHEMA)]:
                    for seed in range(a.seeds):
                        key = (model, level, qname, seed, sha, a.num_predict, a.num_ctx)  # new context/limits => re-run
                        if key in done:
                            continue
                        rec = {'model': model, 'level': level, 'question': qname, 'seed': seed, 'context_sha': sha,
                               'temperature': a.temperature, 'num_predict': a.num_predict, 'num_ctx': a.num_ctx,
                               'ts': datetime.now(timezone.utc).isoformat()}
                        try:
                            rec.update(ollama_chat(a, model, ctx, q, seed, schema))
                        except Exception as e:
                            rec['error'] = repr(e)
                        fout.write(json.dumps(rec) + '\n')
                        fout.flush()
                        log(t.date, f'{model} {level} {qname} seed={seed} '
                                    f'{rec.get("wall_s", 0):.1f}s done={rec.get("done_reason")} '
                                    f'out={rec.get("output_tokens")} {rec.get("error", "")}')

# ════════════════════════════════════════════════════════════════════
# Stage 5 — evaluation
# ════════════════════════════════════════════════════════════════════
IPV4_RE = r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])'
IPV6_RE = r'(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}(?::|[0-9a-fA-F]{1,4})?(?::[0-9a-fA-F]{1,4})*(?![0-9a-fA-F:])'


V6_TOKEN = re.compile(r'(?<![0-9A-Za-z:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Za-z:])')
TIME_RE = re.compile(r'^\d{1,2}:\d{2}(:\d{2})?$')


def ips_in(text):
    """IPv4 + IPv6 (incl. '::' compression such as fe80::1:2, and abbreviated prefixes like 2001:c65e:)."""
    import ipaddress
    out = set(re.findall(IPV4_RE, text))
    for x in V6_TOKEN.findall(text):
        if TIME_RE.match(x) or x.count(':') < 2 or not re.search(r'[0-9A-Fa-f]{2}', x):
            continue
        try:
            out.add(str(ipaddress.ip_address(x)) if x == str(ipaddress.ip_address(x)) else x)
        except ValueError:
            out.add(x)                         # partial / abbreviated (handled as prefix ref)
    return out


def split_unknown_ips(found, ctx_ips):
    """Split IP strings absent from the context into
    - prefix references: a subnet written as x.y.z.0 (e.g. '83.220.176.0/24') or an abbreviated IPv6
      prefix (e.g. '2001:c65e:...') that covers at least one IP of the context -> aggregation, not invention;
    - invented: anything else."""
    import ipaddress
    v4 = [c for c in ctx_ips if ':' not in c]
    v6 = [c for c in ctx_ips if ':' in c]
    prefix, invented = [], []
    for x in sorted(set(found) - set(ctx_ips)):
        if ':' not in x:
            o = x.split('.')
            if o[-1] == '0' and any(c.split('.')[:3] == o[:3] for c in v4):
                prefix.append(x)
                continue
            if o[-2:] == ['0', '0'] and any(c.split('.')[:2] == o[:2] for c in v4):
                prefix.append(x)
                continue
        else:
            stem = x.rstrip(':')
            try:
                ipaddress.ip_address(x)
                valid = True
            except ValueError:
                valid = False
            if (not valid or x.endswith('::')) and stem and any(c.startswith(stem) for c in v6):
                prefix.append(x)
                continue
        invented.append(x)
    return invented, prefix


def load_labels(t):
    if not t.labels.exists():
        return None
    df = pd.read_csv(t.labels, skipinitialspace=True, skiprows=1, dtype=str,
                     names=['anomalyID', 'srcIP', 'srcPort', 'dstIP', 'dstPort', 'taxonomy', 'heuristic', 'nbDetectors', 'label'])
    df = df[df.label.str.strip().isin(['anomalous', 'suspicious'])]
    clean = lambda s: {x.strip() for x in s.dropna() if x.strip() not in ('', 'nan')}
    src, dst = clean(df.srcIP), clean(df.dstIP)
    tax = {}
    for _, r in df.iterrows():
        for ip in (r.srcIP, r.dstIP):
            if isinstance(ip, str) and ip.strip():
                tax.setdefault(ip.strip(), set()).add(coarse_taxonomy(str(r.taxonomy)))
    return {'src': src, 'any': src | dst, 'tax': tax, 'n_rows': len(df)}


def coarse_taxonomy(tx):
    """Map MAWILab taxonomy strings onto the coarse classes used in Q10."""
    tx = tx.lower()
    if 'ntsc' in tx or 'ptmp' in tx or 'scan' in tx:
        return 'scan'
    if 'flood' in tx or 'dos' in tx or 'mptp' in tx:
        return 'flood'
    if 'alphfl' in tx or 'large' in tx:
        return 'heavy'
    return 'other'


COARSE = {'host_sweep': 'scan', 'port_scan': 'scan', 'measurement_probe': 'scan', 'syn_flood': 'flood',
          'volumetric_flood': 'flood', 'heavy_hitter_benign': 'heavy', 'tunnel': 'other', 'other': 'other'}


def prf(pred, gt):
    if gt is None:
        return None
    tp = len(pred & gt)
    p = tp / len(pred) if pred else 0.0
    r = tp / len(gt) if gt else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {'tp': tp, 'n_pred': len(pred), 'n_gt': len(gt), 'precision': round(p, 4), 'recall': round(r, 4), 'f1': round(f, 4)}


NUM_RE = re.compile(r'(\d[\d,]*(?:\.\d+)?)\s*(million|billion|thousand|[kKMB])?\b')
SCALE = {'million': 1e6, 'billion': 1e9, 'thousand': 1e3, 'k': 1e3, 'K': 1e3, 'M': 1e6, 'B': 1e9}


def numbers_in(text):
    text = re.sub(IPV4_RE, ' ', text)
    text = re.sub(IPV6_RE, ' ', text)
    text = re.sub(r'\b(19|20)\d{2}-\d{2}-\d{2}\b|\b\d{10}(?:\.\d+)?\b', ' ', text)   # dates, epoch timestamps
    out = []
    for num, unit in NUM_RE.findall(text):
        try:
            v = float(num.replace(',', '')) * SCALE.get(unit, 1)
        except ValueError:
            continue
        if v >= 1000 or unit:
            out.append(v)
    return out


def reference_numbers(level_facts):
    vals = set()
    for rows in level_facts['tables'].values():
        for row in rows:
            nums = [v for v in row.values() if isinstance(v, (int, float)) and not isinstance(v, bool) and v]
            vals.update(nums)
            for x in nums:                     # within-row ratios (pkts/dst, share ...)
                for y in nums:
                    if y:
                        vals.add(x / y)
    tot = level_facts['totals']
    vals.update(v for v in tot.values() if isinstance(v, (int, float)) and v)
    if tot.get('duration'):
        for v in list(vals):
            if v > 1000:
                vals.add(v / tot['duration'])            # per-second rates
                vals.add(v / 5)                          # per-second within a 5 s window
    return sorted(vals)


def supported(v, refs, tol=0.01):
    import bisect
    i = bisect.bisect_left(refs, v * (1 - tol))
    return i < len(refs) and refs[i] <= v * (1 + tol)


ATTACK_CLASSES = {'host_sweep', 'port_scan', 'syn_flood', 'volumetric_flood'}


def eval_run(r, ctx_ips, cands, pkt_cands, labels, refs, benign=False):
    out = {k: r.get(k) for k in ('model', 'level', 'question', 'seed', 'wall_s', 'done_reason',
                                  'prompt_tokens', 'output_tokens', 'error')}
    out['truncated'] = r.get('done_reason') == 'length'
    ans = r.get('answer') or ''
    if r['question'] == 'Q10':
        try:
            findings = json.loads(ans).get('findings', [])
            out['parse_ok'] = True
        except Exception:
            findings, out['parse_ok'] = [{'ip': ip} for ip in ips_in(ans)], False
        ips = {str(f.get('ip', '')).strip() for f in findings if f.get('ip')}
        inv, pre = split_unknown_ips(ips, ctx_ips)
        out.update(n_findings=len(ips), invented_ips=inv, prefix_refs=pre,
                   recall_ctx=round(len(ips & set(cands)) / len(cands), 4) if cands else None,
                   recall_vs_packet_cands=round(len(ips & set(pkt_cands)) / len(pkt_cands), 4) if pkt_cands else None,
                   behaviours={b: sum(1 for f in findings if f.get('behaviour') == b) for b in BEHAVIOURS})
        if benign:   # every flagged attack behaviour is a false alarm by construction
            fa = {str(f.get('ip')) for f in findings if f.get('behaviour') in ATTACK_CLASSES}
            out.update(fa_ips=len(fa), fa_any=bool(fa), empty_answer=not ips)
        if labels:
            out['mawilab_src'] = prf(ips, labels['src'])
            out['mawilab_any'] = prf(ips, labels['any'])
            hits = [f for f in findings if f.get('ip') in labels['tax']]
            ok = sum(1 for f in hits if COARSE.get(f.get('behaviour'), 'other') in labels['tax'][f['ip']])
            out['class_acc_on_tp'] = round(ok / len(hits), 4) if hits else None
    else:
        nums = numbers_in(ans)
        uns = [v for v in nums if not supported(v, refs)]
        out.update(n_numbers=len(nums), unsupported_numbers=uns[:50],
                   numeric_faithfulness=round(1 - len(uns) / len(nums), 4) if nums else None,
                   **dict(zip(('invented_ips', 'prefix_refs'), split_unknown_ips(ips_in(ans), ctx_ips))))
    return out


RANK_COL = {'Q1': 'pkts_sent', 'Q4': 'distinct_dsts', 'Q5': 'unanswered_attempts'}


def above_cut(rows, q):
    """IPs whose ranking value is strictly above the last (k-th) value of the table."""
    if not rows:
        return []
    col = RANK_COL[q]
    cut = rows[-1][col]
    return [r['src_ip'] for r in rows if r[col] > cut]


def jaccard(a, b):
    a, b = set(a), set(b)
    return {'shared': len(a & b), 'jaccard': round(len(a & b) / len(a | b), 3) if a | b else None}


def agg(vals):
    vals = [v for v in vals if isinstance(v, (int, float)) and v is not None]
    if not vals:
        return None
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    return {'mean': round(m, 4), 'sd': round(sd, 4), 'ci95': round(1.96 * sd / math.sqrt(len(vals)), 4), 'n': len(vals)}


def stage_eval(t):
    facts = json.loads((t.out / 'facts.json').read_text())
    labels = load_labels(t) if t.a.dataset == 'mawi' else None
    if labels is None and t.a.dataset == 'mawi':
        log(t.date, f'no MAWILab label file {t.labels.name} — detection metrics skipped')
    res = {'trace': t.date, 'pipeline_version': PIPELINE_VERSION, 'mawilab_rows': labels and labels['n_rows']}
    # SQL-level agreement packet vs flow
    res['flow_levels'] = {}
    pq6 = max((r['pkts_in_window'] for r in facts['packet']['tables']['Q6']), default=None)
    for lv, f in facts.items():
        if not lv.startswith('flow'):
            continue
        fq6 = max((r['pkts_in_window'] for r in f['tables']['Q6']), default=None)
        res['flow_levels'][lv] = {
            'idle_timeout': f['totals'].get('idle_timeout'), 'active_timeout': f['totals'].get('active_timeout'),
            'flows': f['totals']['flows'], 'coverage_pct': round(f['totals']['coverage_pct'], 2),
            'sql_jaccard': {q: jaccard([r['src_ip'] for r in facts['packet']['tables'][q]],
                                       [r['src_ip'] for r in f['tables'][q]]) for q in ('Q1', 'Q4', 'Q5')},
            # ties at the top-k boundary make the cut arbitrary: compare only IPs above the k-th value
            'sql_jaccard_untied': {q: jaccard(above_cut(facts['packet']['tables'][q], q),
                                              above_cut(f['tables'][q], q)) for q in ('Q1', 'Q4', 'Q5')},
            'burst_max_ratio_flow_over_packet': round(fq6 / pq6, 3) if pq6 and fq6 else None}
    # SQL baseline (no LLM): union of Q4/Q5 top-k
    res['baseline_sql'] = {lv: {'mawilab_src': prf(set(f['candidates']), labels and labels['src']),
                                'mawilab_any': prf(set(f['candidates']), labels and labels['any']),
                                'n_flagged': len(f['candidates'])}
                           for lv, f in facts.items()}
    # LLM runs
    runs_path = t.out / 'llm_runs.jsonl'
    rows = []
    if runs_path.exists():
        ctx_ips = {lv: ips_in((t.out / f'context_{lv}.txt').read_text()) for lv in facts}
        refs = {lv: reference_numbers(f) for lv, f in facts.items()}
        pkt_c = facts['packet']['candidates']
        import hashlib
        cur_sha = {lv: hashlib.sha256((t.out / f'context_{lv}.txt').read_text().encode()).hexdigest()[:16] for lv in facts}
        latest = {}
        for l in runs_path.read_text().splitlines():
            r = json.loads(l)
            if r.get('level') in cur_sha and r.get('context_sha') != cur_sha[r['level']]:
                continue                                   # stale run from an older context
            k = (r.get('model'), r.get('level'), r.get('question'), r.get('seed'))
            if r.get('error') and k in latest and not latest[k].get('error'):
                continue                                   # keep a good run over a later failed retry
            latest[k] = r                                  # file order = chronological: keep the latest
        for r in latest.values():
            if r.get('level') not in facts:
                continue                                   # level no longer produced (e.g. old timeout profile)
            if r.get('error'):
                rows.append({k: r.get(k) for k in ('model', 'level', 'question', 'seed', 'error')})
                continue
            rows.append(eval_run(r, ctx_ips[r['level']], facts[r['level']]['candidates'], pkt_c, labels, refs[r['level']],
                                 benign=t.a.dataset == 'iotzoo'))
    (t.out / 'eval_runs.jsonl').write_text('\n'.join(json.dumps(r, default=str) for r in rows) + '\n')
    summary = []
    groups = {}
    for r in rows:
        groups.setdefault((r['model'], r['level'], r['question']), []).append(r)
    for (m, lv, q), rs in sorted(groups.items()):
        ok = [r for r in rs if not r.get('error')]
        s = {'trace': t.date, 'model': m, 'level': lv, 'question': q, 'runs': len(rs), 'errors': len(rs) - len(ok),
             'truncation_rate': agg([float(r['truncated']) for r in ok]),
             'latency_s': agg([r['wall_s'] for r in ok]), 'output_tokens': agg([r['output_tokens'] for r in ok]),
             'prompt_tokens': agg([r['prompt_tokens'] for r in ok]),
             'invented_ip_rate': agg([float(bool(r.get('invented_ips'))) for r in ok]),
             'prefix_ref_rate': agg([float(bool(r.get('prefix_refs'))) for r in ok])}
        if q == 'Q10':
            s.update(parse_ok_rate=agg([float(r['parse_ok']) for r in ok]),
                     recall_ctx=agg([r['recall_ctx'] for r in ok]),
                     recall_vs_packet_cands=agg([r['recall_vs_packet_cands'] for r in ok]),
                     n_findings=agg([r['n_findings'] for r in ok]))
            if t.a.dataset == 'iotzoo':
                s.update(false_alarm_any=agg([float(r['fa_any']) for r in ok]),
                         false_alarm_ips=agg([r['fa_ips'] for r in ok]),
                         empty_answer_rate=agg([float(r['empty_answer']) for r in ok]))
            if labels:
                for k in ('mawilab_src', 'mawilab_any'):
                    for mtr in ('precision', 'recall', 'f1'):
                        s[f'{k}_{mtr}'] = agg([r[k][mtr] for r in ok])
                s['class_acc_on_tp'] = agg([r['class_acc_on_tp'] for r in ok])
        else:
            s['numeric_faithfulness'] = agg([r['numeric_faithfulness'] for r in ok])
        summary.append(s)
    res['llm_summary'] = summary
    res['timings'] = t.timings
    (t.out / 'eval.json').write_text(json.dumps(res, indent=2, default=str))
    log(t.date, 'eval written')
    return res


def write_global_summary(a, results):
    flat = []
    for res in results:
        fl = res.get('flow_levels', {})

        def base(level):
            b = {'trace': res['trace'], 'level': level}
            if level in fl:
                d = fl[level]
                b.update(idle_timeout=d['idle_timeout'], active_timeout=d['active_timeout'], flows=d['flows'],
                         flow_coverage_pct=d['coverage_pct'], burst_ratio=d['burst_max_ratio_flow_over_packet'],
                         **{f'sql_jaccard_{q}': j['jaccard'] for q, j in d['sql_jaccard'].items()},
                         **{f'sql_jaccard_untied_{q}': j['jaccard'] for q, j in d.get('sql_jaccard_untied', {}).items()})
            return b
        for lv, b in res.get('baseline_sql', {}).items():
            if a.dataset == 'iotzoo':     # rankings always return top-k IPs: all are false alarms on benign traffic
                flat.append({**base(lv), 'system': 'sql_baseline', 'question': 'Q10',
                             'false_alarm_any': float(b['n_flagged'] > 0), 'false_alarm_ips': b['n_flagged']})
            elif b['mawilab_src']:
                flat.append({**base(lv), 'system': 'sql_baseline', 'question': 'Q10',
                             'mawilab_src_precision': b['mawilab_src']['precision'],
                             'mawilab_src_recall': b['mawilab_src']['recall']})
        for s in res.get('llm_summary', []):
            row = {**base(s['level']), 'system': 'llm', 'model': s['model'], 'question': s['question']}
            for k, v in s.items():
                if isinstance(v, dict) and 'mean' in v:
                    row[k] = v['mean']
                    row[k + '_ci95'] = v['ci95']
            flat.append(row)
        if not res.get('llm_summary') and not res.get('baseline_sql'):
            for lv in fl:
                flat.append({**base(lv), 'system': 'sql_only'})
    if flat:
        p = Path(a.results_dir) / ('summary.csv' if a.dataset == 'mawi' else f'summary_{a.dataset}.csv')
        df = pd.DataFrame(flat)
        df.to_csv(p, index=False)
        print(f'\nGlobal summary: {p}')
        # mean over traces/windows per (system, model, level, question) — e.g. over the 32 IoT-Zoo windows
        num = [c for c in df.columns if c not in ('trace', 'level', 'system', 'model', 'question')
               and not c.endswith('_ci95') and pd.api.types.is_numeric_dtype(df[c])]
        keys = [k for k in ('system', 'model', 'level', 'question') if k in df.columns]
        g = df.fillna({'model': '-'}).groupby(keys)[num]
        agg_df = g.mean().round(4).join(g.size().rename('n_traces')).reset_index()
        p2 = p.with_name(p.stem + '_by_model.csv')
        agg_df.to_csv(p2, index=False)
        print(f'Aggregated over traces: {p2}')


# ════════════════════════════════════════════════════════════════════
def main():
    a = get_args()
    print(f'DATA_DIR    : {a.data_dir}\nDB_DIR      : {a.db_dir}\nRESULTS_DIR : {a.results_dir}\n'
          f'OLLAMA_HOST : {a.ollama_host}', flush=True)
    if not Path(a.data_dir).is_dir():
        sys.exit(f'DATA_DIR {a.data_dir} does not exist — pass --data-dir /path/to/pcaps (or set DATA_DIR)')
    (Path(a.results_dir)).mkdir(parents=True, exist_ok=True)
    (Path(a.results_dir) / 'run_config.json').write_text(json.dumps(
        {k: (sorted(v) if isinstance(v, set) else v) for k, v in vars(a).items()}, indent=2))
    fns = {'parse': stage_parse, 'flows': stage_flows, 'sql': stage_sql, 'llm': stage_llm, 'eval': stage_eval}
    results, failed = [], []
    for d in a.dates:
        t = Trace(d, a)
        log(d, f'stages {a.stages}')
        try:
            for s in STAGES:
                if s in a.stages:
                    t0 = time.time()
                    out = fns[s](t)
                    t.time(f'stage_{s}_wall_s', time.time() - t0)
                    if s == 'eval':
                        results.append(out)
        except Exception as e:
            import traceback
            traceback.print_exc()
            log(d, f'FAILED: {e!r} — continuing with next trace')
            failed.append(d)
    if 'eval' in a.stages:
        write_global_summary(a, results)
    if failed:
        print(f'Failed traces: {failed}')
        sys.exit(1)


if __name__ == '__main__':
    main()
