"""
Step 1: Parse PCAP to Parquet chunks (v2).

Changes vs v1 (see claude/pipeline_modifications.md):
  * Resumable: chunks are cut on *pcap record* boundaries and written atomically
    (tmp -> rename) with a manifest, so a killed run resumes instead of leaving
    a silently incomplete dataset.
  * Correct L4 parsing: non-first IPv4 fragments and IPv6 fragments are not
    parsed as TCP/UDP (v1 produced garbage ports/flags for them).
  * IPv6: protocol = final upper-layer header (after extension headers), and
    length = plen + 40 so IPv4/IPv6 byte counts are comparable.
  * Packets whose L4 header is truncated are KEPT (ports=0, l4_ok=False)
    instead of being dropped as "errors".
  * New columns: icmp_type, icmp_code, ttl, ip_id, tcp_win, is_frag, l4_ok
    (prober/scanner fingerprinting: e.g. ICMP echo census, ZMap ip_id=54321).
  * Columnar buffers + zstd parquet (lower RAM, faster); .pcap.gz supported.
  * Per-class counters, error types and timings saved to a manifest JSON
    (needed for validation against MAWI totals and for the cost RQ).

Usage:
  python3 /workspace/scripts/pcap_to_chunks.py            # parse / resume
  FORCE=1 python3 /workspace/scripts/pcap_to_chunks.py    # re-parse from scratch

Environment:
  DATA_DIR   — default /workspace/data
  TRACE_DATE — default 202411191400
  CHUNK_SIZE — pcap records per chunk, default 5000000
"""
import dpkt, socket, time, os, glob, gzip, json, sys, collections
import pyarrow as pa
import pyarrow.parquet as pq

DATA_DIR   = os.environ.get('DATA_DIR', os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data'))
TRACE_DATE = os.environ.get('TRACE_DATE', '202411191400')
CHUNK_SIZE = int(os.environ.get('CHUNK_SIZE', '5000000'))
FORCE      = os.environ.get('FORCE', '0') == '1'
VERSION    = '2.0'

PCAP_FILE = next((p for p in (f'{DATA_DIR}/{TRACE_DATE}.pcap',
                              f'{DATA_DIR}/{TRACE_DATE}.pcap.gz') if os.path.exists(p)), None)
if PCAP_FILE is None:
    sys.exit(f'PCAP not found for {TRACE_DATE} in {DATA_DIR}')
MANIFEST = f'{DATA_DIR}/{TRACE_DATE}_chunks_manifest.json'
CHUNK_GLOB = f'{DATA_DIR}/{TRACE_DATE}_chunk_*.parquet'

def log(msg):
    print(f'[{time.strftime("%H:%M:%S")}] {msg}', flush=True)

# ── Schema ───────────────────────────────────────────────────────
PROTO_MAP = {6: 'TCP', 17: 'UDP', 1: 'ICMP', 58: 'ICMPv6'}
SCHEMA = pa.schema([
    ('ts',         pa.float64()),
    ('src_ip',     pa.string()),
    ('dst_ip',     pa.string()),
    ('proto',      pa.string()),
    ('proto_num',  pa.int16()),
    ('src_port',   pa.int32()),
    ('dst_port',   pa.int32()),
    ('length',     pa.int32()),   # IP total length (v4: ip.len, v6: plen+40)
    ('tcp_flags',  pa.int16()),
    ('ip_version', pa.int8()),
    ('ttl',        pa.int16()),   # v4 TTL / v6 hop limit
    ('ip_id',      pa.int32()),   # v4 only, -1 for v6
    ('tcp_win',    pa.int32()),   # -1 if not TCP
    ('icmp_type',  pa.int16()),   # -1 if not ICMP/ICMPv6
    ('icmp_code',  pa.int16()),
    ('is_frag',    pa.bool_()),
    ('l4_ok',      pa.bool_()),   # L4 header parsed successfully
])
FIELDS = SCHEMA.names

# ── Manifest / resume ────────────────────────────────────────────
def load_manifest():
    if os.path.exists(MANIFEST):
        with open(MANIFEST) as f:
            return json.load(f)
    return None

def save_manifest(m):
    tmp = MANIFEST + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(m, f, indent=2)
    os.replace(tmp, MANIFEST)

for t in glob.glob(f'{DATA_DIR}/{TRACE_DATE}_chunk_*.tmp'):
    os.remove(t)                                   # leftovers of a killed write

man = load_manifest()
legacy = sorted(glob.glob(CHUNK_GLOB))
if not FORCE and man is None and legacy:
    # Chunks from v1 (no manifest): adopt them instead of re-parsing (hours on big traces).
    # Known v1 limitations: non-first fragments may carry bogus ports/flags, IPv6 length excludes the
    # 40-byte header, no ttl/ip_id/icmp columns. Use FORCE=1 to re-parse with v2.
    rows = sum(pq.ParquetFile(p).metadata.num_rows for p in legacy)
    man = {'version': 'legacy-v1', 'trace': TRACE_DATE, 'pcap': PCAP_FILE, 'complete': True,
           'chunks': [{'file': os.path.basename(p), 'rows': pq.ParquetFile(p).metadata.num_rows} for p in legacy],
           'counters': {'rows': rows}, 'error_types': {}, 'parse_seconds': 0.0, 'chunk_size': None}
    save_manifest(man)
    log(f'Adopted {len(legacy)} existing v1 chunks ({rows:,} rows) without re-parsing. FORCE=1 re-parses with v2.')
    sys.exit(0)
if FORCE or man is None or man.get('version') not in (VERSION, 'legacy-v1'):
    for p in glob.glob(CHUNK_GLOB):
        os.remove(p)
    man = {'version': VERSION, 'trace': TRACE_DATE, 'pcap': PCAP_FILE,
           'pcap_bytes': os.path.getsize(PCAP_FILE), 'chunk_size': CHUNK_SIZE,
           'chunks': [], 'complete': False, 'counters': {}, 'error_types': {},
           'parse_seconds': 0.0}
if man['complete']:
    log(f'Already complete: {len(man["chunks"])} chunks, '
        f'{man["counters"].get("rows", 0):,} rows. Use FORCE=1 to re-parse.')
    sys.exit(0)
if man['chunk_size'] != CHUNK_SIZE:
    sys.exit(f'CHUNK_SIZE changed ({man["chunk_size"]} -> {CHUNK_SIZE}); use FORCE=1')

done_chunks  = len(man['chunks'])
skip_records = done_chunks * CHUNK_SIZE
cnt  = collections.Counter(man['counters'])
errs = collections.Counter(man['error_types'])

log('pcap_to_chunks v2 starting')
print(f'  PCAP       : {PCAP_FILE} ({man["pcap_bytes"]/1e9:.1f} GB)')
print(f'  CHUNK_SIZE : {CHUNK_SIZE:,} pcap records')
print(f'  Resume     : {done_chunks} chunks done, skipping {skip_records:,} records')

# ── Buffers ──────────────────────────────────────────────────────
def new_buf():
    return {f: [] for f in FIELDS}

def flush_chunk(buf, idx, rec_start, rec_end):
    path = f'{DATA_DIR}/{TRACE_DATE}_chunk_{idx:04d}.parquet'
    tbl  = pa.Table.from_pydict(buf, schema=SCHEMA)
    pq.write_table(tbl, path + '.tmp', compression='zstd')
    os.replace(path + '.tmp', path)                # atomic
    man['chunks'].append({'file': os.path.basename(path), 'rows': tbl.num_rows,
                          'records': [rec_start, rec_end]})
    cnt['rows'] = sum(c['rows'] for c in man['chunks'])
    man['counters']    = dict(cnt)
    man['error_types'] = dict(errs)
    save_manifest(man)
    return tbl.num_rows

def v4_frag(ip):
    """(is_fragment, is_first_fragment) without the deprecated IP.off."""
    if hasattr(ip, 'offset'):                      # dpkt >= 1.9.8
        off, mf = ip.offset, ip.mf
    else:
        off, mf = (ip.off & dpkt.ip.IP_OFFMASK), bool(ip.off & dpkt.ip.IP_MF)
    return bool(off or mf), off == 0

DECODER = None   # set from the pcap link type: Ethernet, Linux cooked (SLL/SLL2), raw IP, BSD loopback


def l3_of(buf):
    if DECODER == 'raw':
        v = buf[0] >> 4 if buf else 0
        return dpkt.ip.IP(buf) if v == 4 else dpkt.ip6.IP6(buf) if v == 6 else None
    if DECODER == 'null':
        return dpkt.loopback.Loopback(buf).data
    return DECODER(buf).data


def parse(ts, buf, b):
    """Append one record to columnar buffer b. Returns a counter key."""
    try:
        ip = l3_of(buf)
    except Exception as e:
        errs['l2:' + type(e).__name__] += 1
        return 'bad_eth'
    if isinstance(ip, dpkt.ip.IP):
        ver, src, dst = 4, socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)
        proto, length, ttl, ipid = ip.p, ip.len, ip.ttl, ip.id
        frag, first_frag = v4_frag(ip)
    elif isinstance(ip, dpkt.ip6.IP6):
        ver = 6
        src = socket.inet_ntop(socket.AF_INET6, ip.src)
        dst = socket.inet_ntop(socket.AF_INET6, ip.dst)
        proto  = getattr(ip, 'p', ip.nxt)          # final header after ext headers
        length = ip.plen + 40
        ttl, ipid = ip.hlim, -1
        fh = getattr(ip, 'extension_hdrs', {}).get(dpkt.ip.IP_PROTO_FRAGMENT)
        frag = fh is not None
        first_frag = (not frag) or (getattr(fh, 'frag_off', 0) == 0)
    else:
        return 'non_ip'                            # ARP, LLDP, ... (explains total vs ip)

    sport = dport = flags = 0
    win = icmp_t = icmp_c = -1
    l4 = ip.data
    l4_ok = False
    if first_frag:
        if isinstance(l4, dpkt.tcp.TCP):
            sport, dport, flags, win, l4_ok = l4.sport, l4.dport, l4.flags, l4.win, True
        elif isinstance(l4, dpkt.udp.UDP):
            sport, dport, l4_ok = l4.sport, l4.dport, True
        elif isinstance(l4, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
            icmp_t, icmp_c, l4_ok = l4.type, l4.code, True
        elif proto in (6, 17, 1, 58):
            errs[f'l4_truncated:{proto}'] += 1     # kept with zeros, not dropped

    b['ts'].append(float(ts));  b['src_ip'].append(src);  b['dst_ip'].append(dst)
    b['proto'].append(PROTO_MAP.get(proto, str(proto)));  b['proto_num'].append(proto)
    b['src_port'].append(sport); b['dst_port'].append(dport)
    b['length'].append(length);  b['tcp_flags'].append(flags)
    b['ip_version'].append(ver); b['ttl'].append(ttl);    b['ip_id'].append(ipid)
    b['tcp_win'].append(win);    b['icmp_type'].append(icmp_t); b['icmp_code'].append(icmp_c)
    b['is_frag'].append(frag);   b['l4_ok'].append(l4_ok)
    return f'ipv{ver}'

# ── Parse ────────────────────────────────────────────────────────
opener = gzip.open if PCAP_FILE.endswith('.gz') else open
t0 = time.time()
buf, rec, chunk_start = new_buf(), 0, skip_records
with opener(PCAP_FILE, 'rb') as f:
    reader = dpkt.pcap.Reader(f)
    dl = reader.datalink()
    DECODER = {1: dpkt.ethernet.Ethernet, 113: dpkt.sll.SLL, 276: dpkt.sll2.SLL2,
               101: 'raw', 12: 'raw', 14: 'raw', 228: 'raw', 229: 'raw', 0: 'null', 108: 'null'}.get(dl)
    if DECODER is None:
        sys.exit(f'Unsupported link type {dl} (supported: Ethernet, Linux SLL/SLL2, raw IP, loopback)')
    log(f'link type {dl}')
    for ts, raw in reader:
        rec += 1
        if rec <= skip_records:
            continue
        cnt['records'] += 1
        key = parse(ts, raw, buf)
        cnt[key] += 1
        if rec - chunk_start >= CHUNK_SIZE:
            flush_chunk(buf, len(man['chunks']), chunk_start, rec)
            el = time.time() - t0
            log(f'chunk {len(man["chunks"])-1:04d} — {rec:,} records — '
                f'{(rec-skip_records)/el:,.0f} rec/s')
            buf, chunk_start = new_buf(), rec
            if os.environ.get('_STOP_AFTER') and len(man['chunks']) >= int(os.environ['_STOP_AFTER']):
                sys.exit('simulated crash (test hook)')

if buf['ts']:
    flush_chunk(buf, len(man['chunks']), chunk_start, rec)

elapsed = time.time() - t0
man.update(complete=True, total_records=rec, counters=dict(cnt),
           error_types=dict(errs), parse_seconds=man['parse_seconds'] + elapsed)
save_manifest(man)

log('Parse done')
print(f'  pcap records : {rec:,}')
print(f'  rows (IP)    : {cnt["rows"]:,}  (v4 {cnt["ipv4"]:,} / v6 {cnt["ipv6"]:,})')
print(f'  non-IP       : {cnt["non_ip"]:,}   bad Ethernet: {cnt["bad_eth"]:,}')
print(f'  L4 issues    : {dict(errs)}')
print(f'  chunks       : {len(man["chunks"])}')
print(f'  parse time   : {man["parse_seconds"]:.1f}s (this run {elapsed:.1f}s)')
print(f'  manifest     : {MANIFEST}')
