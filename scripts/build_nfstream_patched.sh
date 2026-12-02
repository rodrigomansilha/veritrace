#!/usr/bin/env bash
# build_nfstream_patched.sh — build NFStream with the IPv6-truncation fix into the repo's .venv.
#
# Why: stock NFStream discards IPv6 packets whose captured length is shorter than the IPv6 payload
# length (lib_engine.c: `caplen < 40 + plen -> drop`), while truncated IPv4 packets are kept.
# MAWI captures are truncated, so most IPv6 traffic never reaches the flow records.
# The patch removes the two IPv6 checks, so IPv6 is handled exactly like IPv4.
# Flow semantics, timeouts and byte accounting are unchanged (bytes still come from the IP header).
#
# Usage:  bash scripts/build_nfstream_patched.sh
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$REPO/third_party/nfstream"
PY="$REPO/.venv/bin/python"
NFSTREAM_COMMIT=1426d78597bbb8dcf556d65e9b413208c898444f   # version tested with the patch

# 1. build tools
missing=()
for t in git gcc make autoconf automake libtool pkg-config flex bison; do
  command -v "$t" >/dev/null || missing+=("$t")
done
if (( ${#missing[@]} )); then
  echo "!! missing build tools: ${missing[*]}"
  echo "   sudo apt-get install -y git build-essential autoconf automake libtool libtool-bin pkg-config flex bison libjson-c-dev"
  exit 1
fi
[[ -x "$PY" ]] || { python3 -m venv "$REPO/.venv"; }

# 2. sources at a fixed commit (with nDPI + libpcap submodules)
if [[ ! -d "$SRC/.git" ]]; then
  mkdir -p "$(dirname "$SRC")"
  git clone https://github.com/nfstream/nfstream.git "$SRC"
fi
cd "$SRC"
git fetch -q origin "$NFSTREAM_COMMIT" || true
git checkout -q -f "$NFSTREAM_COMMIT"
git submodule update --init --depth 1

# 3. patch (idempotent)
"$PY" - <<'EOF'
p = 'nfstream/engine/lib_engine.c'
s = open(p).read()
a = "  if (ipsize < sizeof(struct ndpi_ipv6hdr) + ip_len) return 0;\n"
b = "    if (caplen < (ip_offset + sizeof(struct ndpi_ipv6hdr) + ntohs(iph6->ip6_hdr.ip6_un1_plen))) return 0;\n"
if a in s or b in s:
    s = s.replace(a, "  /* truncated captures: tolerate caplen < plen, as done for IPv4 (tot_len) */\n")
    s = s.replace(b, "    /* truncated captures: tolerate caplen < plen, as done for IPv4 */\n")
    open(p, 'w').write(s)
    print('patch applied')
else:
    print('patch already applied')
EOF

# 4. build + install into the repo venv (compiles libpcap and nDPI, ~5-10 min)
"$PY" -m pip install -q --upgrade pip
"$PY" -m pip install -q -r dev_requirements.txt || true
"$PY" -m pip install --force-reinstall --no-deps .
"$PY" -m pip install -q dpkt duckdb pandas pyarrow psutil

# 5. self-test: a truncated IPv6 packet must produce a flow
"$PY" - <<'EOF'
import struct, socket, tempfile, os, dpkt
from nfstream import NFStreamer
path = os.path.join(tempfile.mkdtemp(), 't.pcap')
with open(path, 'wb') as out:
    out.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    tcp = bytes(dpkt.tcp.TCP(sport=1000, dport=443, flags=16, data=b'x' * 1200))
    ip6 = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, '2001:db8::1'),
                       dst=socket.inet_pton(socket.AF_INET6, '2001:db8::2'), nxt=6, hlim=64)
    ip6.data, ip6.plen = tcp, len(tcp)
    frame = bytes(dpkt.ethernet.Ethernet(src=b'\0' * 6, dst=b'\1' * 6, type=0x86dd, data=bytes(ip6)))
    for i in range(3):
        out.write(struct.pack('<IIII', 1 + i, 0, 96, len(frame))); out.write(frame[:96])
flows = list(NFStreamer(source=path, n_meters=1, n_dissections=0))
assert flows and flows[0].bidirectional_packets == 3, 'patch NOT active'
print(f'OK: patched NFStream keeps truncated IPv6 (bytes={flows[0].bidirectional_bytes}, from IPv6 header)')
EOF
echo "== done. Re-run the pipeline; flows are regenerated automatically because the build changed."
