#!/usr/bin/env bash
# Download MAWILab labels and MAWI traces only if not already present.
# Usage: ./download_data.sh [target_dir]   (default: ./data)
set -euo pipefail

DEST="${1:-data}"
mkdir -p "$DEST"

URLS=(
  http://www.fukuda-lab.org/mawilab/v1.1/2024/11/19/20241119_anomalous_suspicious.csv
  http://www.fukuda-lab.org/mawilab/v1.1/2023/08/03/20230803_anomalous_suspicious.csv
  http://www.fukuda-lab.org/mawilab/v1.1/2022/01/13/20220113_anomalous_suspicious.csv
  http://mawi.wide.ad.jp/mawi/samplepoint-F/2024/202411191400.pcap.gz
  http://mawi.wide.ad.jp/mawi/samplepoint-F/2023/202308031400.pcap.gz
  http://mawi.wide.ad.jp/mawi/samplepoint-F/2022/202201131400.pcap.gz
)

for url in "${URLS[@]}"; do
  f="$DEST/$(basename "$url")"

  # Already decompressed? Nothing to do.
  if [[ "$f" == *.gz && -s "${f%.gz}" ]]; then
    echo "[skip] $(basename "${f%.gz}") already present"
    continue
  fi

  if [[ -s "$f" ]]; then
    echo "[skip] $(basename "$f") already downloaded"
  else
    echo "[get ] $url"
    # Download to .part and resume if interrupted; rename only when complete
    wget -c -q --show-progress -O "$f.part" "$url"
    mv "$f.part" "$f"
  fi

  # Decompress .gz files (removes the .gz; use `gunzip -k` to keep it)
  if [[ "$f" == *.gz ]]; then
    echo "[gunz] $(basename "$f")"
    gunzip -t "$f"   # integrity check before extracting
    gunzip "$f"
  fi
done

# Record checksums so others can verify they have the same inputs
if command -v sha256sum >/dev/null; then SHA="sha256sum"; else SHA="shasum -a 256"; fi  # macOS fallback
( cd "$DEST" && $SHA -- *.csv *.pcap* 2>/dev/null > SHA256SUMS ) || true
echo "Done. Checksums written to $DEST/SHA256SUMS"

