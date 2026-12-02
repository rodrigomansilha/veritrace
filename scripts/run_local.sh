#!/usr/bin/env bash
# run_local.sh — run the whole pipeline on the host (no Docker).
# Usage:  bash scripts/run_local.sh 202201131400 202308031400 202411191400 [extra run_pipeline.py args]
# Env (optional): OLLAMA_HOST (default http://localhost:11434), DUCKDB_MEMORY (default 32GB),
#                 SENSITIVITY_DATES (default 202308031400: also runs NFStream 15 s / 1800 s there; "" to disable)
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
DATA="$REPO/data"; DB="$REPO/db"; RES="$REPO/results"
OLLAMA_HOST="${OLLAMA_HOST:-http://localhost:11434}"
export DUCKDB_MEMORY="${DUCKDB_MEMORY:-32GB}"

DATES=(); EXTRA=()
for a in "$@"; do [[ "$a" =~ ^[0-9]{12}$ ]] && DATES+=("$a") || EXTRA+=("$a"); done
[[ ${#DATES[@]} -gt 0 ]] || { echo "usage: $0 <YYYYMMDDhhmm>... [args]"; exit 1; }

# 1. venv + dependencies (once)
if [[ ! -x .venv/bin/python ]]; then
  echo "== creating .venv"; python3 -m venv .venv
fi
PY="$REPO/.venv/bin/python"
"$PY" -c "import dpkt, duckdb, pandas, pyarrow, nfstream" 2>/dev/null || {
  echo "== installing packages"; "$PY" -m pip install -q --upgrade pip
  "$PY" -m pip install -q dpkt duckdb pandas pyarrow nfstream; }

# 2. folders + permissions (Docker may have left root-owned files)
mkdir -p "$DATA" "$DB" "$RES"
for d in "$DATA" "$DB" "$RES"; do
  bad=$(find "$d" ! -user "$(id -un)" -print -quit 2>/dev/null || true)
  if [[ -n "$bad" || ! -w "$d" ]]; then
    echo "!! $d contains files not owned by $(id -un) (e.g. $bad). Fix with:"
    echo "   sudo chown -R $(id -u):$(id -g) $d"
    echo "   or: docker run --rm -v $d:/x alpine chown -R $(id -u):$(id -g) /x"
    exit 1
  fi
done
# old 2024 notebook wrote db/mawi.duckdb instead of db/mawi_202411191400.duckdb
if [[ -f "$DB/mawi.duckdb" && ! -f "$DB/mawi_202411191400.duckdb" ]]; then
  echo "== renaming db/mawi.duckdb -> db/mawi_202411191400.duckdb"
  mv -n "$DB/mawi.duckdb" "$DB/mawi_202411191400.duckdb"
fi

# 3. inputs per trace: pcap (or existing chunks) + MAWILab labels; download if missing
for d in "${DATES[@]}"; do
  y=${d:0:4}; m=${d:4:2}; dd=${d:6:2}
  if ! ls "$DATA/$d".pcap* >/dev/null 2>&1 && ! ls "$DATA/${d}_chunk_"*.parquet >/dev/null 2>&1; then
    echo "== downloading trace $d"
    wget -c -O "$DATA/$d.pcap.gz" "http://mawi.wide.ad.jp/mawi/samplepoint-F/$y/$d.pcap.gz"
  fi
  lab="$DATA/${d:0:8}_anomalous_suspicious.csv"
  if [[ ! -f "$lab" ]]; then
    echo "== downloading MAWILab labels ${d:0:8}"
    wget -q -O "$lab" "http://www.fukuda-lab.org/mawilab/v1.1/$y/$m/$dd/${d:0:8}_anomalous_suspicious.csv" \
      || { echo "   (labels not found — detection metrics will be skipped)"; rm -f "$lab"; }
  fi
done

# 4. Ollama reachable?
if curl -s --max-time 5 "$OLLAMA_HOST/api/tags" >/dev/null; then
  echo "== Ollama OK at $OLLAMA_HOST"
else
  echo "!! Ollama not reachable at $OLLAMA_HOST — set OLLAMA_HOST=http://<server>:11434"
  echo "   (or add --stages parse,flows,sql to run without the LLM)"
  [[ " ${EXTRA[*]-} " == *"--stages"* ]] || exit 1
fi

# 5. run
echo "== running pipeline for ${DATES[*]}"
"$PY" "$REPO/scripts/run_pipeline.py" "${DATES[@]}" \
  --data-dir "$DATA" --db-dir "$DB" --results-dir "$RES" --ollama-host "$OLLAMA_HOST" \
  --flow-profiles 15:60 --sensitivity-profiles 15:1800 --sensitivity-dates "${SENSITIVITY_DATES-202308031400}" \
  ${EXTRA[@]+"${EXTRA[@]}"} 2>&1 | tee -a "$RES/run_$(date +%Y%m%d_%H%M%S).log"
