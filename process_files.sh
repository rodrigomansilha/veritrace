#!/usr/bin/env bash
# Run pcap_to_chunks.py and pcap_to_flows.py for each trace,
# showing output live and logging it.
# Usage: ./run_pipeline.sh [data_dir]   (default: data)
set -uo pipefail

DATA_DIR="${1:-data}"
LOG_DIR="logs"
mkdir -p "$LOG_DIR"

SUMMARY="$LOG_DIR/run_pipeline.log"

TRACES=(202411191400 202308031400 202201131400)
SCRIPTS=(scripts/pcap_to_chunks.py scripts/pcap_to_flows.py)

for TRACE_DATE in "${TRACES[@]}"; do
  pcap="$DATA_DIR/$TRACE_DATE.pcap"

  if [[ ! -s "$pcap" ]]; then
    echo "[skip] $pcap not found" | tee -a "$SUMMARY"
    continue
  fi

  for SCRIPT in "${SCRIPTS[@]}"; do
    name=$(basename "$SCRIPT" .py)
    log="$LOG_DIR/${TRACE_DATE}_${name}_$(date +%Y%m%d-%H%M%S).log"

    echo "=== $TRACE_DATE $name started $(date '+%F %T') -> $log" | tee -a "$SUMMARY"
    start=$SECONDS

    # -u: unbuffered, so output appears live; 2>&1: merge stderr into stdout; tee: screen + file
    TRACE_DATE="$TRACE_DATE" DATA_DIR="$DATA_DIR" \
      python3 -u "$SCRIPT" 2>&1 | tee "$log"
    rc=${PIPESTATUS[0]}

    echo "=== $TRACE_DATE $name finished rc=$rc in $((SECONDS - start))s" | tee -a "$SUMMARY"
  done
done

