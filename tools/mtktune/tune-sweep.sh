#!/bin/bash
# <wtl> project: wtlwireless | file: tools/mtktune/tune-sweep.sh | author: watchthelight </wtl>
# SPDX-License-Identifier: ISC
# Sweep the TX in-flight cap (block-ack session) live and measure throughput each time; restores the default (128).
# usage: sudo tools/mtktune/tune-sweep.sh [values...]     default: 128 256 512 1000
set -u
[ "$(id -u)" = 0 ] || { echo "bitte mit sudo starten"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-${HOME}/wt-awdl/docs/tune-sweep-$(date +%Y%m%d-%H%M).txt}
VALS=("$@"); [ ${#VALS[@]} -gt 0 ] || VALS=(128 256 512 1000)
trap '"$HERE/mtktune" ba 0 >/dev/null; echo "Standard (128) wiederhergestellt"' EXIT
cap() { ioreg -l -w0 | grep -o -E "\"MtkW6($1)\" = [0-9]+" | sed -E 's/.*= //'; }
echo "# TX-in-flight-Sweep $(date '+%F %T')  $(system_profiler SPAirPortDataType 2>/dev/null | grep -m1 'Transmit Rate' | xargs)" | tee "$OUT"
echo "| cap | down Mbit/s | up Mbit/s | RPM | capped+ | stall+ |" | tee -a "$OUT"
echo "|---|---|---|---|---|---|" | tee -a "$OUT"
for v in "${VALS[@]}"; do
  "$HERE/mtktune" ba "$v" >/dev/null || exit 1
  sleep 2
  c0=$(cap TxCapped); s0=$(cap TxStall)
  r=$(networkQuality -c 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(round(d["dl_throughput"]/1e6), round(d["ul_throughput"]/1e6), round(d.get("responsiveness",0)))')
  c1=$(cap TxCapped); s1=$(cap TxStall)
  set -- $r
  echo "| $v | ${1:-?} | ${2:-?} | ${3:-?} | $((c1-c0)) | $((s1-s0)) |" | tee -a "$OUT"
done
echo "Ergebnis: $OUT"
