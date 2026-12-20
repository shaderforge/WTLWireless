#!/bin/bash
# <wtl> project: wtlwireless | file: tools/awdl-watch.sh | author: watchthelight </wtl>
# SPDX-License-Identifier: ISC
# Sample the AWDL counters every <interval> s for <seconds> s into a CSV (time series to see sync loss, ROC stalls).
# usage: tools/awdl-watch.sh <out.csv> [seconds=120] [interval=5]
OUT=${1:?out.csv}; DUR=${2:-120}; IV=${3:-5}
K="MtkAwdlSyncMaster MtkAwdlSyncUpdates MtkAwdlSyncAgeMs MtkAwdlSyncErrUs MtkAwdlRxInSlot MtkAwdlRxOutOfSlot MtkAwdlRxActionAny MtkAwdlRxAfDelivered MtkAwdlRxAfDropped MtkAwdlTxPsf MtkAwdlTxFrames MtkAwdlRocRequests MtkAwdlRocGrants MtkAwdlRocGrantMs MtkAwdlRocSwitches MtkAwdlRocAborts"
echo "t,$(echo $K | tr ' ' ',')" > "$OUT"
END=$(( $(date +%s) + DUR ))
while [ "$(date +%s)" -lt "$END" ]; do
  d=$(ioreg -l -w0 2>/dev/null); row="$(date +%s)"
  for k in $K; do row="$row,$(printf '%s\n' "$d" | grep -o -E "\"$k\" = [^,}]*" | head -1 | sed -E 's/.*= //; s/"//g')"; done
  echo "$row" >> "$OUT"; sleep "$IV"
done
