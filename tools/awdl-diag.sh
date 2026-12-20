#!/bin/bash
# <wtl> project: wtlwireless | file: tools/awdl-diag.sh | author: watchthelight </wtl>
# SPDX-License-Identifier: ISC
# Collect everything needed to judge an AWDL test boot into one folder (no sudo). Used by the control host after
# tools/awdl-check.sh; also usable by hand.  usage: tools/awdl-diag.sh <outdir>
OUT=${1:?outdir}; mkdir -p "$OUT"
BOOT=$(sysctl -n kern.boottime | sed -E 's/^\{ sec = ([0-9]+),.*/\1/')
{
  echo "date: $(date '+%F %T')"; echo "boottime: $(date -r "$BOOT" '+%F %T')"
  echo "boot-args: $(nvram boot-args 2>/dev/null | cut -f2-)"
  echo "rdna4-settings: $(nvram 4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102:rdna4-settings 2>/dev/null | cut -f2-)"
  sw_vers | tr '\n' ' '; echo
  kmutil showloaded --list-only 2>/dev/null | grep -i watchthelight
} > "$OUT/system.txt"
ioreg -l -w0 2>/dev/null | grep -o -E '"(Mtk[A-Za-z0-9]*)" = ("[^"]*"|[0-9]+|Yes|No)' | sort -u > "$OUT/ioreg-mtk.txt"
{ ifconfig -v awdl0; echo; ifconfig -v en1 2>/dev/null | head -20; echo; ndp -an; echo; netstat -I awdl0 -b; } > "$OUT/net.txt" 2>&1
/usr/bin/log show --start "$(date -r "$BOOT" '+%Y-%m-%d %H:%M:%S')" --style compact \
  --predicate 'sender CONTAINS "WTLWireless" OR (eventMessage CONTAINS[c] "awdl" AND (process == "kernel" OR process == "airportd"))' \
  2>/dev/null | tail -4000 > "$OUT/log-awdl-kernel.txt"
/usr/bin/log show --last 15m --style compact \
  --predicate 'process == "sharingd" OR process == "wifip2pd" OR (process == "airportd" AND eventMessage CONTAINS[c] "peer")' \
  2>/dev/null | grep -i -E "airdrop|awdl|peer|browse|discover|sender|receiver" | tail -3000 > "$OUT/log-airdrop.txt"
grep -i -E "WTLWirelessNative: awdl" "$OUT/log-awdl-kernel.txt" | head -80 > "$OUT/native-trace-first.txt"
for f in /Library/Logs/DiagnosticReports/*.panic; do
  [ -e "$f" ] && [ "$(stat -f %m "$f")" -gt "$BOOT" ] && cp "$f" "$OUT/"
done
system_profiler SPBluetoothDataType 2>/dev/null | head -30 > "$OUT/bluetooth.txt"
ls -la "$OUT"
