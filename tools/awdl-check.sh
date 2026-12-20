#!/bin/bash
# <wtl> project: wtlwireless | file: tools/awdl-check.sh | author: watchthelight </wtl>
# SPDX-License-Identifier: ISC
# Check one AWDL test step (docs/AWDL-TESTS.md): counters before/after a wait, Wi-Fi health, AWDL peers, verdict,
# one line in docs/awdl-testlog.md. No sudo needed.
# usage: tools/awdl-check.sh <T0|T1|T1b|T2|T2b|T3|T4> [seconds=60] [--no-nq]
STEP=${1:-?}; WAIT=${2:-60}; NQ=1; [ "${3:-}" = "--no-nq" ] && NQ=0
REPO=${REPO:-$HOME/repos/projects/WTLWireless}
LOG=$REPO/docs/awdl-testlog.md
KEYS="MtkBuild MtkAwdlFix MtkState MtkAwdlSyncMaster MtkAwdlFamMaster MtkAwdlSyncUpdates MtkAwdlSyncAgeMs MtkAwdlSyncErrUs \
MtkAwdlRxInSlot MtkAwdlRxOutOfSlot MtkAwdlRxSyncUsed MtkAwdlRxAfDelivered MtkAwdlRxAfDropped MtkAwdlRxActionAny \
MtkAwdlTxPsf MtkAwdlTxFrames MtkAwdlTxData MtkAwdlTxDataQueued MtkAwdlTxDataExpired MtkAwdlTxAutoMif MtkAwdlMasterSeq MtkAwdlTxWhy MtkAwdlTxFail MtkAwdlScanDeferred MtkAwdlAwStart MtkAwdlCache MtkAwdlFamSeq MtkAwdlRocRequests MtkAwdlRocCount MtkAwdlRocGrants MtkAwdlRocGrantMs MtkAwdlRocSwitches MtkAwdlRocAborts"
snap() { local d; d=$(ioreg -l -w0 2>/dev/null)
  for k in $KEYS; do printf '%s=%s\n' "$k" "$(printf '%s\n' "$d" | grep -o -E "\"$k\" = [^,}]*" | head -1 | sed -E 's/.*= //; s/"//g')"; done; }
pk() { local v; v=$(netstat -I awdl0 -b 2>/dev/null | awk 'NR==2{print $5, $8}'); echo "${v:-0 0}"; }   # awdl0 data packets in, out
val() { printf '%s\n' "$1" | sed -n "s/^$2=//p"; }
num() { local v; v=$(val "$1" "$2"); [[ "$v" =~ ^[0-9]+$ ]] && echo "$v" || echo 0; }

echo "== AWDL-Check $STEP  $(date '+%F %T')"
BOOT=$(sysctl -n kern.boottime | sed -E 's/^\{ sec = ([0-9]+),.*/\1/')
echo "Uptime: $(( ($(date +%s) - BOOT) / 60 )) min"
BA=$(nvram boot-args 2>/dev/null | cut -f2-)
MTK=$(printf '%s\n' "$BA" | tr ' ' '\n' | grep -E '^mtk' | tr '\n' ' ')
echo "boot-args (mtk*): $MTK"
PANICS=0
for f in /Library/Logs/DiagnosticReports/*.panic; do [ -e "$f" ] && [ "$(stat -f %m "$f")" -gt "$BOOT" ] && PANICS=$((PANICS + 1)); done
LASTPANIC=$(ls -t /Library/Logs/DiagnosticReports/*.panic 2>/dev/null | head -1)
echo "Panics seit Boot: $PANICS   (letzte Panic-Datei: ${LASTPANIC##*/})"

A=$(snap); PA=$(pk)
echo "Build: $(val "$A" MtkBuild)   mtkawdlfix: $(val "$A" MtkAwdlFix)   State: $(val "$A" MtkState)"
echo "warte ${WAIT}s (jetzt AirDrop an den iPhones bedienen) ..."
sleep "$WAIT"
B=$(snap); PB=$(pk)
PIN=$(( ${PB% *} - ${PA% *} )); POUT=$(( ${PB#* } - ${PA#* } ))
d() { echo $(( $(num "$B" "$1") - $(num "$A" "$1") )); }
IN=$(d MtkAwdlRxInSlot); OUT=$(d MtkAwdlRxOutOfSlot); SU=$(d MtkAwdlSyncUpdates); RX=$(d MtkAwdlRxActionAny)
DEL=$(d MtkAwdlRxAfDelivered); DROP=$(d MtkAwdlRxAfDropped); PSF=$(d MtkAwdlTxPsf); TXF=$(d MtkAwdlTxFrames)
ROC=$(d MtkAwdlRocRequests); GR=$(d MtkAwdlRocGrants)
MASTER=$(val "$B" MtkAwdlSyncMaster)
echo "-- Zähler in ${WAIT}s"
printf '  Sync: Master=%s  Updates +%s  Alter %s ms  |Fehler| %s us  Family-Election: %s\n' "$MASTER" "$SU" \
  "$(val "$B" MtkAwdlSyncAgeMs)" "$(val "$B" MtkAwdlSyncErrUs)" "$(val "$B" MtkAwdlFamMaster)"
printf '  RX: AF +%s  an PeerManager +%s  verworfen +%s  im Slot +%s  außerhalb +%s\n' "$RX" "$DEL" "$DROP" "$IN" "$OUT"
printf '  TX: PSF +%s  AWDL-Frames +%s  Daten +%s (gepuffert +%s, verfallen +%s)  MIF +%s\n' "$PSF" "$TXF" "$(d MtkAwdlTxData)" \
  "$(d MtkAwdlTxDataQueued)" "$(d MtkAwdlTxDataExpired)" "$(d MtkAwdlTxAutoMif)"
printf '  TX-Fenster zu (Summe seit Boot, Gründe offen/kein Sync/Settle/Master woanders/Run-Ende): %s\n' "$(val "$B" MtkAwdlTxWhy)"
printf '  TX abgewiesen (seit Boot): %s | Scans aufgeschoben +%s\n' "$(val "$B" MtkAwdlTxFail)" "$(d MtkAwdlScanDeferred MtkAwdlAwStart MtkAwdlCache)"
printf '  Kanalfolge Master: %s | macOS: %s\n' "$(val "$B" MtkAwdlMasterSeq)" "$(val "$B" MtkAwdlFamSeq)"
printf '  awdl0 Datenpakete: empfangen +%s  gesendet +%s\n' "$PIN" "$POUT"
printf '  ROC: Anfragen +%s  Grants +%s  letzte Grant-Latenz %s ms  Wechsel %s\n' "$ROC" "$GR" \
  "$(val "$B" MtkAwdlRocGrantMs)" "$(val "$B" MtkAwdlRocSwitches)"

GW=$(route -n get default 2>/dev/null | awk '/gateway/{print $2}')
P=$(ping -c 20 -i 0.2 -q "$GW" 2>/dev/null)
LOSS=$(printf '%s\n' "$P" | sed -n -E 's/.* ([0-9.]+)% packet loss.*/\1/p'); AVG=$(printf '%s\n' "$P" | awk -F/ '/round-trip/{print $5}')
DL="-"
if [ $NQ = 1 ] && command -v networkQuality >/dev/null; then
  DL=$(networkQuality -s -c 2>/dev/null | python3 -c 'import json,sys; print(round(json.load(sys.stdin).get("dl_throughput",0)/1e6))' 2>/dev/null || echo "-")
fi
echo "-- WLAN: Gateway $GW Verlust ${LOSS:-?}%  RTT ${AVG:-?} ms  Download ${DL} Mbit/s"

OWN=$(ifconfig awdl0 2>/dev/null | awk '/inet6 fe80/{print $2}' | cut -d% -f1)
PEERS6=$(ping6 -c 3 -i 1 "ff02::1%awdl0" 2>/dev/null | awk '/bytes from/{print $4}' | sed -E 's/[,:]$//; s/%awdl0$//' | sort -u | grep -v -i -x "${OWN:-none}" | grep -c . )
NDP=$(ndp -an 2>/dev/null | awk '$3 ~ /awdl0/' | grep -v -i "${OWN:-none}" | grep -c .)
AD=$(perl -e 'alarm 8; exec @ARGV' dns-sd -B _airdrop._tcp local 2>/dev/null | grep -c " Add ")
echo "-- AWDL: awdl0 $(ifconfig awdl0 2>/dev/null | awk '/status/{print $2}')  fremde ping6-Antworten $PEERS6  ndp-Nachbarn $NDP  AirDrop-Dienste $AD"

V="?"; WHY=""
ok() { WHY="$WHY $1"; }
case "$STEP" in
  T0) [ "$PANICS" = 0 ] && [ "${LOSS%.*}" -le 5 ] 2>/dev/null && V=PASS || V=FAIL ;;
  T1) V=PASS
      [ "$PANICS" = 0 ] || { V=FAIL; ok panic; }
      [ "$MASTER" != "self" ] && [ -n "$MASTER" ] || { V=FAIL; ok "kein Master"; }
      [ "$SU" -gt 0 ] || { V=FAIL; ok "keine Sync-Updates"; }
      [ "$IN" -gt $(( 3 * OUT )) ] || { V=FAIL; ok "zu viel außerhalb Slot"; }
      [ "$DROP" -eq 0 ] || ok "RX verworfen";;
  T1b) V=INFO; ok "Vergleich: Slot-Treffer $IN/$((IN+OUT)) ohne Sync" ;;
  T2|T2b|T2c|T2d|T2e|T2f|T2g|T2h) V=PASS
      [ "$PANICS" = 0 ] || { V=FAIL; ok panic; }
      [ "$PSF" -gt 0 ] || { V=FAIL; ok "keine PSF gesendet"; }
      [ "$PIN" -gt 0 ] || [ "$PEERS6" -gt 0 ] || [ "$NDP" -gt 0 ] || { V=FAIL; ok "kein Datenverkehr vom iPhone auf awdl0"; } ;;
  T3|T4) [ "$AD" -gt 0 ] && [ "$PANICS" = 0 ] && V=PASS || V=FAIL ;;
esac
echo "== Ergebnis $STEP: $V$WHY"

if [ -d "$(dirname "$LOG")" ]; then
  [ -f "$LOG" ] || printf '%s\n\n%s\n%s\n' "# AWDL-Testprotokoll (tools/awdl-check.sh)" \
    "| Zeit | Schritt | MtkBuild | mtk boot-args | Ergebnis | Master | Sync+ | Slot in/out | RX AF/deliv/drop | TX PSF | ROC/Grants/ms | WLAN loss/rtt/dl | ping6/ndp/airdrop | Panics |" \
    "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|" > "$LOG"
  printf '| %s | %s | %s | %s | %s%s | %s | %s | %s/%s | %s/%s/%s | %s | %s/%s/%s | %s/%s/%s | %s/%s/%s | %s |\n' \
    "$(date '+%F %T')" "$STEP" "$(val "$B" MtkBuild)" "$MTK" "$V" "$WHY" "$MASTER" "$SU" "$IN" "$OUT" "$RX" "$DEL" "$DROP" \
    "$PSF" "$ROC" "$GR" "$(val "$B" MtkAwdlRocGrantMs)" "${LOSS:-?}" "${AVG:-?}" "$DL" "$PEERS6" "$NDP" "$AD" "$PANICS" >> "$LOG"
  echo "Protokoll: $LOG"
fi
