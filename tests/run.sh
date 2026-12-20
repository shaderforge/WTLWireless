#!/bin/bash
# <wtl> project: wtlwireless | file: tests/run.sh | author: watchthelight </wtl>
# Host tests for the WPA2 code of WTLWireless (MtkCrypto.c, MtkSupp.c), the link supervisor (MtkSuper.c) and the HE pieces (MtkHe.h). Builds with the host clang (not the kext
# flags) with UBSan, runs the vectors and the simulated handshake, then compares the values the C code printed
# with the independent Python oracle (oracle.py). Writes only to ../out/tests/.
# AddressSanitizer is not used: its runtime dies with SIGILL even on an empty program on this Legion (2026-10-16).
set -euo pipefail
cd "$(dirname "$0")"
OUT=../out/tests
mkdir -p "$OUT"
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_wpa_test.c ../src/core/MtkCrypto.c ../src/core/MtkCrypto256.c ../src/core/MtkSupp.c -o "$OUT/mtk_wpa_test"
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_super_test.c ../src/core/MtkSuper.c -o "$OUT/mtk_super_test"
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer   mtk_rxdrop_test.c -o "$OUT/mtk_rxdrop_test"
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_awdl_test.c ../src/core/MtkAwdl.c -o "$OUT/mtk_awdl_test"
# Z1b: HE element / TLV / rate / gate checks (header only)
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_he_test.c -o "$OUT/mtk_he_test"
# M7 O5.2a: 160 MHz on 5 GHz (width, decision, CSA, fallback, element, maps, rates; header only)
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_he160_test.c -o "$OUT/mtk_he160_test"
# replay of a local AWDL capture (review M5/M1); skips without one, captures never go into git
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_awdl_replay_test.c ../src/core/MtkAwdl.c -o "$OUT/mtk_awdl_replay_test"
# M7 O1.2: channel domain per country (wireless-regdb table) and the country change state machine (header only)
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_reg_test.c -o "$OUT/mtk_reg_test"
# M7 6G: 6 GHz regulation, scan pick, beacon band / width, RNR, join gate, HE 6 GHz elements (header only)
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_sixg_test.c -o "$OUT/mtk_sixg_test"
# R1 H1: the core's C headers together in one C++ unit (no C-linkage name clashes)
clang++ -std=c++17 -Wall -Wextra -Werror -fsyntax-only hdr_cxx_test.cpp
# R1 hardening of WPA3 / PMF: join key decisions, management frame sender, replay counter, RXD sanity (header only)
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_wpa3pol_test.c -o "$OUT/mtk_wpa3pol_test"
"$OUT/mtk_wpa3pol_test" || exit 1
# M7 O8: diagnostics privacy helpers, MAC / SSID shortening (header only)
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_priv_test.c -o "$OUT/mtk_priv_test"
"$OUT/mtk_priv_test" || exit 1
# M7 PMF: block ack under PMF, TX status sample interval (header only)
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_bapmf_test.c -o "$OUT/mtk_bapmf_test"
"$OUT/mtk_bapmf_test" || exit 1
"$OUT/mtk_reg_test" || exit 1
"$OUT/mtk_sixg_test" || exit 1
"$OUT/mtk_rxdrop_test" || exit 1
"$OUT/mtk_he_test" || exit 1
"$OUT/mtk_he160_test" || exit 1
"$OUT/mtk_awdl_test" || exit 1
"$OUT/mtk_awdl_replay_test" || exit 1
"$OUT/mtk_super_test" || exit 1
# M7 O5.2c: SHA-256 family, P-256, SAE, AKM 8 / PMF / BIP (published vectors; CMACs re-checked with openssl below)
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  mtk_sae_test.c ../src/core/MtkCrypto.c ../src/core/MtkCrypto256.c ../src/core/MtkP256.c ../src/core/MtkSae.c \
  ../src/core/MtkSupp.c -o "$OUT/mtk_sae_test"
"$OUT/mtk_sae_test" > "$OUT/sae.txt" || { cat "$OUT/sae.txt"; exit 1; }
grep -c '^ok' "$OUT/sae.txt" | sed 's/^/mtk_sae_test: ok checks: /'
"$OUT/mtk_wpa_test" | tee "$OUT/result.txt"
grep '^oracle-check' "$OUT/sae.txt" >> "$OUT/result.txt"
if command -v openssl >/dev/null && [ -n "$(printf x | openssl mac -cipher AES-128-CBC -macopt hexkey:000102030405060708090a0b0c0d0e0f CMAC 2>/dev/null)" ]; then
  while read -r _ name key msg mac; do
    got=$(printf '%s' "$msg" | xxd -r -p | openssl mac -cipher AES-128-CBC -macopt "hexkey:$key" CMAC | tr 'A-F' 'a-f')
    if [ "${got:0:${#mac}}" = "$mac" ]; then echo "ok   openssl CMAC $name"; else echo "FAIL openssl CMAC $name: $got vs $mac"; exit 1; fi
  done < <(grep '^oracle-cmac' "$OUT/sae.txt")
else
  echo "skip openssl CMAC cross-check (no openssl with the mac command, e.g. LibreSSL on macOS)"
fi
python3 -I oracle.py > "$OUT/oracle.txt"
bad=0
while read -r name val; do
  got=$(sed -n "s/^oracle-check $name //p" "$OUT/result.txt")
  if [ "$got" = "$val" ]; then echo "ok   oracle $name"; else echo "FAIL oracle $name: C $got, Python $val"; bad=1; fi
done < "$OUT/oracle.txt"
[ $bad = 0 ] && echo "oracle: all values agree"
exit $bad
