// <wtl> project: wtlwireless | file: tests/hdr_cxx_test.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// R1 H1: the C headers the kext core includes together (WTLWireless.hpp) must build as one C++ translation unit with any
// compiler. GCC refuses two C-linkage functions of the same name even when one is static inline (Apple clang accepts it),
// which is how mtk_rsnxe_h2e (MtkSupp.h, the RSNXE builder, now mtk_rsnxe_build_h2e) and the 6 GHz test (MtkSixG.h) once collided. Syntax only, nothing runs.
#include "../src/core/MtkSupp.h"
#include "../src/core/MtkSae.h"
#include "../src/core/MtkSixG.h"
#include "../src/core/MtkBaPmf.h"
#include "../src/core/MtkWpa3Pol.h"
#include "../src/core/MtkWipe.h"
#include "../src/core/MtkPriv.h"
int main() { return 0; }
