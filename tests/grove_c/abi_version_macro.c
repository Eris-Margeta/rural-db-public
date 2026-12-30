/* abi_version_macro.c: the header version macros match the linked -Dgrove-v1 library. */
#include <stdio.h>
#include "rural_grove.h"

_Static_assert(RURAL_GROVE_ABI_VERSION_FULL == ((RURAL_GROVE_ABI_MAJOR << 16) | RURAL_GROVE_ABI_MINOR),
               "FULL must equal (MAJOR << 16) | MINOR");
_Static_assert(RURAL_GROVE_ABI_VERSION == RURAL_GROVE_ABI_MAJOR, "legacy macro is the major");

int main(void) {
  uint32_t got = rural_grove_abi_version();
  if (got != RURAL_GROVE_ABI_VERSION_FULL) {
    fprintf(stderr, "abi version mismatch: library %08x header %08x\n", (unsigned)got,
            (unsigned)RURAL_GROVE_ABI_VERSION_FULL);
    return 1;
  }
  return 0;
}
