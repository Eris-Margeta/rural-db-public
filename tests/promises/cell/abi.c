#include "rural_grove.h"
#include <assert.h>
#include <stdio.h>
_Static_assert(RURAL_GROVE_HASH_LEN == 34, "hash ABI");
_Static_assert(RURAL_GROVE_LEAF_LEN == 48, "leaf ABI");
_Static_assert(sizeof(rural_grove_buf) == 2 * sizeof(size_t), "buffer ABI");
_Static_assert(offsetof(rural_grove_cas_op, expected) == 2 * sizeof(size_t) + 4, "CAS expected ABI");
_Static_assert(sizeof(((rural_grove_cas_op *)0)->new_value) == 34, "CAS new ABI");
int main(void) {
    assert(rural_grove_abi_version() >= 0x00010005 && (rural_grove_abi_version() >> 16) == 1);
    rural_grove_buf empty = {0};
    rural_grove_buf_free(empty);
    puts("ABI 1.5 layout/runtime: pass");
    return 0;
}
