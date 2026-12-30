/* compile_1_7_client.c: an ABI 1.7 client, unchanged (docs/c-interface.md). It names only rural_grove_* /
 * RURAL_GROVE_* and includes only rural_grove.h, as a client written before 1.8 does (including the struct tag spelling
 * `struct rural_grove_engine`). scripts/abi18_clients.zsh links it once against librural_grove.a and once against
 * librural.a; both binaries must run a real round trip. Exits non-zero on any library error. */
#include "rural_grove.h"
#include <stdio.h>
#include <string.h>

_Static_assert(RURAL_GROVE_ABI_VERSION_FULL == ((RURAL_GROVE_ABI_MAJOR << 16) | RURAL_GROVE_ABI_MINOR),
               "FULL must equal (MAJOR << 16) | MINOR");
_Static_assert(RURAL_GROVE_HASH_LEN == 34u && RURAL_GROVE_LEAF_LEN == 48u, "1.7 lengths");
_Static_assert(RURAL_GROVE_OK == 0 && RURAL_GROVE_NOT_FOUND == 1 && RURAL_GROVE_OUTCOME_UNKNOWN == 12, "1.7 codes");

static int fail(const char *step, int32_t rc) {
  fprintf(stderr, "compile_1_7_client: FAIL %s rc=%d\n", step, (int)rc);
  return 1;
}

int main(int argc, char **argv) {
  if (argc != 2) return fail("usage: compile_1_7_client <empty-store-dir>", -1);
  uint32_t word = rural_grove_abi_version();
  if (word != RURAL_GROVE_ABI_VERSION_FULL) return fail("abi_version != RURAL_GROVE_ABI_VERSION_FULL", (int32_t)word);

  struct rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open_v1((const uint8_t *)argv[1], strlen(argv[1]), (const uint8_t *)"c17", 3, &e);
  if (rc != RURAL_GROVE_OK || e == NULL) return fail("open_v1", rc);

  const uint8_t blob[] = "a 1.7 client wrote this";
  uint8_t hash[RURAL_GROVE_HASH_LEN];
  rural_grove_buf got = {0};
  if ((rc = rural_grove_arena_put(e, blob, sizeof blob, hash)) != RURAL_GROVE_OK) return fail("arena_put", rc);
  if ((rc = rural_grove_arena_get(e, hash, 1, 0, 0, &got)) != RURAL_GROVE_OK) return fail("arena_get", rc);
  int same = got.len == sizeof blob && memcmp(got.ptr, blob, sizeof blob) == 0;
  rural_grove_buf_free(got);
  if (!same) return fail("arena_get bytes differ from arena_put", -1);

  rural_grove_cas_op op;
  memset(&op, 0, sizeof op);
  op.key = (const uint8_t *)"k";
  op.key_len = 1;
  op.has_new = 1;
  memcpy(op.new_value, hash, sizeof hash);
  uint64_t mismatch = 0;
  int32_t has_current = 0;
  uint8_t current[RURAL_GROVE_HASH_LEN];
  if ((rc = rural_grove_cas_all(e, &op, 1, &mismatch, &has_current, current)) != RURAL_GROVE_OK)
    return fail("cas_all", rc);
  int32_t found = 0;
  uint8_t value[RURAL_GROVE_HASH_LEN];
  if ((rc = rural_grove_get_key(e, (const uint8_t *)"k", 1, &found, value)) != RURAL_GROVE_OK) return fail("get_key", rc);
  if (found != 1 || memcmp(value, hash, sizeof hash) != 0) return fail("get_key value differs from cas_all", -1);

  rural_grove_close(e);
  printf("compile_1_7_client: OK abi 0x%08x\n", (unsigned)word);
  return 0;
}
