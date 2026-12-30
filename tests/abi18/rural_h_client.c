/* rural_h_client.c: a client of the neutral ABI 1.8 names only (docs/c-interface.md, milestone M2). It includes
 * ONLY rural.h (scripts/abi18_clients.zsh compiles it with an include directory that holds rural.h alone), names only
 * rural_* / RURAL_*, links against librural.a, prints the library's version word and does open -> append -> read back
 * -> close on a scratch store, comparing what it reads with what it wrote. Exits non-zero on any library error. */
#include "rural.h"
#include <stdio.h>
#include <string.h>

#ifdef RURAL_GROVE_H
#error "rural_h_client must not see rural_grove.h"
#endif

static int fail(const char *step, int32_t rc) {
  fprintf(stderr, "rural_h_client: FAIL %s rc=%d\n", step, (int)rc);
  return 1;
}

int main(int argc, char **argv) {
  if (argc != 2) return fail("usage: rural_h_client <empty-store-dir>", -1);
  uint32_t word = rural_abi_version();
  if (word != RURAL_ABI_VERSION_FULL) return fail("rural_abi_version() != RURAL_ABI_VERSION_FULL", (int32_t)word);
  printf("rural_abi_version 0x%08x\n", (unsigned)word);

  const uint8_t node[] = "n18";
  const uint8_t kind[] = "note";
  const uint8_t at[] = "2026-12-05T00:00:00Z";
  const uint8_t body[] = "{\"written\":\"by rural.h\"}";
  const size_t node_len = sizeof node - 1, kind_len = sizeof kind - 1, at_len = sizeof at - 1, body_len = sizeof body - 1;

  rural_engine *e = NULL;
  int32_t rc = rural_open_v1((const uint8_t *)argv[1], strlen(argv[1]), node, node_len, &e);
  if (rc != RURAL_OK || e == NULL) return fail("open_v1", rc);

  rural_buf receipt = {0};
  if ((rc = rural_log_append(e, node, node_len, kind, kind_len, at, at_len, body, body_len, &receipt)) != RURAL_OK)
    return fail("log_append", rc);
  uint64_t head = 0;
  if ((rc = rural_log_head(e, node, node_len, &head)) != RURAL_OK) return fail("log_head", rc);
  if (head != 1) return fail("log_head != 1 after one append", (int32_t)head);
  rural_buf records = {0};
  if ((rc = rural_log_read(e, node, node_len, 1, 1, &records)) != RURAL_OK) return fail("log_read", rc);

  /* The record read back is byte-for-byte the receipt the append returned, and it carries the body that was written. */
  int same = records.len == receipt.len && records.len > 0 && memcmp(records.ptr, receipt.ptr, records.len) == 0;
  int has_body = 0;
  for (size_t i = 0; records.len >= body_len && i + body_len <= records.len; i++)
    if (memcmp(records.ptr + i, body, body_len) == 0) { has_body = 1; break; }
  rural_buf_free(records);
  rural_buf_free(receipt);
  if (!same) return fail("log_read record differs from the log_append receipt", -1);
  if (!has_body) return fail("log_read record does not carry the appended body", -1);

  rural_close(e);
  printf("rural_h_client: OK open append read close\n");
  return 0;
}
