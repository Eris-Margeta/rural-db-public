/* H-01 repro (T-01 counter-example, RuralCommitCrash.cfg).
 * mode "make <dir>":  open a fresh store, one log_append (= first COMMIT publication, generation 1), close.
 * mode "open <dir>":  rural_grove_open_v1 only; prints rc.
 * A script (not in this tree) then rewrites log/local/COMMIT.A into the crash image the model found
 * (directory entry created, slot bytes not yet durable: empty, or zero-filled after size extension). */
#include "rural_grove.h"
#include <stdio.h>
#include <string.h>

#define U(s) ((const uint8_t *)(s))

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  const char *dir = argv[2];
  rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open_v1(U(dir), strlen(dir), U("local"), 5, &e);
  printf("open_v1 rc=%d\n", rc);
  if (rc != 0) return 1;
  if (strcmp(argv[1], "make") == 0) {
    rural_grove_buf rec = {0};
    const char *body = "{\"b\":\"h01\"}";
    rc = rural_grove_log_append(e, U("local"), 5, U("k"), 1, U("2026-12-02T00:00:00Z"), 20, U(body), strlen(body), &rec);
    printf("log_append rc=%d\n", rc);
    rural_grove_buf_free(rec);
  }
  rural_grove_close(e);
  return rc == 0 ? 0 : 1;
}
