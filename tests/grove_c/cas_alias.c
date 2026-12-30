/* cas_alias.c: C ABI CAS and get_key read their inputs before writing outputs. */
#include "rural_grove.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VAL_LEN 34

static const uint8_t KEY[] = "k";
#define KEY_LEN (sizeof(KEY) - 1)

static void value(uint8_t tag, uint8_t out[VAL_LEN]) {
  memset(out, 0, VAL_LEN);
  out[0] = 0x1e;
  out[1] = 0x20;
  for (int i = 2; i < VAL_LEN; i++) out[i] = (uint8_t)(tag + i);
}

static int fail(const char *what) {
  printf("grove_cas_alias: FAIL %s\n", what);
  return 1;
}

#define CHECK(cond, what) \
  do {                    \
    if (!(cond)) return fail(what); \
  } while (0)

static int run(rural_grove_engine *e) {
  uint8_t a[VAL_LEN], b[VAL_LEN], c[VAL_LEN], wrong[VAL_LEN];
  value(1, a);
  value(2, b);
  value(3, c);
  value(9, wrong);
  int32_t has = 9, found = 9;
  uint8_t out[VAL_LEN], buf[VAL_LEN];

  CHECK(rural_grove_cas(e, KEY, KEY_LEN, NULL, a, &has, out) == 0, "seed cas");
  CHECK(has == 0, "seed has_current");

  /* expected aliases current, matching: must swap to b. */
  memcpy(buf, a, VAL_LEN);
  CHECK(rural_grove_cas(e, KEY, KEY_LEN, buf, b, &has, buf) == 0, "expected==current match rc");
  CHECK(has == 0, "expected==current match has_current");
  CHECK(rural_grove_get_key(e, KEY, KEY_LEN, &found, out) == 0 && found == 1, "get after match");
  CHECK(memcmp(out, b, VAL_LEN) == 0, "expected==current match stored value");

  /* expected aliases current, wrong: mismatch (6) and buf holds the stored value b. */
  memcpy(buf, wrong, VAL_LEN);
  has = 9;
  CHECK(rural_grove_cas(e, KEY, KEY_LEN, buf, c, &has, buf) == RURAL_GROVE_CAS_MISMATCH, "expected==current mismatch rc");
  CHECK(has == 1, "expected==current mismatch has_current");
  CHECK(memcmp(buf, b, VAL_LEN) == 0, "expected==current mismatch current");
  CHECK(rural_grove_get_key(e, KEY, KEY_LEN, &found, out) == 0 && found == 1 && memcmp(out, b, VAL_LEN) == 0,
        "store unchanged after mismatch");

  /* new aliases current: must swap in c, not zeros. */
  memcpy(buf, c, VAL_LEN);
  has = 9;
  CHECK(rural_grove_cas(e, KEY, KEY_LEN, b, buf, &has, buf) == 0, "new==current rc");
  CHECK(has == 0, "new==current has_current");
  CHECK(rural_grove_get_key(e, KEY, KEY_LEN, &found, out) == 0 && found == 1, "get after new==current");
  CHECK(memcmp(out, c, VAL_LEN) == 0, "new==current stored value");

  /* key aliases the 34-byte output of get_key. */
  uint8_t keybuf[VAL_LEN];
  memset(keybuf, 'q', VAL_LEN);
  CHECK(rural_grove_cas(e, keybuf, VAL_LEN, NULL, a, &has, out) == 0, "34-byte key seed");
  found = 9;
  CHECK(rural_grove_get_key(e, keybuf, VAL_LEN, &found, keybuf) == 0 && found == 1, "key==out rc");
  CHECK(memcmp(keybuf, a, VAL_LEN) == 0, "key==out value");
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: cas_alias <dir>\n");
    return 2;
  }
  rural_grove_engine *e = NULL;
  if (rural_grove_open((const uint8_t *)argv[1], strlen(argv[1]), &e) != 0) {
    printf("grove_cas_alias: FAIL open\n");
    return 1;
  }
  int rc = run(e);
  rural_grove_close(e);
  if (rc != 0) return rc;
  printf("grove_cas_alias: PASS\n");
  return 0;
}
