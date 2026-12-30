/* kill_cas.c: SIGKILL during C ABI CAS swaps loses no acknowledged swap (RP-17). */
#include "rural_grove.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t KEY[] = "c";
#define KEY_LEN (sizeof(KEY) - 1)
#define VAL_LEN 34

static void encode(uint64_t counter, uint8_t out[VAL_LEN]) {
  memset(out, 0, VAL_LEN);
  out[0] = 0x1e;
  out[1] = 0x20;
  for (int i = 0; i < 8; i++) out[2 + i] = (uint8_t)(counter >> (8 * i));
}

static int decode(const uint8_t in[VAL_LEN], uint64_t *counter) {
  if (in[0] != 0x1e || in[1] != 0x20) return 1;
  for (int i = 10; i < VAL_LEN; i++) {
    if (in[i] != 0) return 1;
  }
  uint64_t c = 0;
  for (int i = 0; i < 8; i++) c |= (uint64_t)in[2 + i] << (8 * i);
  *counter = c;
  return 0;
}

static int do_swap(const char *dir) {
  rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &e);
  if (rc != 0) {
    fprintf(stderr, "open rc=%d\n", (int)rc);
    return 2;
  }
  uint64_t counter = 0;
  uint8_t held[VAL_LEN];
  const uint8_t *expected = NULL;
  int32_t found = 0;
  uint8_t cur[VAL_LEN];
  rc = rural_grove_get_key(e, KEY, KEY_LEN, &found, cur);
  if (rc != 0) {
    fprintf(stderr, "get rc=%d\n", (int)rc);
    rural_grove_close(e);
    return 2;
  }
  if (found) {
    if (decode(cur, &counter) != 0) {
      fprintf(stderr, "garbled\n");
      rural_grove_close(e);
      return 2;
    }
    memcpy(held, cur, VAL_LEN);
    expected = held;
  }
  for (;;) {
    uint8_t next[VAL_LEN];
    int32_t has = 0;
    encode(counter + 1, next);
    rc = rural_grove_cas(e, KEY, KEY_LEN, expected, next, &has, cur);
    if (rc != 0) {
      fprintf(stderr, "cas rc=%d\n", (int)rc);
      rural_grove_close(e);
      return 3;
    }
    counter += 1;
    memcpy(held, next, VAL_LEN);
    expected = held;
    printf("%llu\n", (unsigned long long)counter);
    fflush(stdout);
  }
}

static int do_verify(const char *dir, const char *min_arg) {
  char *end = NULL;
  unsigned long long min_counter = strtoull(min_arg, &end, 10);
  if (end == min_arg || *end != '\0') {
    fprintf(stderr, "bad min\n");
    return 2;
  }
  rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &e);
  if (rc != 0) {
    printf("open rc=%d\n", (int)rc);
    return 4;
  }
  int32_t found = 0;
  uint8_t cur[VAL_LEN];
  rc = rural_grove_get_key(e, KEY, KEY_LEN, &found, cur);
  if (rc != 0) {
    printf("get rc=%d\n", (int)rc);
    rural_grove_close(e);
    return 4;
  }
  uint64_t counter = 0;
  if (found && decode(cur, &counter) != 0) {
    printf("garbled\n");
    rural_grove_close(e);
    return 6;
  }
  if (counter < min_counter) {
    printf("lost counter=%llu min=%llu\n", (unsigned long long)counter, min_counter);
    rural_grove_close(e);
    return 5;
  }
  printf("verify counter=%llu\n", (unsigned long long)counter);
  rural_grove_close(e);
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "swap") == 0) return do_swap(argv[2]);
  if (argc == 4 && strcmp(argv[1], "verify") == 0) return do_verify(argv[2], argv[3]);
  fprintf(stderr, "usage: kill_cas swap <dir> | verify <dir> <min>\n");
  return 2;
}
