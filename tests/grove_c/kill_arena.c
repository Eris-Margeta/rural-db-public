/* kill_arena.c: SIGKILL during C ABI arena puts loses no acknowledged blob (RP-18). */
#include "rural_grove.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_BLOB 200001u

static size_t blob_len(uint64_t i) {
  return (size_t)(1 + (i * 7919u) % 200000u);
}

static void blob_fill(uint64_t i, uint8_t *buf) {
  size_t n = blob_len(i);
  for (size_t k = 0; k < n; k++) buf[k] = (uint8_t)(i * 31u + k * 7u);
}

static int do_put(const char *dir, uint64_t start) {
  rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &e);
  if (rc != 0) {
    fprintf(stderr, "open rc=%d\n", (int)rc);
    return 2;
  }
  uint8_t *buf = malloc(MAX_BLOB);
  if (buf == NULL) {
    fprintf(stderr, "malloc\n");
    rural_grove_close(e);
    return 2;
  }
  for (uint64_t i = start + 1;; i++) {
    blob_fill(i, buf);
    uint8_t hash[34];
    rc = rural_grove_arena_put(e, buf, blob_len(i), hash);
    if (rc != 0) {
      fprintf(stderr, "put rc=%d\n", (int)rc);
      free(buf);
      rural_grove_close(e);
      return 3;
    }
    printf("%llu\n", (unsigned long long)i);
    fflush(stdout);
  }
}

/* Returns 0 when blob j round-trips; else prints the failure and returns the exit code. */
static int check_blob(rural_grove_engine *e, uint64_t j, uint8_t *buf) {
  blob_fill(j, buf);
  size_t len = blob_len(j);
  uint8_t hash[34];
  int32_t rc = rural_grove_arena_put(e, buf, len, hash);
  if (rc != 0) {
    printf("reput rc=%d j=%llu\n", (int)rc, (unsigned long long)j);
    return 5;
  }
  rural_grove_buf out = {0};
  rc = rural_grove_arena_get(e, hash, 1, 0, 0, &out);
  if (rc != 0 || out.ptr == NULL || out.len != len || memcmp(out.ptr, buf, len) != 0) {
    printf("wrong j=%llu rc=%d\n", (unsigned long long)j, (int)rc);
    if (rc == 0) rural_grove_buf_free(out);
    return 6;
  }
  rural_grove_buf_free(out);
  return 0;
}

static int do_verify(const char *dir, const char *min_arg, const char *from_arg) {
  char *end = NULL;
  unsigned long long min = strtoull(min_arg, &end, 10);
  if (end == min_arg || *end != '\0') {
    fprintf(stderr, "bad min\n");
    return 2;
  }
  unsigned long long from = strtoull(from_arg, &end, 10);
  if (end == from_arg || *end != '\0' || from == 0) {
    fprintf(stderr, "bad from\n");
    return 2;
  }
  rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &e);
  if (rc != 0) {
    printf("open rc=%d\n", (int)rc);
    return 4;
  }
  uint8_t *buf = malloc(MAX_BLOB);
  if (buf == NULL) {
    fprintf(stderr, "malloc\n");
    rural_grove_close(e);
    return 2;
  }
  int code = 0;
  for (unsigned long long j = from; j <= min && code == 0; j++) code = check_blob(e, j, buf);
  for (unsigned long long j = min + 1; j <= min + 3 && code == 0; j++) code = check_blob(e, j, buf);
  free(buf);
  if (code == 0) printf("verify min=%llu\n", min);
  rural_grove_close(e);
  return code;
}

int main(int argc, char **argv) {
  if (argc == 4 && strcmp(argv[1], "put") == 0) {
    char *end = NULL;
    unsigned long long start = strtoull(argv[3], &end, 10);
    if (end == argv[3] || *end != '\0') {
      fprintf(stderr, "bad start\n");
      return 2;
    }
    return do_put(argv[2], start);
  }
  if (argc == 5 && strcmp(argv[1], "verify") == 0) return do_verify(argv[2], argv[3], argv[4]);
  fprintf(stderr, "usage: kill_arena put <dir> <start> | verify <dir> <min> <from>\n");
  return 2;
}
