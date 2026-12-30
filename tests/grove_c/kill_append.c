/* kill_append.c: SIGKILL during C ABI appends loses no acknowledged receipt (RP-16). */
#include "rural_grove.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t NODE[] = "n";
static const uint8_t KIND[] = "k";
static const uint8_t AT[] = "2026-10-30T00:00:00Z";
#define NODE_LEN (sizeof(NODE) - 1)
#define KIND_LEN (sizeof(KIND) - 1)
#define AT_LEN (sizeof(AT) - 1)

static int do_append(const char *dir) {
  rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &e);
  if (rc != 0) {
    fprintf(stderr, "open rc=%d\n", (int)rc);
    return 2;
  }
  uint64_t head = 0;
  rc = rural_grove_log_head(e, NODE, NODE_LEN, &head);
  if (rc != 0) {
    fprintf(stderr, "head rc=%d\n", (int)rc);
    rural_grove_close(e);
    return 2;
  }
  for (uint64_t i = 0;; i++) {
    char body[64];
    int n = snprintf(body, sizeof body, "{\"b\":%llu}", (unsigned long long)i);
    if (n < 0 || (size_t)n >= sizeof body) {
      fprintf(stderr, "body format\n");
      rural_grove_close(e);
      return 2;
    }
    rural_grove_buf rec = {0};
    rc = rural_grove_log_append(e, NODE, NODE_LEN, KIND, KIND_LEN, AT, AT_LEN, (const uint8_t *)body, (size_t)n, &rec);
    if (rc != 0) {
      fprintf(stderr, "append rc=%d\n", (int)rc);
      rural_grove_close(e);
      return 3;
    }
    rural_grove_buf_free(rec);
    head += 1;
    printf("%llu\n", (unsigned long long)head);
    fflush(stdout);
  }
}

static int do_verify(const char *dir, const char *min_arg) {
  char *end = NULL;
  unsigned long long min_head = strtoull(min_arg, &end, 10);
  if (end == min_arg || *end != '\0') {
    fprintf(stderr, "bad min_head\n");
    return 2;
  }
  rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &e);
  if (rc != 0) {
    printf("open rc=%d\n", (int)rc);
    return 4;
  }
  uint64_t head = 0;
  rc = rural_grove_log_head(e, NODE, NODE_LEN, &head);
  if (rc != 0) {
    printf("head rc=%d\n", (int)rc);
    rural_grove_close(e);
    return 5;
  }
  if (head < min_head) {
    printf("lost head=%llu min=%llu\n", (unsigned long long)head, min_head);
    rural_grove_close(e);
    return 5;
  }
  if (head > 0) {
    rural_grove_buf out = {0};
    rc = rural_grove_log_read(e, NODE, NODE_LEN, 1, head, &out);
    if (rc != 0 || out.ptr == NULL || out.len == 0) {
      printf("read rc=%d len=%zu\n", (int)rc, out.len);
      if (rc == 0) rural_grove_buf_free(out);
      rural_grove_close(e);
      return 6;
    }
    rural_grove_buf_free(out);
  }
  printf("verify head=%llu\n", (unsigned long long)head);
  rural_grove_close(e);
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "append") == 0) return do_append(argv[2]);
  if (argc == 4 && strcmp(argv[1], "verify") == 0) return do_verify(argv[2], argv[3]);
  fprintf(stderr, "usage: kill_append append <dir> | verify <dir> <min_head>\n");
  return 2;
}
