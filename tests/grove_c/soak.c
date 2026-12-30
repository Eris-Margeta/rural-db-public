/* soak.c: C ABI engine memory stays bounded over many appends and CAS swaps (RP-24). */
#include "rural_grove.h"
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SOAK_APPENDS
#define SOAK_APPENDS 200000ull
#endif
#define SOAK_WARM 10000ull
#define SOAK_CAS_EVERY 10ull
#define SOAK_MAX_GROWTH_KB 65536ll

static const uint8_t NODE[] = "local";
static const uint8_t KIND[] = "k";
static const uint8_t KEY[] = "c";
#define NODE_LEN (sizeof(NODE) - 1)
#define KIND_LEN (sizeof(KIND) - 1)
#define KEY_LEN (sizeof(KEY) - 1)
#define VAL_LEN 34

static void encode(uint64_t counter, uint8_t out[VAL_LEN]) {
  memset(out, 0, VAL_LEN);
  out[0] = 0x1e;
  out[1] = 0x20;
  for (int i = 0; i < 8; i++) out[2 + i] = (uint8_t)(counter >> (8 * i));
}

static long long vm_rss_kb(void) {
  FILE *f = fopen("/proc/self/status", "r");
  if (f == NULL) return -1;
  char line[256];
  long long kb = -1;
  while (fgets(line, sizeof line, f) != NULL) {
    if (strncmp(line, "VmRSS:", 6) == 0) {
      kb = strtoll(line + 6, NULL, 10);
      break;
    }
  }
  fclose(f);
  return kb;
}

static int fds(void) {
  DIR *d = opendir("/proc/self/fd"); if (!d) return -1;
  int n = 0; while (readdir(d)) ++n; closedir(d); return n;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: soak <dir>\n");
    return 2;
  }
  const char *dir = argv[1];
  int fd_before = fds();
  if (rural_grove_abi_version() != RURAL_GROVE_ABI_VERSION_FULL) return 2;
  rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open_v1((const uint8_t *)dir, strlen(dir), NODE, NODE_LEN, &e);
  if (rc != 0) {
    fprintf(stderr, "open rc=%d\n", (int)rc);
    return 2;
  }
  long long rss_10k = -1, rss_end = -1;
  uint64_t counter = 0;
  uint8_t held[VAL_LEN];
  const uint8_t *expected = NULL;
  for (uint64_t i = 1; i <= SOAK_APPENDS; i++) {
    char body[64];
    char at[32];
    int n = snprintf(body, sizeof body, "{\"b\":%llu}", (unsigned long long)i);
    if (n < 0 || (size_t)n >= sizeof body) {
      fprintf(stderr, "body format\n");
      rural_grove_close(e);
      return 2;
    }
    unsigned long long s = (unsigned long long)(i % 86400ull);
    int m = snprintf(at, sizeof at, "2026-10-30T%02llu:%02llu:%02lluZ", s / 3600, (s / 60) % 60, s % 60);
    if (m < 0 || (size_t)m >= sizeof at) {
      fprintf(stderr, "at format\n");
      rural_grove_close(e);
      return 2;
    }
    rural_grove_buf rec = {0};
    rc = rural_grove_log_append(e, NODE, NODE_LEN, KIND, KIND_LEN, (const uint8_t *)at, (size_t)m, (const uint8_t *)body, (size_t)n, &rec);
    if (rc != 0) {
      fprintf(stderr, "append rc=%d at i=%llu\n", (int)rc, (unsigned long long)i);
      rural_grove_close(e);
      return 3;
    }
    rural_grove_buf_free(rec);
    if (i % SOAK_CAS_EVERY == 0) {
      uint8_t next[VAL_LEN];
      uint8_t cur[VAL_LEN];
      int32_t has = 0;
      encode(counter + 1, next);
      rc = rural_grove_cas(e, KEY, KEY_LEN, expected, next, &has, cur);
      if (rc != 0) {
        fprintf(stderr, "cas rc=%d at i=%llu\n", (int)rc, (unsigned long long)i);
        rural_grove_close(e);
        return 3;
      }
      counter += 1;
      memcpy(held, next, VAL_LEN);
      expected = held;
    }
    if (i == SOAK_WARM) rss_10k = vm_rss_kb();
  }
  rss_end = vm_rss_kb();
  uint64_t head = 0;
  rc = rural_grove_log_head(e, NODE, NODE_LEN, &head);
  rural_grove_close(e);
  if (rc != 0) {
    fprintf(stderr, "head rc=%d\n", (int)rc);
    return 2;
  }
  if (rc != 0) return 1;
  rc = rural_grove_open_v1((const uint8_t *)dir, strlen(dir), NODE, NODE_LEN, &e);
  if (rc != 0) return 1;
  uint64_t reopened = 0;
  rc = rural_grove_log_head(e, NODE, NODE_LEN, &reopened);
  int32_t found = 0; uint8_t value[34];
  int key_rc = rural_grove_get_key(e, KEY, KEY_LEN, &found, value);
  rural_grove_close(e);
  int fd_after = fds();
  if (rc || key_rc || !found || memcmp(value, held, 34) || reopened != head ||
      fd_before < 0 || fd_before != fd_after) return 1;
  printf("soak appends=%llu cas=%llu fds_before=%d fds_after=%d\n",
         (unsigned long long)SOAK_APPENDS, (unsigned long long)counter, fd_before, fd_after);
  printf("soak rss_10k_kb=%lld rss_200k_kb=%lld head=%llu\n", rss_10k, rss_end, (unsigned long long)head);
  if (rss_10k < 0 || rss_end < 0) return 1;
  if (head != SOAK_APPENDS) return 1;
  if (rss_end - rss_10k > SOAK_MAX_GROWTH_KB) return 1;
  return 0;
}
