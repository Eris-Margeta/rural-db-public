/* RS-01 power-loss verifier: opens one replayed crash image and checks the ack journal expectations.
 * usage: verify <store-dir> <expectations-file>
 * Prints one line per violation as "V <invariant> <detail>" and exits 0 (no violation),
 * 1 (violations printed) or 2 (usage/harness error). Expectation lines (all hex lowercase):
 *   open                              store must open with rural_grove_open_v1 (PL-3)
 *   put <hash> <size> <tag>           acknowledged blob reads back whole (PL-1)
 *   redacted <hash>                   acknowledged redaction: get returns REDACTED (PL-1)
 *   putorred <hash> <size> <tag>      in-flight redaction: whole blob or REDACTED (PL-2)
 *   sealed <hash> <size> <tag>        acknowledged sealed blob: meta found + bytes whole (PL-1)
 *   map <root> <n> <leaf> <i>         acknowledged sealed map root resolves every path (PL-6)
 *   loghead <min> <max>               log head within [min,max] (PL-1/PL-2)
 *   log <seq> <record>                acknowledged receipt bytes at seq (PL-1/PL-5)
 *   key <name> <v>|none [<v2>]        CAS value is one of the listed values (PL-1/PL-2)
 *   group <n> (<key> <old>|none <new>)*n  in-flight cas_all: all old or all new (PL-2)
 *   blobs                             every stored blob reads whole or REDACTED (PL-2) */
#define _GNU_SOURCE
#include "rural_grove.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define U(s) ((const uint8_t *)(s))
static int bad = 0;
static rural_grove_engine *e = NULL;

static void violation(const char *inv, const char *fmt, const char *a, long long b) {
  printf("V %s ", inv);
  printf(fmt, a, b);
  printf("\n");
  bad = 1;
}
static int unhex(const char *s, uint8_t *out, size_t n) {
  if (strlen(s) != 2 * n) return -1;
  for (size_t i = 0; i < n; i++) {
    unsigned v;
    if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
    out[i] = (uint8_t)v;
  }
  return 0;
}
static void fill(uint8_t *buf, size_t n, uint64_t tag) {
  uint64_t s = tag * 0x9E3779B97F4A7C15ull + 1;
  for (size_t i = 0; i < n; i++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; buf[i] = (uint8_t)s; }
}
static uint8_t expect_buf[1 << 20];

/* 0 = whole and equal, 9 = redacted, -1 = other */
static int blob_state(const uint8_t h[34], size_t size, uint64_t tag) {
  rural_grove_buf b = {0};
  int32_t rc = rural_grove_arena_get(e, h, 1, 0, 0, &b);
  int out = -1;
  if (rc == RURAL_GROVE_REDACTED) out = 9;
  else if (rc == 0 && b.len == size) {
    fill(expect_buf, size, tag);
    out = memcmp(b.ptr, expect_buf, size) == 0 ? 0 : -1;
  }
  rural_grove_buf_free(b);
  return out;
}

static int key_value(const char *key, int *found, uint8_t v[34]) {
  int32_t f = 0;
  int32_t rc = rural_grove_get_key(e, U(key), strlen(key), &f, v);
  if (rc == RURAL_GROVE_NOT_FOUND) { *found = 0; return 0; }
  if (rc != 0) return (int)rc;
  *found = f;
  return 0;
}

static void check_blobs(void) {
  uint8_t after[600]; size_t after_len = 0; uint64_t gen = 0; int32_t more = 1; int first = 1;
  while (more) {
    rural_grove_buf page = {0};
    int32_t rc = rural_grove_scan(e, 3, first ? NULL : after, first ? 0 : after_len, 256, &gen, &page, &more);
    if (rc != 0) { violation("PL-2", "scan blobs rc=%s%lld", "", rc); rural_grove_buf_free(page); return; }
    size_t p = 0;
    while (p + 4 <= page.len) {
      uint32_t kl; memcpy(&kl, page.ptr + p, 4); p += 4;
      const uint8_t *k = page.ptr + p; p += kl;
      uint32_t vl; memcpy(&vl, page.ptr + p, 4); p += 4 + vl;
      if (kl <= sizeof after) { memcpy(after, k, kl); after_len = kl; }
      if (kl == 34) {
        rural_grove_buf b = {0};
        int32_t g = rural_grove_arena_get(e, k, 1, 0, 0, &b);
        if (g != 0 && g != RURAL_GROVE_REDACTED) violation("PL-2", "stored blob unreadable%s rc=%lld", "", g);
        rural_grove_buf_free(b);
      }
    }
    rural_grove_buf_free(page);
    first = 0;
  }
}

int main(int argc, char **argv) {
  if (argc != 3) { fprintf(stderr, "usage: verify <store> <expectations>\n"); return 2; }
  FILE *f = fopen(argv[2], "r");
  if (!f) { perror("expectations"); return 2; }
  int32_t rc = rural_grove_open_v1(U(argv[1]), strlen(argv[1]), U("local"), 5, &e);
  if (rc != 0) {
    uint8_t msg[256] = {0};
    printf("V PL-3 open_v1 rc=%d\n", (int)rc);
    (void)msg;
    return 1;
  }
  static char line[1 << 21];
  char a[600], b[600], c[600], d[600];
  while (fgets(line, sizeof line, f)) {
    line[strcspn(line, "\n")] = 0;
    if (strncmp(line, "put ", 4) == 0 || strncmp(line, "sealed ", 7) == 0 || strncmp(line, "putorred ", 9) == 0) {
      unsigned long long size, tag; uint8_t h[34];
      if (sscanf(line, "%*s %599s %llu %llu", a, &size, &tag) != 3 || unhex(a, h, 34)) return 2;
      int st = blob_state(h, (size_t)size, tag);
      int is_sealed = line[0] == 's', is_or = line[3] == 'o';
      int ok = is_or ? (st == 0 || st == 9) : st == 0;
      if (!ok) violation(is_or ? "PL-2" : "PL-1", "blob %s state=%lld", a, st);
      if (is_sealed && ok) {
        int32_t found = 0; uint64_t bucket = 0; rural_grove_buf kid = {0};
        if (rural_grove_arena_sealed_meta(e, h, &found, &bucket, &kid) != 0 || !found) violation("PL-1", "sealed meta %s%lld", a, 0);
        rural_grove_buf_free(kid);
      }
    } else if (strncmp(line, "redacted ", 9) == 0) {
      uint8_t h[34];
      if (unhex(line + 9, h, 34)) return 2;
      rural_grove_buf bb = {0};
      int32_t g = rural_grove_arena_get(e, h, 1, 0, 0, &bb);
      rural_grove_buf_free(bb);
      if (g != RURAL_GROVE_REDACTED) violation("PL-1", "redaction lost %s rc=%lld", line + 9, g);
    } else if (strncmp(line, "map ", 4) == 0) {
      unsigned long long n, idx; uint8_t root[34], leaf[48], got[48];
      if (sscanf(line, "map %599s %llu %599s %llu", a, &n, b, &idx) != 4 || unhex(a, root, 34) || unhex(b, leaf, 48)) return 2;
      uint64_t len = 0;
      int32_t r = rural_grove_map_len(e, root, &len);
      if (r != 0 || len != n) { violation("PL-6", "map root %s len rc=%lld", a, r); continue; }
      for (unsigned long long l = 0; l < n; l++) {
        char p[64]; int32_t found = 0;
        snprintf(p, sizeof p, "d%llu/f%llu", idx, l);
        r = rural_grove_map_get_sealed(e, root, U(p), strlen(p), &found, got);
        if (r != 0 || !found || memcmp(got, leaf, 48)) violation("PL-6", "map path %s rc=%lld", p, r);
      }
    } else if (strncmp(line, "loghead ", 8) == 0) {
      unsigned long long lo, hi; uint64_t head = 0;
      if (sscanf(line, "loghead %llu %llu", &lo, &hi) != 2) return 2;
      int32_t r = rural_grove_log_head(e, U("local"), 5, &head);
      if (r != 0 || head < lo || head > hi) violation(head < lo ? "PL-1" : "PL-2", "log head%s %lld", "", r ? -r : (long long)head);
    } else if (strncmp(line, "log ", 4) == 0) {
      unsigned long long seq; static char rec[1 << 20]; static uint8_t want[1 << 19];
      if (sscanf(line, "log %llu %1048575s", &seq, rec) != 2) return 2;
      size_t n = strlen(rec) / 2;
      if (unhex(rec, want, n)) return 2;
      rural_grove_buf bb = {0};
      int32_t r = rural_grove_log_read(e, U("local"), 5, seq, 1, &bb);
      /* log_read returns framed records; the acknowledged record must appear verbatim. */
      int ok = r == 0 && bb.len >= n && memmem(bb.ptr, bb.len, want, n) != NULL;
      rural_grove_buf_free(bb);
      if (!ok) violation("PL-1", "receipt %s seq=%lld", "", (long long)seq);
    } else if (strncmp(line, "key ", 4) == 0) {
      int k = sscanf(line, "key %599s %599s %599s", a, b, c);
      if (k < 2) return 2;
      int found = 0; uint8_t v[34], w[34];
      int r = key_value(a, &found, v);
      if (r) { violation("PL-1", "get_key %s rc=%lld", a, r); continue; }
      int ok = 0;
      for (int j = 1; j < k; j++) {
        const char *opt = j == 1 ? b : c;
        if (strcmp(opt, "none") == 0) ok |= !found;
        else if (!unhex(opt, w, 34)) ok |= found && !memcmp(v, w, 34);
      }
      if (!ok) violation(k == 2 ? "PL-1" : "PL-2", "key %s value not allowed found=%lld", a, found);
    } else if (strncmp(line, "group ", 6) == 0) {
      int n = 0, off = 0, all_old = 1, all_new = 1;
      if (sscanf(line, "group %d%n", &n, &off) != 1) return 2;
      const char *p = line + off;
      for (int j = 0; j < n; j++) {
        int used = 0;
        if (sscanf(p, " %599s %599s %599s%n", a, c, d, &used) != 3) return 2;
        p += used;
        int found = 0; uint8_t v[34], w[34];
        if (key_value(a, &found, v)) { all_old = all_new = 0; break; }
        int is_old = strcmp(c, "none") == 0 ? !found : (!unhex(c, w, 34) && found && !memcmp(v, w, 34));
        int is_new = !unhex(d, w, 34) && found && !memcmp(v, w, 34);
        all_old &= is_old; all_new &= is_new;
      }
      if (!all_old && !all_new) violation("PL-2", "cas_all torn %s%lld", "", n);
    } else if (strcmp(line, "blobs") == 0) {
      check_blobs();
    } else if (strcmp(line, "open") == 0 || line[0] == 0) {
    } else {
      fprintf(stderr, "unknown expectation: %.60s\n", line);
      return 2;
    }
  }
  fclose(f);
  rural_grove_close(e);
  return bad;
}
