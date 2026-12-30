/* RS-01 power-loss workload: seeded acknowledged-operation mix over the GROVE C ABI.
 * usage: workload <store-dir> <journal-path> <seed> <ops> <default|soft>
 * default: the mix of acknowledged operations below. soft: <ops> groups of 1 to 8 rows appended
 * without a sync (ABI 1.9) and then waited for. A soft group writes "B <i> soft <last seq>" first
 * and its "A" lines, all in one write(2), only after rural_log_wait returned.
 * The ack journal lives OUTSIDE the store. Each op writes "B <i> <kind>" before the call
 * and "A <i> <kind> <fields>" only after the call returned OK (HARD sync mode = durable ack).
 * Every journal line is one write(2) so the recorder sees its exact trace position. */
#include "rural_grove.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define U(s) ((const uint8_t *)(s))
static int jfd = -1;
static uint64_t rng;
static uint64_t next(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

static void hex(char *dst, const uint8_t *p, size_t n) {
  static const char d[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) { dst[2 * i] = d[p[i] >> 4]; dst[2 * i + 1] = d[p[i] & 15]; }
  dst[2 * n] = 0;
}
static void jline(const char *s) {
  size_t n = strlen(s);
  if (write(jfd, s, n) != (ssize_t)n) { perror("journal"); _exit(90); }
}
static void die(rural_grove_engine *e, const char *what, int32_t rc) {
  uint8_t msg[256] = {0};
  size_t n = e ? rural_grove_last_error(e, msg, sizeof msg - 1) : 0;
  fprintf(stderr, "%s rc=%d %.*s\n", what, (int)rc, (int)n, (const char *)msg);
  _exit(91);
}
#define OK(call, what) do { int32_t rc_ = (call); if (rc_ != 0) die(e, what, rc_); } while (0)

static void fill(uint8_t *buf, size_t n, uint64_t tag) {
  uint64_t s = tag * 0x9E3779B97F4A7C15ull + 1;
  for (size_t i = 0; i < n; i++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; buf[i] = (uint8_t)s; }
}
static void value(uint8_t out[34], uint64_t tag) {
  memset(out, 0, 34); out[0] = 0x1e; out[1] = 0x20; fill(out + 2, 32, tag);
}

/* Soft appends and waits, one thread: the replayer reads single-threaded traces only. */
static void soft_rows(rural_grove_engine *e, unsigned long groups) {
  enum { MOST = 8 };
  static char acks[MOST * 2048];
  uint64_t head = 0;
  for (unsigned long i = 1; i <= groups; i++) {
    unsigned n = 1 + (unsigned)(next() % MOST);
    int joins = n > 1 && next() % 5 == 0; /* the last row is a default append that joins the group */
    uint64_t last = head + n;
    char begin[64];
    snprintf(begin, sizeof begin, "B %lu soft %llu\n", i, (unsigned long long)last); jline(begin);
    size_t o = 0;
    for (unsigned j = 0; j < n; j++) {
      char at[32], body[512];
      snprintf(at, sizeof at, "2026-12-26T%02lu:%02lu:00Z", (i / 60) % 24, i % 60);
      /* keys in canonical (sorted) order: fsck calls a body out of order corrupt */
      int bn = snprintf(body, sizeof body, "{\"b\":\"%0*d\",\"g\":%lu,\"r\":%u}", 1 + (int)(next() % 400), 0, i, j);
      rural_buf rec = {0};
      uint64_t seq = head + j + 1;
      if (joins && j == n - 1) {
        OK(rural_log_append(e, U("local"), 5, U("k"), 1, U(at), strlen(at), U(body), (size_t)bn, &rec), "log-join");
      } else {
        OK(rural_log_append_soft(e, U("local"), 5, U("k"), 1, U(at), strlen(at), U(body), (size_t)bn, &rec, &seq), "log-soft");
      }
      if (seq != head + j + 1 || o + 2 * rec.len + 64 > sizeof acks) { fprintf(stderr, "soft row %llu\n", (unsigned long long)seq); _exit(92); }
      o += (size_t)snprintf(acks + o, sizeof acks - o, "A %lu log %llu ", i, (unsigned long long)seq);
      hex(acks + o, rec.ptr, rec.len); o += 2 * rec.len;
      acks[o++] = '\n'; acks[o] = 0;
      rural_buf_free(rec);
    }
    OK(rural_log_wait(e, U("local"), 5, last), "log-wait");
    jline(acks); /* only after the wait returned */
    head = last;
  }
}

int main(int argc, char **argv) {
  if (argc != 6 || (strcmp(argv[5], "default") != 0 && strcmp(argv[5], "soft") != 0)) {
    fprintf(stderr, "usage: workload <store> <journal> <seed> <ops> <default|soft>\n");
    return 2;
  }
  int soft = strcmp(argv[5], "soft") == 0;
  const char *dir = argv[1];
  rng = strtoull(argv[3], NULL, 0) | 1;
  unsigned long ops = strtoul(argv[4], NULL, 10);
  jfd = open(argv[2], O_WRONLY | O_CREAT | O_EXCL | O_APPEND, 0644);
  if (jfd < 0) { perror("journal open"); return 2; }
  rural_grove_engine *e = NULL;
  jline("B 0 open\n");
  OK(rural_grove_open_v1(U(dir), strlen(dir), U("local"), 5, &e), "open");
  jline("A 0 open\n");
  static uint8_t big[1 << 20];
  static char line[(1 << 21) + 4096];
  char h1[80], h2[80], h3[200];
  uint8_t plain[34][1]; (void)plain;
  uint8_t last_plain[34]; int have_plain = 0;
  uint8_t cas_cur[4][34]; int cas_has[4] = {0};
  uint64_t log_head = 0;
  if (soft) soft_rows(e, ops);
  for (unsigned long i = 1; !soft && i <= ops; i++) {
    unsigned kind = (unsigned)(next() % 10);
    uint64_t tag = (rng & 0xffffffffull) ^ ((uint64_t)i << 32);
    if (kind == 0 || kind == 1) { /* put: sizes from tiny to 1 MiB */
      static const size_t sizes[] = {1, 100, 4095, 4097, 65536, 300000, 1 << 20};
      size_t n = sizes[next() % 7];
      fill(big, n, tag);
      uint8_t h[34];
      snprintf(line, sizeof line, "B %lu put %zu %llu\n", i, n, (unsigned long long)tag); jline(line);
      OK(rural_grove_arena_put(e, big, n, h), "put");
      hex(h1, h, 34);
      snprintf(line, sizeof line, "A %lu put %s %zu %llu\n", i, h1, n, (unsigned long long)tag); jline(line);
      if (n < 5000) { memcpy(last_plain, h, 34); have_plain = 1; }
    } else if (kind == 2) { /* put_sealed */
      size_t n = 64 + (size_t)(next() % 5000);
      fill(big, n, tag);
      uint8_t h[34];
      snprintf(line, sizeof line, "B %lu sealed %zu %llu\n", i, n, (unsigned long long)tag); jline(line);
      OK(rural_grove_arena_put_sealed(e, big, n, U("kid"), 3, 8192, h), "sealed");
      hex(h1, h, 34);
      snprintf(line, sizeof line, "A %lu sealed %s %zu %llu\n", i, h1, n, (unsigned long long)tag); jline(line);
    } else if (kind == 3) { /* map: fork empty, set 1..5 leaves, seal */
      uint8_t empty[34], root[34], leaf[48], h[34];
      uint64_t fork = 0;
      unsigned leaves = 1 + (unsigned)(next() % 5);
      snprintf(line, sizeof line, "B %lu map %u\n", i, leaves); jline(line);
      fill(big, 32, tag);
      OK(rural_grove_arena_put(e, big, 32, h), "map-blob");
      OK(rural_grove_map_empty(e, empty), "map-empty");
      OK(rural_grove_map_fork(e, empty, &fork), "map-fork");
      memset(leaf, 0, 48); memcpy(leaf + 1, h, 34); leaf[35] = 0xa4; leaf[36] = 0x81;
      int off = 0;
      for (unsigned l = 0; l < leaves; l++) {
        char p[64]; snprintf(p, sizeof p, "d%lu/f%u", i, l);
        OK(rural_grove_map_set(e, fork, U(p), strlen(p), leaf), "map-set");
      }
      OK(rural_grove_map_seal(e, fork, root), "map-seal");
      hex(h1, root, 34); hex(h3, leaf, 48);
      off = snprintf(line, sizeof line, "A %lu map %s %u %s\n", i, h1, leaves, h3); (void)off; jline(line);
    } else if (kind == 4 || kind == 5) { /* log_append */
      char at[32], body[512];
      snprintf(at, sizeof at, "2026-12-02T%02lu:%02lu:00Z", (i / 60) % 24, i % 60);
      size_t bn = 8 + (size_t)(next() % 400);
      fill((uint8_t *)body, bn, tag);
      for (size_t k = 0; k < bn; k++) body[k] = (char)('a' + ((uint8_t)body[k] % 26));
      body[0] = '{'; body[1] = '"'; body[2] = 'b'; body[3] = '"'; body[4] = ':'; body[5] = '"';
      if (bn < 8) bn = 8;
      body[bn - 2] = '"'; body[bn - 1] = '}';
      snprintf(line, sizeof line, "B %lu log %llu\n", i, (unsigned long long)(log_head + 1)); jline(line);
      rural_grove_buf rec = {0};
      OK(rural_grove_log_append(e, U("local"), 5, U("k"), 1, U(at), strlen(at), U(body), bn, &rec), "log");
      uint64_t head = 0;
      OK(rural_grove_log_head(e, U("local"), 5, &head), "log-head");
      if (head != log_head + 1) { fprintf(stderr, "head %llu\n", (unsigned long long)head); _exit(92); }
      log_head = head;
      int o = snprintf(line, sizeof line, "A %lu log %llu ", i, (unsigned long long)head);
      hex(line + o, rec.ptr, rec.len); strcat(line, "\n");
      rural_grove_buf_free(rec);
      jline(line);
    } else if (kind == 6) { /* cas on one of 4 keys; expected = known current */
      unsigned k = (unsigned)(next() % 4);
      char key[8]; snprintf(key, sizeof key, "key%u", k);
      uint8_t nv[34], cur[34]; int32_t has = 0;
      value(nv, tag);
      hex(h1, nv, 34);
      snprintf(line, sizeof line, "B %lu cas %s %s\n", i, key, h1); jline(line);
      OK(rural_grove_cas(e, U(key), strlen(key), cas_has[k] ? cas_cur[k] : NULL, nv, &has, cur), "cas");
      memcpy(cas_cur[k], nv, 34); cas_has[k] = 1;
      snprintf(line, sizeof line, "A %lu cas %s %s\n", i, key, h1); jline(line);
    } else if (kind == 7) { /* cas_all over 2..4 keys, all-or-nothing */
      unsigned n = 2 + (unsigned)(next() % 3);
      rural_grove_cas_op opv[4]; char keys[4][8]; uint8_t nv[4][34];
      int o = snprintf(line, sizeof line, "B %lu casall %u", i, n);
      for (unsigned j = 0; j < n; j++) {
        snprintf(keys[j], 8, "key%u", j);
        value(nv[j], tag + j);
        opv[j].key = U(keys[j]); opv[j].key_len = strlen(keys[j]);
        opv[j].has_expected = cas_has[j]; if (cas_has[j]) memcpy(opv[j].expected, cas_cur[j], 34); else memset(opv[j].expected, 0, 34);
        opv[j].has_new = 1; memcpy(opv[j].new_value, nv[j], 34);
        hex(h1, nv[j], 34); o += snprintf(line + o, sizeof line - o, " %s %s", keys[j], h1);
      }
      strcat(line, "\n"); jline(line);
      uint64_t mi = 0; int32_t hc = 0; uint8_t cur[34];
      OK(rural_grove_cas_all(e, opv, n, &mi, &hc, cur), "casall");
      for (unsigned j = 0; j < n; j++) { memcpy(cas_cur[j], nv[j], 34); cas_has[j] = 1; }
      line[0] = 'A'; jline(line);
    } else if (kind == 8) { /* checkpoint or barrier */
      int ck = (int)(next() % 2);
      snprintf(line, sizeof line, "B %lu %s\n", i, ck ? "checkpoint" : "barrier"); jline(line);
      if (ck) OK(rural_grove_checkpoint(e), "checkpoint"); else OK(rural_grove_barrier(e), "barrier");
      snprintf(line, sizeof line, "A %lu %s\n", i, ck ? "checkpoint" : "barrier"); jline(line);
    } else { /* redact a small plain blob with a fresh sealed ciphertext */
      if (!have_plain) { i--; continue; }
      uint8_t ct[34];
      fill(big, 128, tag);
      hex(h1, last_plain, 34);
      snprintf(line, sizeof line, "B %lu redact %s\n", i, h1); jline(line);
      OK(rural_grove_arena_put_sealed(e, big, 128, U("kid"), 3, 256, ct), "redact-ct");
      OK(rural_grove_arena_redact(e, last_plain, ct), "redact");
      hex(h2, ct, 34);
      snprintf(line, sizeof line, "A %lu redact %s %s\n", i, h1, h2); jline(line);
      have_plain = 0;
    }
  }
  rural_grove_close(e);
  jline("E\n");
  return 0;
}
