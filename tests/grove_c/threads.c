/* threads.c: one shared C ABI engine stays correct under 4 concurrent threads. */
#include "rural_grove.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define THREADS 4
#ifndef ROUNDS
#define ROUNDS 200
#endif
#define VAL_LEN 34

static const uint8_t KEY[] = "c";
#define KEY_LEN (sizeof(KEY) - 1)
static const char *KIND = "k";
static const char *AT = "2026-10-30T00:00:00Z";

static rural_grove_engine *engine;
static atomic_int errors;
static uint8_t final_tree[THREADS][34];
static uint8_t blob_hashes[THREADS][ROUNDS][34];

static void report(int t, int round, const char *step, int32_t rc) {
  char msg[128];
  size_t n = rural_grove_last_error(engine, (uint8_t *)msg, sizeof(msg) - 1);
  if (n > sizeof(msg) - 1) n = sizeof(msg) - 1;
  msg[n] = '\0';
  fprintf(stderr, "t%d r%d %s rc=%d (%s)\n", t, round, step, (int)rc, msg);
  atomic_fetch_add(&errors, 1);
}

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

static size_t blob_for(int t, int round, uint8_t *out) {
  int n = snprintf((char *)out, 64, "blob t=%d r=%d:", t, round);
  size_t len = (size_t)n + 32 + (size_t)((t * 31 + round) % 97);
  for (size_t i = (size_t)n; i < len; i++) out[i] = (uint8_t)((t * 131 + round * 7 + i) % 251);
  return len;
}

static void leaf_for(const uint8_t hash[34], size_t len, uint8_t leaf[48]) {
  memset(leaf, 0, 48);
  leaf[0] = 0;                 /* kind: file */
  memcpy(leaf + 1, hash, 34);  /* content multihash 0x1e 0x20 ... */
  uint32_t mode = 0100644;
  for (int i = 0; i < 4; i++) leaf[35 + i] = (uint8_t)(mode >> (8 * i));
  leaf[39] = 0;
  for (int i = 0; i < 8; i++) leaf[40 + i] = (uint8_t)((uint64_t)len >> (8 * i));
}

static int path_for(int t, int round, char *out, size_t cap) {
  return snprintf(out, cap, "t%d/r%d", t, round);
}

static void cas_increment(int t, int round) {
  uint8_t held[VAL_LEN], cur[VAL_LEN], next[VAL_LEN];
  const uint8_t *expected = NULL;
  uint64_t counter = 0;
  int32_t found = 0;
  int32_t rc = rural_grove_get_key(engine, KEY, KEY_LEN, &found, cur);
  if (rc != RURAL_GROVE_OK) {
    report(t, round, "get_key", rc);
    return;
  }
  if (found) {
    if (decode(cur, &counter) != 0) {
      report(t, round, "garbled", 0);
      return;
    }
    memcpy(held, cur, VAL_LEN);
    expected = held;
  }
  for (int tries = 0; tries < 100000; tries++) {
    int32_t has = 0;
    encode(counter + 1, next);
    rc = rural_grove_cas(engine, KEY, KEY_LEN, expected, next, &has, cur);
    if (rc == RURAL_GROVE_OK) return;
    if (rc != RURAL_GROVE_CAS_MISMATCH) {
      report(t, round, "cas", rc);
      return;
    }
    if (has) {
      if (decode(cur, &counter) != 0) {
        report(t, round, "cas_garbled", 0);
        return;
      }
      memcpy(held, cur, VAL_LEN);
      expected = held;
    } else {
      counter = 0;
      expected = NULL;
    }
  }
  report(t, round, "cas_starved", 0);
}

static void *worker(void *arg) {
  int t = (int)(intptr_t)arg;
  uint8_t tree[34];
  int32_t rc = rural_grove_map_empty(engine, tree);
  if (rc != RURAL_GROVE_OK) {
    report(t, -1, "map_empty", rc);
    return NULL;
  }
  char node[16];
  int node_len = snprintf(node, sizeof(node), "t%d", t);
  for (int round = 0; round < ROUNDS; round++) {
    uint8_t blob[256];
    uint8_t *hash = blob_hashes[t][round];
    size_t blen = blob_for(t, round, blob);
    rc = rural_grove_arena_put(engine, blob, blen, hash);
    if (rc != RURAL_GROVE_OK) {
      report(t, round, "arena_put", rc);
      continue;
    }
    rural_grove_buf buf = {0};
    rc = rural_grove_arena_get(engine, hash, 1, 0, 0, &buf);
    if (rc != RURAL_GROVE_OK) {
      report(t, round, "arena_get", rc);
    } else {
      if (buf.len != blen || memcmp(buf.ptr, blob, blen) != 0) report(t, round, "arena_get_bytes", 0);
      rural_grove_buf_free(buf);
    }

    uint64_t fork = 0;
    rc = rural_grove_map_fork(engine, tree, &fork);
    if (rc != RURAL_GROVE_OK) {
      report(t, round, "map_fork", rc);
      continue;
    }
    char path[32];
    int plen = path_for(t, round, path, sizeof(path));
    uint8_t leaf[48], got[48];
    leaf_for(hash, blen, leaf);
    rc = rural_grove_map_set(engine, fork, (const uint8_t *)path, (size_t)plen, leaf);
    if (rc != RURAL_GROVE_OK) {
      report(t, round, "map_set", rc);
      rural_grove_map_drop(engine, fork);
      continue;
    }
    uint8_t sealed[34];
    rc = rural_grove_map_seal(engine, fork, sealed);
    if (rc != RURAL_GROVE_OK) {
      report(t, round, "map_seal", rc);
      rural_grove_map_drop(engine, fork);
      continue;
    }
    memcpy(tree, sealed, 34);
    int32_t found = 0;
    rc = rural_grove_map_get_sealed(engine, tree, (const uint8_t *)path, (size_t)plen, &found, got);
    if (rc != RURAL_GROVE_OK) {
      report(t, round, "map_get_sealed", rc);
    } else if (!found || memcmp(got, leaf, 48) != 0) {
      report(t, round, "map_get_sealed_leaf", 0);
    }

    char body[64];
    int bl = snprintf(body, sizeof(body), "{\"r\":%d,\"t\":%d}", round, t);
    rc = rural_grove_log_append(engine, (const uint8_t *)node, (size_t)node_len, (const uint8_t *)KIND, strlen(KIND),
                                (const uint8_t *)AT, strlen(AT), (const uint8_t *)body, (size_t)bl, &buf);
    if (rc != RURAL_GROVE_OK) {
      report(t, round, "log_append", rc);
    } else {
      rural_grove_buf_free(buf);
    }

    cas_increment(t, round);
  }
  memcpy(final_tree[t], tree, 34);
  return NULL;
}

static int check_heads_and_counter(const char *phase) {
  int bad = 0;
  for (int t = 0; t < THREADS; t++) {
    char node[16];
    int node_len = snprintf(node, sizeof(node), "t%d", t);
    uint64_t head = 0;
    int32_t rc = rural_grove_log_head(engine, (const uint8_t *)node, (size_t)node_len, &head);
    if (rc != RURAL_GROVE_OK || head != ROUNDS) {
      printf("%s: node %s rc=%d head=%llu want=%d\n", phase, node, (int)rc, (unsigned long long)head, ROUNDS);
      bad++;
    }
  }
  int32_t found = 0;
  uint8_t cur[VAL_LEN];
  uint64_t counter = 0;
  int32_t rc = rural_grove_get_key(engine, KEY, KEY_LEN, &found, cur);
  if (rc != RURAL_GROVE_OK || !found || decode(cur, &counter) != 0 || counter != THREADS * ROUNDS) {
    printf("%s: key c rc=%d found=%d counter=%llu want=%d\n", phase, (int)rc, (int)found,
           (unsigned long long)counter, THREADS * ROUNDS);
    bad++;
  }
  return bad;
}

static int check_trees(void) {
  int bad = 0;
  for (int t = 0; t < THREADS; t++) {
    uint64_t len = 0;
    int32_t rc = rural_grove_map_len(engine, final_tree[t], &len);
    if (rc != RURAL_GROVE_OK || len != ROUNDS) {
      printf("tree t%d rc=%d len=%llu want=%d\n", t, (int)rc, (unsigned long long)len, ROUNDS);
      bad++;
      continue;
    }
    for (int round = 0; round < ROUNDS; round++) {
      char path[32];
      int plen = path_for(t, round, path, sizeof(path));
      uint8_t blob[256], want[48], got[48];
      size_t blen = blob_for(t, round, blob);
      leaf_for(blob_hashes[t][round], blen, want);
      int32_t found = 0;
      rc = rural_grove_map_get_sealed(engine, final_tree[t], (const uint8_t *)path, (size_t)plen, &found, got);
      if (rc != RURAL_GROVE_OK || !found || memcmp(got, want, 48) != 0) {
        printf("tree t%d path %s rc=%d found=%d\n", t, path, (int)rc, (int)found);
        bad++;
        continue;
      }
      rural_grove_buf buf = {0};
      rc = rural_grove_arena_get(engine, got + 1, 1, 0, 0, &buf);
      if (rc != RURAL_GROVE_OK) {
        printf("tree t%d path %s arena_get rc=%d\n", t, path, (int)rc);
        bad++;
        continue;
      }
      if (buf.len != blen || !buf.ptr || memcmp(buf.ptr, blob, blen) != 0) {
        printf("tree t%d path %s blob mismatch\n", t, path);
        bad++;
      }
      rural_grove_buf_free(buf);
    }
  }
  return bad;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: threads <dir>\n");
    return 2;
  }
  const char *dir = argv[1];
  int32_t rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &engine);
  if (rc != RURAL_GROVE_OK) {
    printf("grove_threads: FAIL open rc=%d\n", (int)rc);
    return 1;
  }
  pthread_t th[THREADS];
  for (int t = 0; t < THREADS; t++) {
    if (pthread_create(&th[t], NULL, worker, (void *)(intptr_t)t) != 0) {
      printf("grove_threads: FAIL pthread_create\n");
      return 1;
    }
  }
  for (int t = 0; t < THREADS; t++) pthread_join(th[t], NULL);

  int err = atomic_load(&errors);
  if (err != 0) {
    printf("grove_threads: FAIL errors=%d\n", err);
    return 1;
  }
  int bad = check_heads_and_counter("live") + check_trees();
  rural_grove_close(engine);
  engine = NULL;
  if (bad != 0) {
    printf("grove_threads: FAIL live checks=%d\n", bad);
    return 1;
  }

  rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &engine);
  if (rc != RURAL_GROVE_OK) {
    printf("grove_threads: FAIL reopen rc=%d\n", (int)rc);
    return 1;
  }
  bad = check_heads_and_counter("reopen") + check_trees();
  rural_grove_close(engine);
  if (bad != 0) {
    printf("grove_threads: FAIL reopen checks=%d\n", bad);
    return 1;
  }
  printf("threads: ok threads=%d rounds=%d counter=%d\n", THREADS, ROUNDS, THREADS * ROUNDS);
  return 0;
}
