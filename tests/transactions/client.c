/* Exercise the opt-in transaction ABI using only the public C header. */
#define RURAL_ENABLE_TRANSACTIONS 1
#include "rural.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum {
  ID_BYTES = 16,
  COMMIT_CLIENT_OFFSET = 56,
  RTO_FIXED_BYTES = 154,
  RTO_GENERATION_OFFSET = 108,
  RTO_SPAN_COUNT_OFFSET = 116,
  RTO_SPAN_OFFSET = 120,
  REQUEST_LIMIT = 1024 * 1024,
  ANY_REFUSAL = -1
};

typedef struct {
  uint8_t bytes[1024];
  size_t len;
} request;

static const uint8_t key[] = "head";
static const uint8_t stream[] = "c";

static void put(request *r, const void *value, size_t len) {
  if (len > sizeof r->bytes - r->len) abort();
  memcpy(r->bytes + r->len, value, len);
  r->len += len;
}

static void put_uint(request *r, uint64_t value, size_t len) {
  uint8_t bytes[8];
  for (size_t i = 0; i < len; ++i) bytes[i] = (uint8_t)(value >> (8 * i));
  put(r, bytes, len);
}

static uint64_t read_uint(const uint8_t *bytes, size_t len) {
  uint64_t value = 0;
  for (size_t i = 0; i < len; ++i) value |= (uint64_t)bytes[i] << (8 * i);
  return value;
}

static void put_string(request *r, const uint8_t *value, size_t len) {
  put_uint(r, len, 4);
  put(r, value, len);
}

static void put_scope(request *r, const rural_tx_config *cfg) {
  put(r, cfg->store, sizeof cfg->store);
  put(r, cfg->tenant, sizeof cfg->tenant);
  put(r, cfg->domain, sizeof cfg->domain);
}

static void put_fact(request *r, uint64_t sequence, const uint8_t hash[RURAL_HASH_LEN]) {
  put_string(r, stream, sizeof stream - 1);
  put_uint(r, sequence, 8);
  put_uint(r, 1, 2); /* kind */
  put_uint(r, 1, 2); /* schema */
  put(r, hash, RURAL_HASH_LEN);
}

static request make_commit(const rural_tx_config *cfg, const rural_tx_seed *seed,
                           const uint8_t hash[RURAL_HASH_LEN]) {
  request r = {0};
  uint8_t reservation[ID_BYTES];
  memset(reservation, 0x4a, sizeof reservation);

  put(&r, "RTX1", 4);
  put_uint(&r, 1, 2); /* version */
  put_uint(&r, 0x0101, 2); /* Commit */
  put_scope(&r, cfg);
  put(&r, cfg->client, sizeof cfg->client);
  put_uint(&r, 1, 8); /* serial */
  put_uint(&r, cfg->epoch, 8);

  put_uint(&r, 1, 4); /* compares */
  put_string(&r, key, sizeof key - 1);
  put_uint(&r, 0, 8); /* never-bound generation */
  put_uint(&r, 0, 1); /* absent previous address */

  put_uint(&r, 1, 4); /* writes */
  put_string(&r, key, sizeof key - 1);
  put_uint(&r, 1, 1); /* present new address */
  put(&r, hash, RURAL_HASH_LEN);

  put_uint(&r, 2, 4); /* facts */
  put_fact(&r, 1, hash);
  put_fact(&r, 2, hash);
  put_uint(&r, 0, 4); /* pins */

  put_uint(&r, 1, 4); /* allocations */
  put(&r, seed->account, sizeof seed->account);
  put(&r, seed->unit, sizeof seed->unit);
  put_uint(&r, 0, 1); /* no location */
  put(&r, reservation, sizeof reservation);
  put_uint(&r, 1, 1); /* present parent reservation */
  put(&r, seed->id, sizeof seed->id);
  put_uint(&r, 1, 8); /* initial grant generation */
  put_uint(&r, 1, 1); /* reserve */
  put_uint(&r, 7, 8); /* quantity */
  put(&r, hash, RURAL_HASH_LEN); /* durable reply address */
  return r;
}

static int check_outcome(rural_buf outcome, const rural_tx_config *cfg,
                         const uint8_t hash[RURAL_HASH_LEN]) {
  request identity = {0};
  put(&identity, "RTO1", 4);
  put_scope(&identity, cfg);
  put(&identity, cfg->client, sizeof cfg->client);
  put_uint(&identity, 1, 8); /* serial */

  const size_t span_len = 4 + sizeof stream - 1 + 8 + 8;
  if (outcome.ptr == NULL || outcome.len != RTO_FIXED_BYTES + span_len ||
      memcmp(outcome.ptr, identity.bytes, identity.len) != 0 ||
      read_uint(outcome.ptr + RTO_GENERATION_OFFSET, 8) == 0 ||
      read_uint(outcome.ptr + RTO_SPAN_COUNT_OFFSET, 4) != 1)
    return 0;

  const uint8_t *span = outcome.ptr + RTO_SPAN_OFFSET;
  return read_uint(span, 4) == sizeof stream - 1 &&
         memcmp(span + 4, stream, sizeof stream - 1) == 0 &&
         read_uint(span + 4 + sizeof stream - 1, 8) == 1 &&
         read_uint(span + 4 + sizeof stream - 1 + 8, 8) == 2 &&
         memcmp(span + span_len, hash, RURAL_HASH_LEN) == 0;
}

static int check_refusal(rural_tx *tx, const uint8_t *bytes, size_t len,
                         int32_t expected, const char *label) {
  uint8_t sentinel = 0;
  rural_buf out = { .ptr = &sentinel, .len = 1 };
  const int32_t rc = rural_tx_dispatch(tx, bytes, len, &out);
  if ((expected == ANY_REFUSAL ? rc != RURAL_OK : rc == expected) &&
      out.ptr == NULL && out.len == 0)
    return 1;
  fprintf(stderr, "transactions/client: %s rc=%d, expected=%d, cleared=%s\n",
          label, (int)rc, (int)expected,
          out.ptr == NULL && out.len == 0 ? "yes" : "no");
  if (rc == RURAL_OK && out.ptr != NULL && out.ptr != &sentinel) rural_buf_free(out);
  return 0;
}

#define CHECK(condition, label) do { \
  if (!(condition)) { \
    fprintf(stderr, "transactions/client: %s (line %d, rc=%d)\n", label, __LINE__, (int)rc); \
    goto cleanup; \
  } \
} while (0)

#ifdef RURAL_TX_SOCKET_TEST
/* The Zig host runs each phase against a newly reopened domain. At the first
 * publication it shuts down the connection after the slot directory sync. */
int rural_test_socket(const uint8_t *dir, size_t len, const uint8_t *runtime,
                      size_t runtime_len, unsigned phase) {
  rural_tx_config cfg = { .epoch = 1 };
  memset(cfg.store, 0x11, sizeof cfg.store);
  memset(cfg.tenant, 0x22, sizeof cfg.tenant);
  memset(cfg.domain, 0x33, sizeof cfg.domain);
  memset(cfg.client, 0x55, sizeof cfg.client);
  rural_tx_seed seed = { .maximum = 100 };
  memset(seed.account, 0x61, sizeof seed.account);
  memset(seed.unit, 0x62, sizeof seed.unit);
  memset(seed.id, 0x63, sizeof seed.id);

  rural_tx_peer peer = { .epoch = phase == 3 ? 2 : 1,
                         .minimum_generation = phase == 2 ? 2 : !!phase };
  memcpy(peer.store, cfg.store, sizeof peer.store);
  memcpy(peer.tenant, cfg.tenant, sizeof peer.tenant);
  memcpy(peer.domain, cfg.domain, sizeof peer.domain);
  memcpy(peer.client, cfg.client, sizeof peer.client);
  rural_tx *tx = NULL;
  int exit_code = 1;
  int32_t rc = 0;
  rural_buf out = {0}, replay = {0};
  uint8_t hash[RURAL_HASH_LEN], same[RURAL_HASH_LEN] = {0};
  const uint8_t value[] = "socket debit";
  rc = rural_tx_connect(dir, len, NULL, 1, &peer, 0, &tx);
  CHECK(rc == 3 && !tx, "invalid runtime");
  rc = rural_tx_connect(dir, len, runtime, runtime_len, &peer,
                        phase ? RURAL_TX_RESUME : 0, &tx);
  if (phase == 2 || phase == 3) {
    CHECK(rc == (phase == 2 ? RURAL_TX_STALE_GENERATION : RURAL_TX_STALE_EPOCH)
          && !tx, "stale peer");
    exit_code = 0;
    goto cleanup;
  }
  CHECK(rc == RURAL_OK && tx, "connect");
  memset(hash, 0x7f, sizeof hash);
  rc = rural_tx_stage(tx, value, REQUEST_LIMIT, hash);
  CHECK(rc == RURAL_CAPACITY && !memcmp(hash, same, sizeof hash), "stage limit");
  rc = rural_tx_stage(tx, value, sizeof value, hash);
  if (phase == 4) {
    CHECK(rc == RURAL_TX_ACCESS_DENIED && !memcmp(hash, same, sizeof hash), "server policy");
    exit_code = 0;
    goto cleanup;
  }
  CHECK(rc == RURAL_OK, "socket stage");
  request commit = make_commit(&cfg, &seed, hash);
  rc = rural_tx_dispatch(tx, commit.bytes, commit.len, &out);
  if (!phase) {
    CHECK(rc == RURAL_OUTCOME_UNKNOWN && !out.ptr && !out.len, "lost reply");
    CHECK(check_refusal(tx, commit.bytes, commit.len, RURAL_OUTCOME_UNKNOWN, "fenced"), "unknown");
  } else {
    CHECK(rc == RURAL_OK && check_outcome(out, &cfg, hash), "socket retry");
    CHECK(read_uint(out.ptr + RTO_GENERATION_OFFSET, 8) == 1, "same generation");
    request resolve = {0};
    put(&resolve, "RTX1", 4);
    put_uint(&resolve, 1, 2);
    put_uint(&resolve, 0x0102, 2);
    put_scope(&resolve, &cfg);
    put(&resolve, cfg.client, sizeof cfg.client);
    put_uint(&resolve, 1, 8);
    put(&resolve, out.ptr + RTO_GENERATION_OFFSET - 32, 32);
    rc = rural_tx_dispatch(tx, resolve.bytes, resolve.len, &replay);
    CHECK(rc == RURAL_OK && out.len == replay.len &&
          !memcmp(out.ptr, replay.ptr, out.len), "exact resolution");
    resolve.bytes[resolve.len - 1] ^= 1;
    CHECK(check_refusal(tx, resolve.bytes, resolve.len, RURAL_TX_CONFLICT, "digest conflict"), "resolve conflict");
    rural_tx_stop(tx);
    CHECK(check_refusal(tx, commit.bytes, commit.len, RURAL_TX_CLOSED, "stopped"), "closed");
  }
  exit_code = 0;
cleanup:
  if (out.ptr) rural_buf_free(out);
  if (replay.ptr) rural_buf_free(replay);
  rural_tx_close(tx);
  return exit_code;
}
#else
int main(int argc, char **argv) {
  char automatic[4096];
  const char *path = NULL;
  if (argc == 1) {
    if (getcwd(automatic, sizeof automatic - sizeof "/domain" + 1) == NULL) {
      perror("transactions/client: getcwd");
      return 2;
    }
    strcat(automatic, strcmp(automatic, "/") == 0 ? "domain" : "/domain");
    path = automatic;
  } else if (argc == 2 && argv[1][0] == '/') {
    path = argv[1];
  } else {
    fprintf(stderr, "usage: transactions/client [fresh-absolute-store-path]\n");
    return 2;
  }
  const uint8_t *dir = (const uint8_t *)path;
  const size_t path_len = strlen(path);

  int exit_code = 1;
  int32_t rc = 0;
  rural_tx *tx = NULL;
  rural_engine *legacy = NULL;
  rural_buf saved = {0};
  rural_buf replayed = {0};

  rural_tx_config cfg = {
    .epoch = 1,
    .max_replies = 16,
    .rights = RURAL_TX_READ | RURAL_TX_WRITE | RURAL_TX_MAINTAIN,
  };
  memset(cfg.store, 0x11, sizeof cfg.store);
  memset(cfg.tenant, 0x22, sizeof cfg.tenant);
  memset(cfg.domain, 0x33, sizeof cfg.domain);
  memset(cfg.authority, 0x44, sizeof cfg.authority);
  memset(cfg.client, 0x55, sizeof cfg.client);

  rural_tx_seed seed = { .maximum = 100 };
  memset(seed.account, 0x61, sizeof seed.account);
  memset(seed.unit, 0x62, sizeof seed.unit);
  memset(seed.id, 0x63, sizeof seed.id);

  CHECK(RURAL_TX_VERSION == 1 && rural_tx_version() == RURAL_TX_VERSION, "transaction discovery");

  union {
    rural_tx_config input;
    rural_tx *output;
  } open_overlap = { .input = cfg };
  rc = rural_tx_open_window(dir, path_len, &open_overlap.input, &seed, 1, RURAL_TX_CREATE, 1, &open_overlap.output);
  CHECK(rc == RURAL_OK, "create with overlapping config and output handle");
  tx = open_overlap.output;
  CHECK(tx != NULL, "create returned a handle");

  const uint8_t payload[] = "durable transaction evidence";
  uint8_t hash[RURAL_HASH_LEN];
  rc = rural_tx_stage(tx, payload, sizeof payload - 1, hash);
  CHECK(rc == RURAL_OK && hash[0] == 0x1e && hash[1] == 0x20, "stage BLAKE3 evidence");
  uint8_t stage_overlap[RURAL_HASH_LEN];
  memcpy(stage_overlap, payload, sizeof payload - 1);
  rc = rural_tx_stage(tx, stage_overlap, sizeof payload - 1, stage_overlap);
  CHECK(rc == RURAL_OK && memcmp(stage_overlap, hash, sizeof hash) == 0, "stage with overlapping payload and hash");

  request commit = make_commit(&cfg, &seed, hash);
  union {
    uint8_t input[sizeof commit.bytes];
    rural_buf output;
  } dispatch_overlap;
  memcpy(dispatch_overlap.input, commit.bytes, commit.len);
  rc = rural_tx_dispatch(tx, dispatch_overlap.input, commit.len, &dispatch_overlap.output);
  CHECK(rc == RURAL_OK, "commit with overlapping request and response");
  saved = dispatch_overlap.output;
  CHECK(check_outcome(saved, &cfg, hash), "commit returned canonical outcome bytes");

  rural_tx_stop(tx);
  CHECK(check_refusal(tx, commit.bytes, commit.len, RURAL_TX_CLOSED, "stopped dispatch"), "closed refusal");
  memset(stage_overlap, 0xff, sizeof stage_overlap);
  rc = rural_tx_stage(tx, payload, sizeof payload - 1, stage_overlap);
  const uint8_t zero_hash[RURAL_HASH_LEN] = {0};
  CHECK(rc == RURAL_TX_CLOSED && memcmp(stage_overlap, zero_hash, sizeof zero_hash) == 0,
        "stopped stage clears hash output");
  rural_tx_close(tx);
  tx = NULL;

  const uint8_t node[] = "legacy";
  rc = rural_open_v1(dir, path_len, node, sizeof node - 1, &legacy);
  CHECK(rc != RURAL_OK && legacy == NULL, "legacy writer refused transaction directory");

  rural_tx_config wrong_cfg = cfg;
  wrong_cfg.authority[0] ^= 1;
  max_align_t unopened;
  rural_tx *rejected = (rural_tx *)(void *)&unopened;
  rc = rural_tx_open(dir, path_len, &wrong_cfg, NULL, 0, 0, &rejected);
  if (rc == RURAL_OK) tx = rejected;
  CHECK(rc == RURAL_TX_ACCESS_DENIED && rejected == NULL, "wrong authority clears handle");

  rc = rural_tx_open_window(dir, path_len, &cfg, NULL, 0, 0, 0, &tx);
  CHECK(rc == RURAL_WRONG_NODE && tx == NULL, "cannot disable the stored read window");
  rc = rural_tx_open(dir, path_len, &cfg, NULL, 0, 0, &tx);
  CHECK(rc == RURAL_OK && tx != NULL, "reopen without seeds");
  request expired = {0};
  put(&expired, "RTX1", 4);
  put_uint(&expired, 1, 2);
  put_uint(&expired, 0x0105, 2);
  put_scope(&expired, &cfg);
  put_uint(&expired, 0, 8); /* genesis, below the public floor */
  put_uint(&expired, 1, 1);
  put_uint(&expired, 1, 4);
  put_string(&expired, key, sizeof key - 1);
  put_uint(&expired, 0, 1);
  put_uint(&expired, 512, 4);
  CHECK(check_refusal(tx, expired.bytes, expired.len, RURAL_TX_GENERATION_EXPIRED,
                      "expired snapshot"), "ordinary open enforces stored window");
  rc = rural_tx_dispatch(tx, commit.bytes, commit.len, &replayed);
  CHECK(rc == RURAL_OK && replayed.ptr != NULL && replayed.len == saved.len &&
        memcmp(replayed.ptr, saved.ptr, saved.len) == 0, "replay outcome byte-for-byte after reopen");

  CHECK(check_refusal(tx, commit.bytes, commit.len - 1, ANY_REFUSAL, "truncated request"), "truncated refusal");
  commit.bytes[COMMIT_CLIENT_OFFSET] ^= 1;
  CHECK(check_refusal(tx, commit.bytes, commit.len, RURAL_TX_ACCESS_DENIED, "wrong client"), "client refusal");
  commit.bytes[COMMIT_CLIENT_OFFSET] ^= 1;
  commit.bytes[commit.len - 1] ^= 1;
  CHECK(check_refusal(tx, commit.bytes, commit.len, RURAL_TX_CONFLICT, "serial reuse with changed reply"), "serial conflict");

  static uint8_t oversized[REQUEST_LIMIT + 1];
  memcpy(oversized, commit.bytes, commit.len);
  CHECK(check_refusal(tx, oversized, sizeof oversized, ANY_REFUSAL, "oversized request"), "oversize refusal");

  puts("transactions/client: PASS create, commit, stop, reopen, replay and refusals");
  exit_code = 0;

cleanup:
  if (replayed.ptr != NULL) rural_buf_free(replayed);
  if (saved.ptr != NULL) rural_buf_free(saved);
  if (legacy != NULL) rural_close(legacy);
  if (tx != NULL) rural_tx_close(tx);
  return exit_code;
}
#endif
