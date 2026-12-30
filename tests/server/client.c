/* Exercise the public ABI from C while an external RUR1 server owns DIR. */
#define _XOPEN_SOURCE 700
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif

#define RURAL_ENABLE_STORE_CLIENT 1
#include "rural_store_client.h"

#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>


#define BYTE_PTR(value) ((const uint8_t *)(value))
#define LITERAL(value) BYTE_PTR(value), (sizeof(value) - 1)
#define CHECK(engine, call, wanted) checked((engine), (call), (wanted), #call)
#define REQUIRE(condition) do { \
    if (!(condition)) fail("line " STRINGIFY(__LINE__) ": " #condition); \
} while (0)
#define STRINGIFY_INNER(number) #number
#define STRINGIFY(number) STRINGIFY_INNER(number)

#ifdef __APPLE__
/* The native writer rejects symlinks in path components, including /tmp. */
static char snapshot_dir[] = "/private/tmp/rur-c-client-XXXXXX";
#else
static char snapshot_dir[] = "/tmp/rur-c-client-XXXXXX";
#endif
static int snapshot_created;

static void fail(const char *message) {
  fprintf(stderr, "%s\n", message);
  exit(EXIT_FAILURE);
}

static void checked(rural_engine *engine, int32_t result, int32_t expected,
                    const char *expression) {
  if (result == expected) return;
  uint8_t text[513] = {0};
  if (engine != NULL) (void)rural_last_error(engine, text, sizeof(text) - 1);
  fprintf(stderr, "%s returned %d, wanted %d: %s\n", expression, (int)result,
          (int)expected, (const char *)text);
  exit(EXIT_FAILURE);
}

static void reason(rural_engine *engine, const char *wanted) {
  uint8_t text[512];
  const size_t size = strlen(wanted);
  REQUIRE(size <= sizeof(text));
  REQUIRE(rural_last_error(engine, NULL, 0) == size);
  REQUIRE(rural_last_error(engine, text, sizeof(text)) == size);
  REQUIRE(memcmp(text, wanted, size) == 0);
}

static void free_buf(rural_buf *buffer) {
  rural_buf_free(*buffer);
  *buffer = (rural_buf){0};
}

static void expect_buf(rural_buf buffer, const void *bytes, size_t size) {
  REQUIRE(buffer.len == size);
  if (size != 0) {
    REQUIRE(buffer.ptr != NULL);
    REQUIRE(memcmp(buffer.ptr, bytes, size) == 0);
  }
}

static int zeroed(const uint8_t *bytes, size_t len) {
  for (size_t i = 0; i < len; ++i) if (bytes[i] != 0) return 0;
  return 1;
}

static void put_le(uint8_t *bytes, uint64_t value, size_t len) {
  for (size_t i = 0; i < len; ++i) bytes[i] = (uint8_t)(value >> (8 * i));
}

static uint64_t get_le(const uint8_t *bytes, size_t len) {
  uint64_t value = 0;
  for (size_t i = 0; i < len; ++i) value |= (uint64_t)bytes[i] << (8 * i);
  return value;
}

static void id_bytes(uint8_t id[16]) {
  FILE *random = fopen("/dev/urandom", "rb");
  REQUIRE(random != NULL);
  REQUIRE(fread(id, 1, 16, random) == 16);
  REQUIRE(fclose(random) == 0);
}

static void stream_and_alias(rural_engine *engine, uint8_t blob[RURAL_HASH_LEN],
                             uint8_t alternate[RURAL_HASH_LEN]) {
  static const uint8_t data[] = "store client stream";
  rural_put *stream = NULL;
  CHECK(engine, rural_arena_put_begin(engine, &stream), RURAL_OK);
  REQUIRE(stream != NULL);
  CHECK(engine, rural_arena_put_chunk(stream, data, 5), RURAL_OK);
  CHECK(engine, rural_arena_put_chunk(stream, NULL, 0), RURAL_OK);
  CHECK(engine, rural_arena_put_chunk(stream, data + 5, sizeof(data) - 1 - 5), RURAL_OK);
  CHECK(engine, rural_arena_put_finish(stream, blob), RURAL_OK);
  REQUIRE(blob[0] == 0x1e && blob[1] == 0x20);

  uint8_t aliased[RURAL_HASH_LEN] = {0};
  memcpy(aliased, data, sizeof(data) - 1);
  CHECK(engine, rural_arena_put(engine, aliased, sizeof(data) - 1, aliased), RURAL_OK);
  REQUIRE(memcmp(aliased, blob, sizeof(aliased)) == 0);
  CHECK(engine, rural_arena_put(engine, LITERAL("alternate content"), alternate), RURAL_OK);
  REQUIRE(memcmp(blob, alternate, RURAL_HASH_LEN) != 0);

  int32_t present = -1;
  CHECK(engine, rural_arena_has(engine, blob, &present), RURAL_OK);
  REQUIRE(present == 1);
  rural_buf bytes = {0};
  CHECK(engine, rural_arena_get(engine, blob, 0, 6, 12, &bytes), RURAL_OK);
  expect_buf(bytes, "client", 6);
  free_buf(&bytes);
  CHECK(engine, rural_arena_get(engine, blob, 1, UINT64_MAX, 0, &bytes), RURAL_OK);
  expect_buf(bytes, data, sizeof(data) - 1);
  free_buf(&bytes);

  CHECK(engine, rural_arena_put_begin(engine, &stream), RURAL_OK);
  CHECK(engine, rural_arena_put_chunk(stream, LITERAL("discarded")), RURAL_OK);
  rural_arena_put_abort(stream);
  rural_arena_put_abort(NULL);
  CHECK(engine, rural_arena_put_begin(engine, &stream), RURAL_OK);
  /* The size check must happen before the client tries to copy these bytes. */
  CHECK(engine, rural_arena_put_chunk(stream, data, SIZE_MAX), RURAL_CAPACITY);
  CHECK(engine, rural_arena_put_chunk(stream, data, 1), RURAL_CAPACITY);
  uint8_t dead[RURAL_HASH_LEN], zeros[RURAL_HASH_LEN] = {0};
  memset(dead, 0xff, sizeof(dead));
  CHECK(engine, rural_arena_put_finish(stream, dead), RURAL_CAPACITY);
  REQUIRE(memcmp(dead, zeros, sizeof(dead)) == 0);
}

static void maps(rural_engine *engine, rural_engine *other,
                 const uint8_t blob[RURAL_HASH_LEN]) {
  uint8_t leaf[RURAL_LEAF_LEN] = {0};
  memcpy(leaf + 1, blob, RURAL_HASH_LEN);
  put_le(leaf + 35, 0100644, 4);
  put_le(leaf + 40, sizeof("store client stream") - 1, 8);
  uint8_t tree[RURAL_HASH_LEN];
  CHECK(engine, rural_map_empty(engine, tree), RURAL_OK);
  uint64_t fork = 0;
  CHECK(engine, rural_map_fork(engine, tree, &fork), RURAL_OK);
  REQUIRE(fork != 0);
  CHECK(other, rural_map_drop(other, fork), RURAL_UNKNOWN_FORK);
  reason(other, "UnknownFork");

  CHECK(engine, rural_map_set(engine, fork, LITERAL("file"), leaf), RURAL_OK);
  int32_t found = -1;
  uint8_t got[RURAL_LEAF_LEN];
  CHECK(engine, rural_map_get(engine, fork, LITERAL("file"), &found, got), RURAL_OK);
  REQUIRE(found == 1 && memcmp(got, leaf, sizeof(got)) == 0);
  CHECK(engine, rural_map_get(engine, fork, LITERAL("missing"), &found, got), RURAL_OK);
  REQUIRE(found == 0 && zeroed(got, sizeof(got)));

  uint8_t listing[1 + 4 + 4 + RURAL_LEAF_LEN] = {0};
  put_le(listing + 1, 4, 4);
  memcpy(listing + 5, "file", 4);
  memcpy(listing + 9, leaf, sizeof(leaf));
  rural_buf entries = {0};
  CHECK(engine, rural_map_list(engine, fork, NULL, 0, &entries), RURAL_OK);
  expect_buf(entries, listing + 1, sizeof(listing) - 1);
  free_buf(&entries);
  CHECK(engine, rural_map_list_entries(engine, fork, NULL, 0, &entries), RURAL_OK);
  expect_buf(entries, listing, sizeof(listing));
  free_buf(&entries);

  CHECK(engine, rural_map_seal(engine, fork, tree), RURAL_OK);
  CHECK(engine, rural_map_drop(engine, fork), RURAL_UNKNOWN_FORK);
  CHECK(other, rural_map_get_sealed(other, tree, LITERAL("file"), &found, got), RURAL_OK);
  REQUIRE(found == 1 && memcmp(got, leaf, sizeof(got)) == 0);
  uint64_t count = 0;
  CHECK(engine, rural_map_len(engine, tree, &count), RURAL_OK);
  REQUIRE(count == 1);
}

static void cas_keys(rural_engine *engine, const char *first, const char *second,
                     const uint8_t blob[RURAL_HASH_LEN],
                     const uint8_t alternate[RURAL_HASH_LEN]) {
  const uint8_t *a = BYTE_PTR(first);
  const uint8_t *b = BYTE_PTR(second);
  const size_t a_len = strlen(first), b_len = strlen(second);
  uint8_t current[RURAL_HASH_LEN];
  int32_t found = -1;
  memset(current, 0xff, sizeof(current));
  CHECK(engine, rural_cas(engine, a, a_len, NULL, blob, &found, current), RURAL_OK);
  REQUIRE(found == 0 && zeroed(current, sizeof(current)));

  /* new_value and out_current share storage on this mismatch. */
  memcpy(current, alternate, sizeof(current));
  CHECK(engine, rural_cas(engine, a, a_len, NULL, current, &found, current), RURAL_CAS_MISMATCH);
  reason(engine, "CasMismatch");
  REQUIRE(found == 1 && memcmp(current, blob, sizeof(current)) == 0);
  /* expected and out_current share storage on the winning compare. */
  CHECK(engine, rural_cas(engine, a, a_len, current, alternate, &found, current), RURAL_OK);
  REQUIRE(found == 0 && zeroed(current, sizeof(current)));

  rural_cas_op ops[2] = {
      {.key = a, .key_len = a_len, .has_expected = 1, .has_new = 1},
      {.key = b, .key_len = b_len, .has_new = 1},
  };
  memcpy(ops[0].expected, alternate, RURAL_HASH_LEN);
  memcpy(ops[0].new_value, blob, RURAL_HASH_LEN);
  memcpy(ops[1].new_value, alternate, RURAL_HASH_LEN);
  uint64_t mismatch = UINT64_MAX;
  CHECK(engine, rural_cas_all(engine, ops, 2, &mismatch, &found, current), RURAL_OK);
  REQUIRE(mismatch == 0 && found == 0 && zeroed(current, sizeof(current)));

  memcpy(ops[0].expected, blob, RURAL_HASH_LEN);
  memcpy(ops[0].new_value, alternate, RURAL_HASH_LEN);
  /* The second comparison fails, so the first swap must not land. */
  CHECK(engine, rural_cas_all(engine, ops, 2, &mismatch, &found, ops[0].expected), RURAL_CAS_MISMATCH);
  REQUIRE(mismatch == 1 && found == 1 && memcmp(ops[0].expected, alternate, RURAL_HASH_LEN) == 0);
  CHECK(engine, rural_get_key(engine, a, a_len, &found, current), RURAL_OK);
  REQUIRE(found == 1 && memcmp(current, blob, sizeof(current)) == 0);
  CHECK(engine, rural_get_key(engine, b, b_len, &found, current), RURAL_OK);
  REQUIRE(found == 1 && memcmp(current, alternate, sizeof(current)) == 0);
}

static void check_scan_row(rural_buf rows, const char *key, const uint8_t value[RURAL_HASH_LEN]) {
  const size_t length = strlen(key);
  REQUIRE(rows.ptr != NULL && rows.len == 8 + length + RURAL_HASH_LEN);
  REQUIRE(get_le(rows.ptr, 4) == length);
  REQUIRE(memcmp(rows.ptr + 4, key, length) == 0);
  REQUIRE(get_le(rows.ptr + 4 + length, 4) == RURAL_HASH_LEN);
  REQUIRE(memcmp(rows.ptr + 8 + length, value, RURAL_HASH_LEN) == 0);
}

static void scan(rural_engine *engine, rural_engine *other, const char *prefix,
                 const char *first, const char *second, const uint8_t blob[RURAL_HASH_LEN],
                 const uint8_t alternate[RURAL_HASH_LEN]) {
  uint64_t generation = 0;
  rural_buf rows = {0};
  int32_t more = -1;
  CHECK(engine, rural_scan(engine, 1, BYTE_PTR(prefix), strlen(prefix), 1,
                           &generation, &rows, &more), RURAL_OK);
  REQUIRE(generation != 0 && more == 1);
  check_scan_row(rows, first, blob);
  free_buf(&rows);

  uint64_t own = 0;
  CHECK(other, rural_scan(other, 1, BYTE_PTR(prefix), strlen(prefix), 1, &own, &rows, &more), RURAL_OK);
  REQUIRE(more == 1 && own != 0 && own != generation);
  free_buf(&rows);
  uint64_t wrong_generation = generation;
  CHECK(other, rural_scan(other, 1, BYTE_PTR(first), strlen(first), 1,
                          &wrong_generation, &rows, &more), RURAL_ADAPTER);
  reason(other, "ScanChanged");
  REQUIRE(wrong_generation == generation && rows.ptr == NULL && rows.len == 0 && more == 0);
  free_buf(&rows);
  CHECK(other, rural_scan(other, 1, BYTE_PTR(first), strlen(first), 1, &own, &rows, &more), RURAL_OK);
  check_scan_row(rows, second, alternate);
  free_buf(&rows);

  const uint64_t chosen = generation;
  CHECK(engine, rural_scan(engine, 1, BYTE_PTR(first), strlen(first), 1,
                           &generation, &rows, &more), RURAL_OK);
  REQUIRE(generation == chosen);
  check_scan_row(rows, second, alternate);
  free_buf(&rows);
}

static rural_buf log_rows(rural_engine *engine, uint64_t *first_seq) {
  static const uint8_t at[] = "2026-12-26T00:00:00Z";
  uint64_t head = 0;
  CHECK(engine, rural_log_head(engine, LITERAL("local"), &head), RURAL_OK);
  REQUIRE(head < UINT64_MAX - 2);
  *first_seq = head + 1;
  rural_buf first = {0}, second = {0}, readback = {0};
  CHECK(engine, rural_log_append(engine, LITERAL("local"), LITERAL("note"),
                                 LITERAL(at), LITERAL("{\"c\":1}"), &first), RURAL_OK);
  REQUIRE(first.ptr != NULL && first.len > 88 && get_le(first.ptr, 8) == *first_seq);
  uint64_t soft_seq = 0;
  CHECK(engine, rural_log_append_soft(engine, LITERAL("local"), LITERAL("note"),
                                      LITERAL(at), LITERAL("{\"c\":2}"), &second, &soft_seq), RURAL_OK);
  REQUIRE(soft_seq == *first_seq + 1 && second.ptr != NULL && second.len > 88);
  REQUIRE(get_le(second.ptr, 8) == soft_seq);
  REQUIRE(memcmp(first.ptr + 42, second.ptr + 8, RURAL_HASH_LEN) == 0);
  CHECK(engine, rural_log_wait(engine, LITERAL("local"), soft_seq), RURAL_OK);
  CHECK(engine, rural_log_wait(engine, LITERAL("local"), 0), RURAL_INVALID_PATH);
  reason(engine, "InvalidRecord");
  CHECK(engine, rural_log_durable(engine, LITERAL("local"), &head), RURAL_OK);
  REQUIRE(head == soft_seq);

  rural_buf rejected = {0};
  CHECK(engine, rural_log_append(engine, LITERAL("local"), LITERAL("note"),
                                 LITERAL(at), LITERAL("{\"b\":1,\"a\":2}"), &rejected), RURAL_INVALID_PATH);
  reason(engine, "InvalidRecord");
  REQUIRE(rejected.ptr == NULL && rejected.len == 0);
  free_buf(&rejected);
  CHECK(engine, rural_log_head(engine, LITERAL("local"), &head), RURAL_OK);
  REQUIRE(head == soft_seq);

  CHECK(engine, rural_checkpoint(engine), RURAL_OK);
  CHECK(engine, rural_barrier(engine), RURAL_OK);
  CHECK(engine, rural_log_read(engine, LITERAL("local"), *first_seq, 2, &readback), RURAL_OK);
  REQUIRE(readback.ptr != NULL && readback.len == first.len + second.len);
  REQUIRE(memcmp(readback.ptr, first.ptr, first.len) == 0);
  REQUIRE(memcmp(readback.ptr + first.len, second.ptr, second.len) == 0);
  free_buf(&first);
  free_buf(&second);
  return readback;
}

static void cross_check(rural_engine *reader, const char *key, const uint8_t blob[RURAL_HASH_LEN],
                        uint64_t first_seq, rural_buf expected) {
  int32_t found = -1;
  uint8_t value[RURAL_HASH_LEN];
  CHECK(reader, rural_get_key(reader, BYTE_PTR(key), strlen(key), &found, value), RURAL_OK);
  REQUIRE(found == 1 && memcmp(value, blob, sizeof(value)) == 0);
  rural_buf bytes = {0};
  CHECK(reader, rural_log_read(reader, LITERAL("local"), first_seq, 2, &bytes), RURAL_OK);
  expect_buf(bytes, expected.ptr, expected.len);
  free_buf(&bytes);
}

static int remove_item(const char *path, const struct stat *info, int type, struct FTW *where) {
  (void)info;
  (void)type;
  (void)where;
  return remove(path);
}

static void cleanup_snapshot(void) {
  if (snapshot_created) (void)nftw(snapshot_dir, remove_item, 16, FTW_DEPTH | FTW_PHYS);
}

static rural_buf snapshot(rural_engine *engine, const char *key, const uint8_t blob[RURAL_HASH_LEN],
                          uint64_t first_seq, rural_buf expected) {
  REQUIRE(atexit(cleanup_snapshot) == 0);
  REQUIRE(mkdtemp(snapshot_dir) != NULL);
  snapshot_created = 1;
  rural_buf manifest = {0};
  CHECK(engine, rural_snapshot(engine, BYTE_PTR(snapshot_dir), strlen(snapshot_dir), NULL, 0, 0,
                               &manifest), RURAL_OK);
  REQUIRE(manifest.ptr != NULL && manifest.len > 0);
  char path[sizeof(snapshot_dir) + sizeof("/SNAPSHOT")];
  int length = snprintf(path, sizeof(path), "%s/SNAPSHOT", snapshot_dir);
  REQUIRE(length > 0 && (size_t)length < sizeof(path));
  FILE *file = fopen(path, "rb");
  REQUIRE(file != NULL);
  for (size_t i = 0; i < manifest.len; ++i) REQUIRE(fgetc(file) == manifest.ptr[i]);
  REQUIRE(fgetc(file) == EOF && !ferror(file));
  REQUIRE(fclose(file) == 0);

  rural_engine *copied = NULL;
  CHECK(NULL, rural_open_v1(BYTE_PTR(snapshot_dir), strlen(snapshot_dir), LITERAL("local"), &copied), RURAL_OK);
  REQUIRE(copied != NULL);
  cross_check(copied, key, blob, first_seq, expected);
  rural_close(copied);
  return manifest;
}

int main(int argc, char **argv) {
  if (argc != 2) fail("usage: client DIR (an opt-in server must own DIR)");
  const uint8_t *dir = BYTE_PTR(argv[1]);
  const size_t dir_len = strlen(argv[1]);
  REQUIRE(rural_abi_version() == RURAL_ABI_VERSION_FULL);
  uint8_t client_id[16], other_id[16];
  id_bytes(client_id);
  id_bytes(other_id);
  rural_engine *engine = NULL, *other = NULL, *native = NULL;
  CHECK(NULL, rural_connect(dir, dir_len, client_id, UINT32_MAX, &engine), RURAL_INVALID_PATH);
  REQUIRE(engine == NULL);
  CHECK(NULL, rural_connect(dir, dir_len, client_id, 0, &engine), RURAL_OK);
  CHECK(NULL, rural_connect(dir, dir_len, other_id, 0, &other), RURAL_OK);
  REQUIRE(engine != NULL && other != NULL);
  CHECK(NULL, rural_open_v1(dir, dir_len, LITERAL("local"), &native), RURAL_ADAPTER);
  REQUIRE(native == NULL);

  int32_t fd = 99;
  CHECK(engine, rural_notify_fd(engine, &fd), RURAL_ADAPTER);
  REQUIRE(fd == -1);
  reason(engine, "NotOverSocket");
  uint64_t notified = UINT64_MAX;
  CHECK(engine, rural_notify_drain(engine, &notified), RURAL_ADAPTER);
  REQUIRE(notified == 0);
  reason(engine, "NotOverSocket");

  char prefix[sizeof("store-client/") + 2 * sizeof(client_id) + 1] = "store-client/";
  char *suffix = prefix + sizeof("store-client/") - 1;
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < sizeof(client_id); ++i) {
    suffix[2 * i] = hex[client_id[i] >> 4];
    suffix[2 * i + 1] = hex[client_id[i] & 15];
  }
  suffix[2 * sizeof(client_id)] = '/';
  char first[sizeof(prefix) + 1], second[sizeof(prefix) + 1];
  REQUIRE(snprintf(first, sizeof(first), "%sa", prefix) == (int)sizeof(first) - 1);
  REQUIRE(snprintf(second, sizeof(second), "%sb", prefix) == (int)sizeof(second) - 1);

  uint8_t blob[RURAL_HASH_LEN], alternate[RURAL_HASH_LEN];
  stream_and_alias(engine, blob, alternate);
  maps(engine, other, blob);
  cas_keys(engine, first, second, blob, alternate);
  scan(engine, other, prefix, first, second, blob, alternate);
  uint64_t first_seq = 0;
  rural_buf history = log_rows(engine, &first_seq);

  CHECK(NULL, rural_open_read(dir, dir_len, &native), RURAL_OK);
  REQUIRE(native != NULL);
  cross_check(native, first, blob, first_seq, history);
  rural_close(native);
  rural_buf manifest = snapshot(engine, first, blob, first_seq, history);
  rural_close(other);
  rural_close(engine);
  free_buf(&manifest);
  free_buf(&history);
  puts("RU-05 C client PASS (ordinary ABI, isolation, buffers and native parity)");
  return EXIT_SUCCESS;
}
