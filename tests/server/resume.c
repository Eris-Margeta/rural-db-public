/* Public C ABI consumer for the deterministic private RUR1 reply-loss test. */
#define RURAL_ENABLE_STORE_CLIENT 1
#include "rural_store_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BYTES(value) ((const uint8_t *)(value))
#define LITERAL(value) BYTES(value), (sizeof(value) - 1)
#define CHECK(engine, call, wanted) checked((engine), (call), (wanted), #call)
#define REQUIRE(condition) do { \
    if (!(condition)) { fprintf(stderr, "line %d: %s\n", __LINE__, #condition); exit(EXIT_FAILURE); } \
} while (0)

static void checked(rural_engine *engine, int32_t result, int32_t expected,
                    const char *expression) {
  if (result == expected) return;
  uint8_t text[513] = {0};
  if (engine != NULL) (void)rural_last_error(engine, text, sizeof(text) - 1);
  fprintf(stderr, "%s returned %d, wanted %d: %s\n", expression, (int)result,
          (int)expected, (const char *)text);
  exit(EXIT_FAILURE);
}

static void require_reason(rural_engine *engine, const char *reason) {
  uint8_t text[512];
  size_t len = rural_last_error(engine, text, sizeof(text));
  REQUIRE(len <= sizeof(text) && len == strlen(reason));
  REQUIRE(memcmp(text, reason, len) == 0);
}

static uint64_t read_le64(const uint8_t *bytes) {
  uint64_t value = 0;
  for (size_t i = 0; i < 8; ++i) value |= (uint64_t)bytes[i] << (8 * i);
  return value;
}

static void compare_captured(const char *path, rural_buf receipt) {
  FILE *file = fopen(path, "rb");
  REQUIRE(file != NULL);
  for (size_t i = 0; i < receipt.len; ++i) REQUIRE(fgetc(file) == receipt.ptr[i]);
  REQUIRE(fgetc(file) == EOF && !ferror(file));
  REQUIRE(fclose(file) == 0);
}

static int32_t append(rural_engine *engine, const uint8_t *body, size_t length, rural_buf *record) {
  return rural_log_append(engine, LITERAL("local"), LITERAL("note"),
                          LITERAL("2026-12-26T00:00:00Z"), body, length, record);
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: resume_client DIR CAPTURED_RECEIPT\n");
    return EXIT_FAILURE;
  }
  REQUIRE(rural_abi_version() == RURAL_ABI_VERSION_FULL);
  rural_engine *engine = NULL;
  CHECK(NULL, rural_connect(BYTES(argv[1]), strlen(argv[1]), NULL, 0, &engine), RURAL_OK);
  REQUIRE(engine != NULL);
  uint64_t before = 0;
  CHECK(engine, rural_log_head(engine, LITERAL("local"), &before), RURAL_OK);
  REQUIRE(before < UINT64_MAX);

  uint8_t empty[RURAL_HASH_LEN];
  uint64_t old_fork = 0;
  rural_put *old_stream = NULL;
  CHECK(engine, rural_map_empty(engine, empty), RURAL_OK);
  CHECK(engine, rural_map_fork(engine, empty, &old_fork), RURAL_OK);
  CHECK(engine, rural_arena_put_begin(engine, &old_stream), RURAL_OK);
  REQUIRE(old_fork != 0 && old_stream != NULL);

  uint8_t original[] = "{\"id\":\"lost_append\",\"n\":1}";
  rural_buf returned = {0};
  CHECK(engine, append(engine, original, sizeof(original) - 1, &returned), RURAL_OUTCOME_UNKNOWN);
  require_reason(engine, "ServerGone");
  REQUIRE(returned.ptr == NULL && returned.len == 0);
  rural_buf_free(returned);

  /* Change the original caller-owned input before resume. The wire retried by
     rural_resume must use the previously retained copy. */
  original[sizeof(original) - 3] = '2';
  CHECK(engine, rural_resume(engine), RURAL_OK);
  uint64_t pending_head = UINT64_MAX;
  CHECK(engine, rural_log_head(engine, LITERAL("local"), &pending_head), RURAL_ADAPTER);
  require_reason(engine, "RequestPending");
  REQUIRE(pending_head == 0);
  CHECK(engine, append(engine, original, sizeof(original) - 1, &returned), RURAL_ADAPTER);
  require_reason(engine, "RequestPending");
  REQUIRE(returned.ptr == NULL && returned.len == 0);
  rural_buf_free(returned);

  CHECK(engine, append(engine, LITERAL("{\"id\":\"lost_append\",\"n\":1}"), &returned), RURAL_OK);
  REQUIRE(returned.ptr != NULL && returned.len > 88);
  REQUIRE(read_le64(returned.ptr) == before + 1);
  compare_captured(argv[2], returned);

  uint64_t fresh_fork = 0;
  rural_put *fresh_stream = NULL;
  CHECK(engine, rural_map_fork(engine, empty, &fresh_fork), RURAL_OK);
  CHECK(engine, rural_arena_put_begin(engine, &fresh_stream), RURAL_OK);
  REQUIRE(fresh_fork != 0 && fresh_fork != old_fork && fresh_stream != NULL);
  CHECK(engine, rural_map_drop(engine, old_fork), RURAL_UNKNOWN_FORK);
  require_reason(engine, "UnknownFork");
  CHECK(engine, rural_arena_put_chunk(old_stream, LITERAL("stale")), RURAL_INVALID_PATH);
  require_reason(engine, "UnknownStream");
  rural_arena_put_abort(old_stream);
  CHECK(engine, rural_map_drop(engine, fresh_fork), RURAL_OK);
  rural_arena_put_abort(fresh_stream);

  uint64_t after = 0;
  CHECK(engine, rural_log_head(engine, LITERAL("local"), &after), RURAL_OK);
  REQUIRE(after == before + 1);
  rural_buf readback = {0};
  CHECK(engine, rural_log_read(engine, LITERAL("local"), after, 2, &readback), RURAL_OK);
  REQUIRE(readback.ptr != NULL && readback.len == returned.len);
  REQUIRE(memcmp(readback.ptr, returned.ptr, returned.len) == 0);
  rural_close(engine);
  rural_buf_free(readback);
  rural_buf_free(returned);
  puts("RU-05 C resume PASS (exact receipt, pending refusal, old handles, one append)");
  return EXIT_SUCCESS;
}
