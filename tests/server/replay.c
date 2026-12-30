/* Native ABI 1.9 cross-check of a verified RU-05 process-test transcript.
 * Usage: replay SOURCE EVIDENCE NEW_STORE. SOURCE is opened read-only after
 * the server has stopped. NEW_STORE must not exist and is scratch only. */
#define _POSIX_C_SOURCE 200809L
#include "rural.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define BYTE_PTR(value) ((const uint8_t *)(value))
#define LITERAL(value) BYTE_PTR(value), (sizeof(value) - 1)
#define CHECK(engine, call) checked((engine), (call), #call)
#define REQUIRE(condition) do { \
    if (!(condition)) { fprintf(stderr, "line %d: %s\n", __LINE__, #condition); exit(EXIT_FAILURE); } \
} while (0)

#define MAX_BODY 16384u
#define MAX_RECEIPT (88u + 32u + 20u + MAX_BODY)
#define MAX_PROOF (65536u + 48u)
#define MAX_MIXED_BLOB 4096u

typedef struct {
  const uint8_t *bytes;
  size_t len;
} Bytes;

static void checked(rural_engine *engine, int32_t result, const char *expression) {
  if (result == RURAL_OK) return;
  uint8_t text[513] = {0};
  if (engine != NULL) (void)rural_last_error(engine, text, sizeof(text) - 1);
  fprintf(stderr, "%s returned %d: %s\n", expression, (int)result, (const char *)text);
  exit(EXIT_FAILURE);
}

static uint64_t le(const uint8_t *bytes, size_t size) {
  uint64_t out = 0;
  for (size_t i = 0; i < size; ++i) out |= (uint64_t)bytes[i] << (8 * i);
  return out;
}

static void put_be64(uint8_t bytes[8], uint64_t value) {
  for (size_t i = 0; i < 8; ++i) bytes[7 - i] = (uint8_t)(value >> (8 * i));
}

static uint64_t read_le(FILE *file, size_t size) {
  uint8_t bytes[8];
  REQUIRE(size <= sizeof(bytes));
  REQUIRE(fread(bytes, 1, size, file) == size);
  return le(bytes, size);
}

static Bytes read_field(FILE *file, uint8_t *bytes, size_t capacity) {
  const uint64_t length = read_le(file, 4);
  REQUIRE(length <= capacity);
  REQUIRE(fread(bytes, 1, (size_t)length, file) == length);
  return (Bytes){bytes, (size_t)length};
}

static Bytes take(Bytes *input, size_t size) {
  REQUIRE(size <= input->len);
  const Bytes out = {input->bytes, size};
  input->bytes += size;
  input->len -= size;
  return out;
}

static Bytes field(Bytes *input, size_t capacity) {
  const uint64_t size = le(take(input, 4).bytes, 4);
  REQUIRE(size <= capacity);
  return take(input, (size_t)size);
}

static int equal(Bytes got, Bytes expected) {
  return got.len == expected.len && (got.len == 0 || memcmp(got.bytes, expected.bytes, got.len) == 0);
}

static void exact(rural_buf got, Bytes expected, uint64_t sequence, const char *source) {
  if (!equal((Bytes){got.ptr, got.len}, expected)) {
    fprintf(stderr, "%s receipt differs at sequence %" PRIu64 " (%zu vs %zu bytes)\n",
            source, sequence, got.len, expected.len);
    exit(EXIT_FAILURE);
  }
}

static void compare_proof(rural_engine *source, uint64_t sequence, Bytes expected) {
  uint8_t seek[8], key[8];
  put_be64(seek, sequence - 1);
  put_be64(key, sequence);
  rural_buf out = {0};
  uint64_t generation = 0;
  int32_t more = 0;
  CHECK(source, rural_scan(source, 4, seek, sizeof(seek), 1, &generation, &out, &more));
  REQUIRE(generation != 0 && out.ptr != NULL);
  Bytes rows = {out.ptr, out.len};
  REQUIRE(equal(field(&rows, sizeof(key)), (Bytes){key, sizeof(key)}));
  REQUIRE(equal(field(&rows, MAX_PROOF), expected) && rows.len == 0);
  rural_buf_free(out);
}

static size_t compare_rows(FILE *file, rural_engine *source, rural_engine *generated, uint64_t count) {
  uint8_t row_storage[MAX_RECEIPT], proof_storage[MAX_PROOF];
  size_t repairs = 0;
  for (uint64_t sequence = 1; sequence <= count; ++sequence) {
    const Bytes raw = read_field(file, row_storage, sizeof(row_storage));
    const Bytes proof = read_field(file, proof_storage, sizeof(proof_storage));
    Bytes fields = raw;
    REQUIRE(le(take(&fields, 8).bytes, 8) == sequence);
    (void)take(&fields, 2 * RURAL_HASH_LEN); /* original predecessor and hash */
    const Bytes kind = field(&fields, 32);
    const Bytes at = field(&fields, 20);
    const Bytes body = field(&fields, MAX_BODY);
    REQUIRE(at.len == 20 && fields.len == 0);
    if (equal(kind, (Bytes){LITERAL("torn_tail")})) {
      REQUIRE(proof.len != 0);
      compare_proof(source, sequence, proof);
      ++repairs;
    } else {
      REQUIRE(equal(kind, (Bytes){LITERAL("note")}) && proof.len == 0);
    }

    rural_buf stored = {0};
    CHECK(source, rural_log_read(source, LITERAL("local"), sequence, 1, &stored));
    exact(stored, raw, sequence, "original embedded read");
    rural_buf_free(stored);

    // For audited repairs this regenerates only the verified receipt. It
    // does not simulate truncation or manufacture a recovery proof.
    rural_buf result = {0};
    CHECK(generated, rural_log_append(generated, LITERAL("local"), kind.bytes, kind.len,
                                     at.bytes, at.len, body.bytes, body.len, &result));
    exact(result, raw, sequence, "independent embedded append");
    rural_buf_free(result);
  }
  return repairs;
}

static void check_mixed(rural_engine *engine, Bytes key, const uint8_t hash[RURAL_HASH_LEN], Bytes blob) {
  int32_t found = 0;
  uint8_t current[RURAL_HASH_LEN];
  CHECK(engine, rural_get_key(engine, key.bytes, key.len, &found, current));
  REQUIRE(found == 1 && memcmp(current, hash, sizeof(current)) == 0);
  rural_buf data = {0};
  CHECK(engine, rural_arena_get(engine, hash, 1, 0, 0, &data));
  REQUIRE(equal((Bytes){data.ptr, data.len}, blob));
  rural_buf_free(data);
}

static uint32_t compare_mixed(FILE *file, rural_engine *source, rural_engine *generated) {
  const uint64_t count = read_le(file, 4);
  REQUIRE(count > 0 && count <= 128);
  uint8_t key_storage[512], blob_storage[MAX_MIXED_BLOB];
  for (uint64_t i = 0; i < count; ++i) {
    const Bytes key = read_field(file, key_storage, sizeof(key_storage));
    uint8_t hash[RURAL_HASH_LEN];
    REQUIRE(key.len != 0 && fread(hash, 1, sizeof(hash), file) == sizeof(hash));
    REQUIRE(hash[0] == 0x1e && hash[1] == 0x20);
    const Bytes blob = read_field(file, blob_storage, sizeof(blob_storage));
    check_mixed(source, key, hash, blob);

    uint8_t address[RURAL_HASH_LEN], current[RURAL_HASH_LEN];
    int32_t found = -1;
    CHECK(generated, rural_arena_put(generated, blob.bytes, blob.len, address));
    REQUIRE(memcmp(address, hash, sizeof(address)) == 0);
    CHECK(generated, rural_cas(generated, key.bytes, key.len, NULL, address, &found, current));
    REQUIRE(found == 0);
    check_mixed(generated, key, hash, blob);
  }
  return (uint32_t)count;
}

int main(int argc, char **argv) {
  if (argc != 4) {
    fprintf(stderr, "usage: replay SOURCE EVIDENCE NEW_STORE\n");
    return EXIT_FAILURE;
  }
  REQUIRE(rural_abi_version() == RURAL_ABI_VERSION_FULL);
  FILE *file = fopen(argv[2], "rb");
  REQUIRE(file != NULL);
  uint8_t magic[8];
  REQUIRE(fread(magic, 1, sizeof(magic), file) == sizeof(magic));
  REQUIRE(memcmp(magic, "RURRPL01", sizeof(magic)) == 0);
  const uint64_t count = read_le(file, 8);
  REQUIRE(count < UINT64_MAX);

  rural_engine *source = NULL, *generated = NULL;
  CHECK(NULL, rural_open_read(BYTE_PTR(argv[1]), strlen(argv[1]), &source));
  REQUIRE(source != NULL);
  uint64_t head = 0;
  CHECK(source, rural_log_durable(source, LITERAL("local"), &head));
  REQUIRE(head == count);
  REQUIRE(mkdir(argv[3], 0700) == 0);
  CHECK(NULL, rural_open_v1(BYTE_PTR(argv[3]), strlen(argv[3]), LITERAL("local"), &generated));
  REQUIRE(generated != NULL);

  const size_t repairs = compare_rows(file, source, generated, count);
  const uint32_t mixed = compare_mixed(file, source, generated);
  REQUIRE(fgetc(file) == EOF && !ferror(file));
  REQUIRE(fclose(file) == 0);
  CHECK(generated, rural_log_durable(generated, LITERAL("local"), &head));
  REQUIRE(head == count);
  rural_close(generated);
  rural_close(source);
  printf("RU-05 embedded replay PASS durable=%" PRIu64 " repairs=%zu mixed=%" PRIu32 "\n", count, repairs, mixed);
  return EXIT_SUCCESS;
}
