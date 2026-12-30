#define _POSIX_C_SOURCE 200809L

#include "rural_grove.h"

#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef INSTRUMENTED
#include <pthread.h>
#endif

#define U(text) (const uint8_t *)(text), (sizeof(text) - 1)

static const char *test_case = "setup";

static void fail(const char *expression, int line)
{
    fprintf(stderr, "%s: line %d: %s\n", test_case, line, expression);
    exit(1);
}

#define CHECK(expression) do { if (!(expression)) fail(#expression, __LINE__); } while (0)

#ifdef INSTRUMENTED
/* The Zig allocator calls these hooks around its real backing operations.
 * All ledger storage is static so observing allocations cannot create any. */
static pthread_mutex_t ledger_lock = PTHREAD_MUTEX_INITIALIZER;
static struct allocation {
    uintptr_t address;
    size_t len;
    size_t epoch;
    bool storage;
    bool reservation;
} live[2048];

static size_t epoch, live_count, live_bytes, allocs, frees, allocated, released;
static size_t reservations, reservation_frees, reservation_bytes;

void ownership_lock(void)
{
    CHECK(pthread_mutex_lock(&ledger_lock) == 0);
}

void ownership_unlock(void)
{
    CHECK(pthread_mutex_unlock(&ledger_lock) == 0);
}

static struct allocation *find_allocation(uintptr_t address)
{
    for (size_t i = 0; i < sizeof(live) / sizeof(*live); ++i) {
        if (live[i].address == address)
            return &live[i];
    }
    return NULL;
}

void ownership_change(uintptr_t old, size_t old_len, uintptr_t new, size_t new_len, bool storage)
{
    if (old == 0) {
        CHECK(new != 0 && new_len > 0 && find_allocation(new) == NULL);
        struct allocation *entry = find_allocation(0);
        CHECK(entry != NULL);
        *entry = (struct allocation){.address = new, .len = new_len, .epoch = epoch, .storage = storage};
        ++live_count;
        ++allocs;
    } else {
        struct allocation *entry = find_allocation(old);
        CHECK(entry != NULL && entry->len == old_len && old_len > 0);
        if (new == 0) {
            CHECK(new_len == 0);
            --live_count;
            ++frees;
            if (entry->reservation && entry->epoch == epoch) {
                ++reservation_frees;
                reservation_bytes += old_len;
            }
        } else {
            CHECK(new_len > 0 && (old == new || find_allocation(new) == NULL));
        }
        entry->address = new;
        entry->len = new_len;
    }

    live_bytes = live_bytes - old_len + new_len;
    if (new_len > old_len)
        allocated += new_len - old_len;
    else
        released += old_len - new_len;
}

void ownership_reserve(uintptr_t address, size_t len)
{
    ownership_lock();
    struct allocation *entry = find_allocation(address);
    CHECK(entry != NULL && entry->epoch == epoch && entry->len == len
          && !entry->storage && !entry->reservation);
    entry->reservation = true;
    ++reservations;
    ownership_unlock();
}

static void verify_live_result(uintptr_t address, size_t len)
{
    size_t count = 0;
    ownership_lock();
    for (size_t i = 0; i < sizeof(live) / sizeof(*live); ++i) {
        if (live[i].address && live[i].epoch == epoch && !live[i].storage) {
            CHECK(live[i].address == address && live[i].len == len);
            ++count;
        }
    }
    CHECK(count == (len != 0));
    ownership_unlock();
}
#endif

struct result {
    rural_grove_buf buf;
    int32_t status;
};

enum shape { OWNED, EMPTY_NULL, EMPTY_NONNULL };

static void begin(const char *name)
{
#ifdef INSTRUMENTED
    ownership_lock();
    ++epoch;
    reservations = reservation_frees = reservation_bytes = 0;
#endif
    test_case = name;
#ifdef INSTRUMENTED
    ownership_unlock();
#endif
}

static struct result observe(rural_grove_buf buf, int32_t status, int32_t expected, enum shape shape)
{
    if (status != expected) {
        fprintf(stderr, "%s: status=%" PRId32 " expected=%" PRId32 "\n", test_case, status, expected);
        exit(1);
    }
    if (shape == OWNED)
        CHECK(buf.ptr && buf.len > 0);
    else
        CHECK(buf.len == 0 && (buf.ptr != NULL) == (shape == EMPTY_NONNULL));
#ifdef INSTRUMENTED
    verify_live_result((uintptr_t)buf.ptr, buf.len);
#endif
    return (struct result){buf, status};
}

/* Use a poisoned length to detect a skipped output write without inventing a pointer. */
#define RESULT(name, expected, shape, call) \
    begin(name); \
    b = (rural_grove_buf){.len = SIZE_MAX}; \
    status = (call); \
    result = observe(b, status, expected, shape)

static void release(struct result result, bool omit)
{
    const uintptr_t address = (uintptr_t)result.buf.ptr;
    const size_t len = result.buf.len;
    if (omit) {
        printf("omitted %s status=%" PRId32 " ptr=0x%" PRIxPTR " len=%zu\n",
               test_case, result.status, address, len);
        return;
    }

#ifdef INSTRUMENTED
    ownership_lock();
    size_t before_count = live_count, before_bytes = live_bytes, before_frees = frees;
    size_t before_released = released;
    ownership_unlock();
#endif
    rural_grove_buf_free(result.buf);
#ifdef INSTRUMENTED
    ownership_lock();
    CHECK(live_count == before_count - (len != 0));
    CHECK(live_bytes == before_bytes - len && released == before_released + len);
    CHECK(frees == before_frees + (len != 0));
    CHECK(len == 0 || find_allocation(address) == NULL);
    ownership_unlock();
    verify_live_result(0, 0);
#endif
    printf("pair %s status=%" PRId32 " ptr=0x%" PRIxPTR " len=%zu free_ptr=0x%" PRIxPTR " free_len=%zu\n",
           test_case, result.status, address, len, address, len);
}

/* Emit one JSON string on one line even for arbitrary bytes from the ABI. */
static void diagnostic(const uint8_t *bytes, size_t len)
{
    printf("diagnostic %s \"", test_case);
    for (size_t i = 0; i < len; ++i) {
        unsigned c = bytes[i];
        if (c == '"' || c == '\\')
            printf("\\%c", (int)c);
        else if (c < 0x20 || c >= 0x7f)
            printf("\\u%04x", c);
        else
            putchar((int)c);
    }
    puts("\"");
}

static void last_error(rural_grove_engine *engine, const char *expected)
{
    uint8_t bytes[512];
    const size_t len = rural_grove_last_error(engine, bytes, sizeof(bytes));
    CHECK(len <= sizeof(bytes));
    diagnostic(bytes, len);
    CHECK(len == strlen(expected) && memcmp(bytes, expected, len) == 0);
}

static void match(rural_grove_buf buf, const void *expected, size_t len)
{
    CHECK(buf.len == len && memcmp(buf.ptr, expected, len) == 0);
}

static void fsck_report(rural_grove_buf buf)
{
    CHECK(buf.len != 0 && buf.ptr[0] == '{' && buf.ptr[buf.len - 1] == '}');
    diagnostic(buf.ptr, buf.len);
}

int main(int argc, char **argv)
{
    bool omit = argc == 2 && strcmp(argv[1], "--omit-release") == 0;
    CHECK(argc == 1 || omit);
#ifndef INSTRUMENTED
    CHECK(!omit);
#endif
    CHECK(rural_grove_abi_version() == RURAL_GROVE_ABI_VERSION_FULL);
    rural_grove_engine *engine = NULL;
    CHECK(rural_grove_open_v1(U("store"), U("local"), &engine) == RURAL_GROVE_OK && engine);

    uint8_t blob[34], empty_blob[34], missing[34], sealed[34];
    CHECK(rural_grove_arena_put(engine, U("buffer"), blob) == RURAL_GROVE_OK);
    CHECK(rural_grove_arena_put(engine, NULL, 0, empty_blob) == RURAL_GROVE_OK);
    memcpy(missing, blob, sizeof(missing));
    missing[33] ^= 1;
    CHECK(rural_grove_arena_put_sealed(engine, U("ciphertext"), U("key"), 64, sealed) == RURAL_GROVE_OK);

    rural_grove_buf b;
    int32_t status;
    struct result result;
    RESULT("arena-whole", RURAL_GROVE_OK, OWNED,
           rural_grove_arena_get(engine, blob, 1, 6, 1, &b));
    match(b, U("buffer"));
    release(result, false);

    RESULT("arena-range", RURAL_GROVE_OK, OWNED,
           rural_grove_arena_get(engine, blob, 0, 2, 99, &b));
    match(b, U("ffer"));
    release(result, false);

    RESULT("arena-empty-blob", RURAL_GROVE_OK, EMPTY_NONNULL,
           rural_grove_arena_get(engine, empty_blob, 1, 0, 0, &b));
    release(result, false);

    RESULT("arena-empty-range", RURAL_GROVE_OK, EMPTY_NONNULL,
           rural_grove_arena_get(engine, blob, 0, 6, 6, &b));
    release(result, false);

    RESULT("arena-inverted-range", RURAL_GROVE_OK, EMPTY_NULL,
           rural_grove_arena_get(engine, blob, 0, 5, 2, &b));
    release(result, false);

    RESULT("arena-missing", RURAL_GROVE_NOT_FOUND, EMPTY_NULL,
           rural_grove_arena_get(engine, missing, 1, 0, 0, &b));
    last_error(engine, "NotFound");
    release(result, false);

    int32_t found = -1;
    uint64_t size = UINT64_MAX;
    RESULT("sealed-present", RURAL_GROVE_OK, OWNED,
           rural_grove_arena_sealed_meta(engine, sealed, &found, &size, &b));
    CHECK(found == 1 && size == 64);
    match(b, U("key"));
    release(result, false);

    RESULT("sealed-absent", RURAL_GROVE_OK, EMPTY_NULL,
           rural_grove_arena_sealed_meta(engine, blob, &found, &size, &b));
    CHECK(found == 0 && size == 0);
    release(result, false);

    uint8_t empty_tree[34], tree[34], leaf[48] = {0};
    uint64_t fork;
    CHECK(rural_grove_map_empty(engine, empty_tree) == RURAL_GROVE_OK);
    CHECK(rural_grove_map_fork(engine, empty_tree, &fork) == RURAL_GROVE_OK);

    RESULT("map-list-empty", RURAL_GROVE_OK, EMPTY_NONNULL,
           rural_grove_map_list(engine, fork, NULL, 0, &b));
    release(result, false);
    RESULT("map-entries-empty", RURAL_GROVE_OK, EMPTY_NONNULL,
           rural_grove_map_list_entries(engine, fork, NULL, 0, &b));
    release(result, false);

    memcpy(leaf + 1, blob, sizeof(blob));
    leaf[35] = 0xa4;
    leaf[36] = 0x81; /* 0100644 */
    CHECK(rural_grove_map_set(engine, fork, U("d/a"), leaf) == RURAL_GROVE_OK);

    uint8_t listing[53] = {1, 0, 0, 0, 'a'};
    memcpy(listing + 5, leaf, sizeof(leaf));
    RESULT("map-list", RURAL_GROVE_OK, OWNED,
           rural_grove_map_list(engine, fork, U("d"), &b));
    match(b, listing, sizeof(listing));
    release(result, false);

    const uint8_t directory[] = {1, 1, 0, 0, 0, 'd'};
    RESULT("map-entries", RURAL_GROVE_OK, OWNED,
           rural_grove_map_list_entries(engine, fork, NULL, 0, &b));
    match(b, directory, sizeof(directory));
    release(result, false);

    RESULT("map-list-invalid", RURAL_GROVE_INVALID_PATH, EMPTY_NULL,
           rural_grove_map_list(engine, fork, U(".."), &b));
    last_error(engine, "InvalidPath");
    release(result, false);

    CHECK(rural_grove_map_seal(engine, fork, tree) == RURAL_GROVE_OK);
    RESULT("map-entries-closed-fork", RURAL_GROVE_UNKNOWN_FORK, EMPTY_NULL,
           rural_grove_map_list_entries(engine, fork, NULL, 0, &b));
    last_error(engine, "UnknownFork");
    release(result, false);

    uint8_t diff[105] = {3, 0, 0, 0, 'd', '/', 'a'};
    diff[56] = 1;
    memcpy(diff + 57, leaf, sizeof(leaf));
    RESULT("map-diff", RURAL_GROVE_OK, OWNED,
           rural_grove_map_diff(engine, empty_tree, tree, &b));
    match(b, diff, sizeof(diff));
    release(result, false);

    RESULT("map-diff-empty", RURAL_GROVE_OK, EMPTY_NONNULL,
           rural_grove_map_diff(engine, tree, tree, &b));
    release(result, false);

    RESULT("map-diff-missing", RURAL_GROVE_NOT_FOUND, EMPTY_NULL,
           rural_grove_map_diff(engine, tree, missing, &b));
    last_error(engine, "NotFound");
    release(result, false);

    RESULT("log-before-append", RURAL_GROVE_OK, EMPTY_NONNULL,
           rural_grove_log_read(engine, U("local"), 1, 4, &b));
    release(result, false);

    RESULT("log-append-invalid", RURAL_GROVE_INVALID_PATH, EMPTY_NULL,
           rural_grove_log_append(engine, U("bad/node"), U("t"), U("2026-11-20T00:00:00Z"), U("{}"), &b));
#ifdef INSTRUMENTED
    CHECK(reservations == 1 && reservation_frees == 1 && reservation_bytes == 111);
    printf("reservation log-append-invalid allocs=%zu frees=%zu bytes=%zu\n",
           reservations, reservation_frees, reservation_bytes);
#endif
    last_error(engine, "InvalidRecord");
    release(result, false);

    uint8_t receipt[111];
    RESULT("log-append", RURAL_GROVE_OK, OWNED,
           rural_grove_log_append(engine, U("local"), U("t"), U("2026-11-20T00:00:00Z"), U("{}"), &b));
    CHECK(b.len == sizeof(receipt) && b.ptr[0] == 1);
    memcpy(receipt, b.ptr, sizeof(receipt));
    release(result, false);

    RESULT("log-read", RURAL_GROVE_OK, OWNED,
           rural_grove_log_read(engine, U("local"), 1, 4, &b));
    match(b, receipt, sizeof(receipt));
    release(result, false);

    RESULT("log-read-invalid", RURAL_GROVE_INVALID_PATH, EMPTY_NULL,
           rural_grove_log_read(engine, U("bad/node"), 1, 4, &b));
    last_error(engine, "InvalidNode");
    release(result, false);

    uint64_t generation = 0;
    int32_t more = -1;
    RESULT("scan-empty", RURAL_GROVE_OK, EMPTY_NONNULL,
           rural_grove_scan(engine, 1, NULL, 0, 1, &generation, &b, &more));
    CHECK(generation != 0 && more == 0);
    release(result, false);

    const uint64_t stale = generation;
    uint8_t current[34];
    CHECK(rural_grove_cas(engine, U("a"), NULL, tree, &found, current) == RURAL_GROVE_OK);
    RESULT("scan-stale", RURAL_GROVE_ADAPTER, EMPTY_NULL,
           rural_grove_scan(engine, 1, NULL, 0, 1, &generation, &b, &more));
    CHECK(generation == stale && more == 0);
    last_error(engine, "ScanChanged");
    release(result, false);

    generation = 0;
    RESULT("scan-invalid", RURAL_GROVE_INVALID_PATH, EMPTY_NULL,
           rural_grove_scan(engine, 1, NULL, 0, 0, &generation, &b, &more));
    CHECK(generation == 0 && more == 0);
    last_error(engine, "InvalidScan");
    release(result, false);

    uint8_t row[43] = {1, 0, 0, 0, 'a', 34, 0, 0, 0};
    memcpy(row + 9, tree, sizeof(tree));
    RESULT("scan-cas", RURAL_GROVE_OK, OWNED,
           rural_grove_scan(engine, 1, NULL, 0, 1, &generation, &b, &more));
    CHECK(generation != 0 && generation != stale && more == 0);
    match(b, row, sizeof(row));
    release(result, false);

    RESULT("scan-blobs", RURAL_GROVE_OK, OWNED,
           rural_grove_scan(engine, 3, NULL, 0, 1, &generation, &b, &more));
    CHECK(more == 1 && b.len == 43 && b.ptr[0] == 34 && b.ptr[38] == 1 && b.ptr[42] == 0);
    release(result, false);

    RESULT("fsck-flags", RURAL_GROVE_INVALID_PATH, EMPTY_NULL,
           rural_grove_fsck(U("store"), 1, &b));
    release(result, false);

    RESULT("fsck-missing", RURAL_GROVE_ADAPTER, EMPTY_NULL,
           rural_grove_fsck(U("missing-store"), 0, &b));
    release(result, false);

    RESULT("fsck-busy", RURAL_GROVE_ADAPTER, OWNED,
           rural_grove_fsck(U("store"), 0, &b));
    fsck_report(b);
    release(result, false);

    RESULT("arena-after-close", RURAL_GROVE_OK, OWNED,
           rural_grove_arena_get(engine, blob, 1, 0, 0, &b));
    rural_grove_close(engine);
    match(b, U("buffer"));
    release(result, false);

    RESULT("fsck-clean", RURAL_GROVE_OK, OWNED,
           rural_grove_fsck(U("store"), 0, &b));
    fsck_report(b);
    release(result, false);

    const char hostile[] = "store/unexpected\n\x1b\".bin";
    int fd = open(hostile, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && close(fd) == 0);
    RESULT("fsck-hostile", RURAL_GROVE_ADAPTER, OWNED,
           rural_grove_fsck(U("store"), 0, &b));
    fsck_report(b);
    release(result, false);
    CHECK(unlink(hostile) == 0);

    fd = open("store/FORMAT", O_WRONLY | O_TRUNC);
    CHECK(fd >= 0 && close(fd) == 0);
    RESULT("fsck-corrupt", RURAL_GROVE_CORRUPT, OWNED,
           rural_grove_fsck(U("store"), 0, &b));
    fsck_report(b);
    release(result, omit);

#ifdef INSTRUMENTED
    printf("balance allocs=%zu frees=%zu allocated=%zu released=%zu live=%zu bytes=%zu\n",
           allocs, frees, allocated, released, live_count, live_bytes);
    if (live_count != 0 || live_bytes != 0 || allocs != frees || allocated != released) {
        fprintf(stderr, "allocator imbalance: live=%zu bytes=%zu\n", live_count, live_bytes);
        return 3;
    }
#endif
    return 0;
}
