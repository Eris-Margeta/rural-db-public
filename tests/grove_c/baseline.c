/* R-14a: unchanged ABI workload. All natural samples stay in RAM until join.
 * CLOCK_MONOTONIC timestamps share the observer's time.monotonic_ns clock.
 * Only the separate injected run uses control/event pipes around read calls. */
#define _GNU_SOURCE
#include "rural_grove.h"
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define READERS 64
static rural_grove_engine *engine;
static const uint8_t blob[] = "R-14a immutable shared reader payload";
static const uint8_t at[] = "2026-11-04T00:00:00Z";
static uint8_t address[34], leaf[48], other_leaf[48], tree_a[34], tree_b[34];
static uint64_t read_fork;
static pthread_barrier_t launch, burst_start, burst_end;
static sem_t next_append;
static atomic_int writer_done;
static int mixed, injected, control_fd = -1, event_fd = -1;
static size_t calls, appends;

typedef struct {
    uint64_t start, end;
    long tid;
    size_t index;
    int kind, rc; /* 0 arena_get, 1 map_get, 2 map_diff, 3 append, 4 cas */
} Sample;
typedef struct { Sample *data; size_t len, cap; int errors; } Samples;
static Samples readers[READERS], writer;

static void die(const char *msg) { perror(msg); exit(2); }
static void check(int rc, const char *step) {
    if (rc) { fprintf(stderr, "%s rc=%d\n", step, rc); exit(1); }
}
static uint64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) die("clock_gettime");
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}
static void barrier(pthread_barrier_t *b) {
    int rc = pthread_barrier_wait(b);
    if (rc && rc != PTHREAD_BARRIER_SERIAL_THREAD) { errno = rc; die("barrier"); }
}
static void wait_sem(sem_t *s) {
    while (sem_wait(s)) if (errno != EINTR) die("sem_wait");
}
static void event(char type, size_t round, long tid, uint64_t stamp) {
    char buf[128];
    int n = snprintf(buf, sizeof buf, "%c %zu %ld %llu\n", type, round, tid,
                     (unsigned long long)stamp);
    /* One PIPE_BUF-sized write, so records from 64 threads cannot interleave. */
    ssize_t wrote;
    do { wrote = write(event_fd, buf, (size_t)n); } while (wrote < 0 && errno == EINTR);
    if (wrote != n) die("event write");
}
static Sample *reserve(Samples *s) {
    if (s->len == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 1024;
        if (cap > 4000000) { fprintf(stderr, "sample capacity exceeded\n"); exit(1); }
        Sample *p = realloc(s->data, cap * sizeof *p);
        if (!p) die("realloc");
        s->data = p; s->cap = cap;
    }
    return &s->data[s->len++];
}
static void dump(const Samples *s) {
    static const char *names[] = {"arena_get", "map_get", "map_diff", "append", "cas"};
    for (size_t i = 0; i < s->len; ++i) {
        const Sample *p = &s->data[i];
        printf("{\"type\":\"sample\",\"kind\":\"%s\",\"tid\":%ld,\"index\":%zu,"
               "\"start_ns\":%llu,\"end_ns\":%llu,\"rc\":%d}\n", names[p->kind], p->tid,
               p->index, (unsigned long long)p->start, (unsigned long long)p->end, p->rc);
    }
}
static void open_store(const char *dir) {
    check(rural_grove_open((const uint8_t *)dir, strlen(dir), &engine), "open");
    if (rural_grove_abi_version() != 0x10003) {
        fprintf(stderr, "requires unchanged v1 ABI 1.3\n"); exit(1);
    }
}
static void value(uint64_t n, uint8_t out[34]) {
    memset(out, 0, 34); out[0] = 0x1e; out[1] = 0x20;
    for (int b = 0; b < 8; ++b) out[2 + b] = (uint8_t)(n >> (b * 8));
}
static size_t key(size_t i, uint8_t out[32]) {
    return (size_t)snprintf((char *)out, 32, "baseline/%05zu", i);
}
static void cas_run(const char *dir, size_t keys, size_t operations, int setup) {
    open_store(dir);
    Samples s = {0};
    for (size_t i = 0; i < (setup ? keys : operations); ++i) {
        uint8_t name[32], expected[34], next[34], cur[34];
        int32_t found = 0;
        size_t len = key(i % keys, name);
        /* Each operation changes its selected key, including smoke's wrap. */
        value(setup ? 0 : i / keys, expected);
        value(setup ? 0 : 1 + i / keys, next);
        Sample *p = reserve(&s);
        *p = (Sample){.tid = syscall(SYS_gettid), .kind = 4, .index = i};
        p->start = now();
        p->rc = rural_grove_cas(engine, name, len, setup ? NULL : expected, next, &found, cur);
        p->end = now();
        if (p->rc) { fprintf(stderr, "cas %zu rc=%d\n", i, p->rc); exit(1); }
    }
    rural_grove_close(engine);
    open_store(dir);
    for (size_t i = 0; i < keys; ++i) {
        uint8_t name[32], want[34], got[34]; int32_t found = 0;
        size_t len = key(i, name);
        uint64_t changes = setup || i >= operations ? 0 : 1 + (operations - 1 - i) / keys;
        value(changes, want);
        check(rural_grove_get_key(engine, name, len, &found, got), "reopen get_key");
        if (!found || memcmp(want, got, 34)) { fprintf(stderr, "wrong key %zu\n", i); exit(1); }
    }
    rural_grove_close(engine);
    if (!setup) dump(&s);
    printf("{\"type\":\"summary\",\"mode\":\"%s\",\"keys\":%zu,\"operations\":%zu,"
           "\"verified_after_reopen\":%zu,\"errors\":0}\n", setup ? "cas-setup" : "cas",
           keys, setup ? keys : operations, keys);
    free(s.data);
}
static int read_call(int kind) {
    rural_grove_buf out = {0}; int32_t rc, found = 0; uint8_t got[48];
    if (kind == 0) {
        rc = rural_grove_arena_get(engine, address, 1, 0, 0, &out);
        if (!rc && (out.len != sizeof blob - 1 || memcmp(out.ptr, blob, out.len))) rc = -1;
    } else if (kind == 1) {
        rc = rural_grove_map_get(engine, read_fork, (const uint8_t *)"file", 4, &found, got);
        if (!rc && (!found || memcmp(got, leaf, 48))) rc = -1;
    } else {
        rc = rural_grove_map_diff(engine, tree_a, tree_b, &out);
        static const uint8_t prefix[] = {4, 0, 0, 0, 'f', 'i', 'l', 'e', 1};
        if (!rc && (out.len != 106 || memcmp(out.ptr, prefix, sizeof prefix) ||
                    memcmp(out.ptr + 9, leaf, 48) || out.ptr[57] != 1 ||
                    memcmp(out.ptr + 58, other_leaf, 48))) rc = -1;
    }
    rural_grove_buf_free(out);
    return rc;
}
static int append_call(size_t i) {
    char body[64];
    int n = snprintf(body, sizeof body, "{\"b\":%zu}", i);
    rural_grove_buf out = {0};
    int rc = rural_grove_log_append(engine, (const uint8_t *)"n", 1, (const uint8_t *)"k", 1,
                                   at, sizeof at - 1, (const uint8_t *)body, (size_t)n, &out);
    if (!rc && !out.len) rc = -1;
    rural_grove_buf_free(out);
    return rc;
}
static void prepare_reads(void) {
    check(rural_grove_arena_put(engine, blob, sizeof blob - 1, address), "arena_put");
    memset(leaf, 0, sizeof leaf); memcpy(leaf + 1, address, 34);
    unsigned mode = 0100644;
    for (int b = 0; b < 4; ++b) leaf[35 + b] = (uint8_t)(mode >> (8 * b));
    leaf[40] = sizeof blob - 1;
    memcpy(other_leaf, leaf, 48); mode = 0100755;
    for (int b = 0; b < 4; ++b) other_leaf[35 + b] = (uint8_t)(mode >> (8 * b));
    uint8_t empty[34]; uint64_t f;
    check(rural_grove_map_empty(engine, empty), "empty");
    check(rural_grove_map_fork(engine, empty, &f), "fork");
    check(rural_grove_map_set(engine, f, (const uint8_t *)"file", 4, leaf), "set");
    check(rural_grove_map_seal(engine, f, tree_a), "seal a");
    check(rural_grove_map_fork(engine, tree_a, &f), "fork a");
    check(rural_grove_map_set(engine, f, (const uint8_t *)"file", 4, other_leaf), "set b");
    check(rural_grove_map_seal(engine, f, tree_b), "seal b");
    check(rural_grove_map_fork(engine, tree_a, &read_fork), "read fork");
    for (int k = 0; k < 3; ++k) check(read_call(k), "warm read");
    /* Prime the node/directory before measuring appender file syncs. */
    check(append_call(0), "prime append");
}
static void *reader_thread(void *arg) {
    size_t t = (size_t)(uintptr_t)arg; Samples *s = &readers[t]; long tid = syscall(SYS_gettid);
    barrier(&launch);
    for (size_t i = 0; injected ? i < appends : (i < calls || (mixed && !atomic_load(&writer_done))); ++i) {
        if (injected) barrier(&burst_start);
        Sample *p = reserve(s);
        *p = (Sample){.kind = (int)((i + t) % 3), .tid = tid, .index = i};
        if (injected) event('S', i, tid, now());
        p->start = now(); p->rc = read_call(p->kind); p->end = now();
        if (p->rc) ++s->errors;
        if (injected) { event('E', i, tid, p->end); barrier(&burst_end); }
    }
    return NULL;
}
static void *writer_thread(void *unused) {
    (void)unused; long tid = syscall(SYS_gettid); barrier(&launch);
    for (size_t i = 0; i < appends; ++i) {
        Sample *p = reserve(&writer);
        *p = (Sample){.kind = 3, .tid = tid, .index = i};
        if (injected) event('W', i, tid, now());
        p->start = now(); p->rc = append_call(i + 1); p->end = now();
        if (p->rc) ++writer.errors;
        if (injected) wait_sem(&next_append);
    }
    atomic_store(&writer_done, 1);
    return NULL;
}
static void concurrent_run(const char *dir) {
    open_store(dir); prepare_reads();
    check(pthread_barrier_init(&launch, NULL, READERS + 1 + mixed), "launch init");
    if (injected) {
        check(pthread_barrier_init(&burst_start, NULL, READERS + 1), "burst start init");
        check(pthread_barrier_init(&burst_end, NULL, READERS + 1), "burst end init");
        if (sem_init(&next_append, 0, 0)) die("sem_init");
    }
    pthread_t threads[READERS], w;
    for (size_t t = 0; t < READERS; ++t)
        check(pthread_create(&threads[t], NULL, reader_thread, (void *)(uintptr_t)t), "reader create");
    if (mixed) check(pthread_create(&w, NULL, writer_thread, NULL), "writer create");
    uint64_t start = now(); barrier(&launch);
    if (injected) for (size_t i = 0; i < appends; ++i) {
        char c; ssize_t n;
        do { n = read(control_fd, &c, 1); } while (n < 0 && errno == EINTR);
        if (n != 1 || c != 'Q') { fprintf(stderr, "hold controller missing\n"); exit(1); }
        barrier(&burst_start); barrier(&burst_end);
        if (sem_post(&next_append)) die("sem_post");
    }
    for (int t = 0; t < READERS; ++t) check(pthread_join(threads[t], NULL), "reader join");
    if (mixed) check(pthread_join(w, NULL), "writer join");
    uint64_t end = now(); int errors = writer.errors;
    for (int t = 0; t < READERS; ++t) errors += readers[t].errors;
    uint64_t head;
    check(rural_grove_log_head(engine, (const uint8_t *)"n", 1, &head), "head");
    if (head != 1 + (mixed ? appends : 0)) ++errors;
    check(rural_grove_map_drop(engine, read_fork), "drop"); rural_grove_close(engine);
    open_store(dir);
    check(rural_grove_log_head(engine, (const uint8_t *)"n", 1, &head), "reopen head");
    if (head != 1 + (mixed ? appends : 0)) ++errors;
    rural_grove_close(engine);
    for (int t = 0; t < READERS; ++t) { dump(&readers[t]); free(readers[t].data); }
    dump(&writer); free(writer.data);
    printf("{\"type\":\"summary\",\"mode\":\"%s\",\"threads\":64,\"min_calls_per_reader\":%zu,"
           "\"requested_appends\":%zu,\"head_after_reopen\":%llu,\"start_ns\":%llu,\"end_ns\":%llu,"
           "\"blob_bytes\":%zu,\"tree_leaves\":1,\"diff_rows\":1,\"errors\":%d}\n",
           injected ? "hold" : mixed ? "mixed" : "readers", calls, mixed ? appends : 0,
           (unsigned long long)head, (unsigned long long)start, (unsigned long long)end, sizeof blob - 1, errors);
    if (errors) exit(1);
}
static size_t number(const char *s) {
    char *end; errno = 0; unsigned long long n = strtoull(s, &end, 10);
    if (errno || !*s || *end || !n || n > 1000000) { fprintf(stderr, "invalid count\n"); exit(2); }
    return (size_t)n;
}
int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: baseline <cas-setup|cas|readers|mixed|hold> <store> <keys|calls> <ops|appends> [control-fd event-fd]\n");
        return 2;
    }
    calls = number(argv[3]); appends = number(argv[4]);
    if (!strcmp(argv[1], "cas-setup") || !strcmp(argv[1], "cas"))
        cas_run(argv[2], calls, appends, !strcmp(argv[1], "cas-setup"));
    else {
        injected = !strcmp(argv[1], "hold"); mixed = injected || !strcmp(argv[1], "mixed");
        if (!mixed && strcmp(argv[1], "readers")) return 2;
        if (injected) {
            if (argc != 7) return 2;
            control_fd = atoi(argv[5]); event_fd = atoi(argv[6]);
        }
        concurrent_run(argv[2]);
    }
    return 0;
}
