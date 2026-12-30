/* ABI 1.4 native client: every public name is called, layouts are frozen. */
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#endif
#include "rural_grove.h"
#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <poll.h>

_Static_assert(sizeof(void *) == 8, "supported targets are 64 bit");
_Static_assert(sizeof(rural_grove_buf) == 16, "Zig Buf size");
_Static_assert(_Alignof(rural_grove_buf) == 8, "Zig Buf alignment");
_Static_assert(offsetof(rural_grove_buf, ptr) == 0, "Zig Buf.ptr");
_Static_assert(offsetof(rural_grove_buf, len) == 8, "Zig Buf.len");
_Static_assert(sizeof(rural_grove_cas_op) == 96, "Zig CasOp size");
_Static_assert(_Alignof(rural_grove_cas_op) == 8, "Zig CasOp alignment");
_Static_assert(offsetof(rural_grove_cas_op, key) == 0, "Zig CasOp.key");
_Static_assert(offsetof(rural_grove_cas_op, key_len) == 8, "Zig CasOp.key_len");
_Static_assert(offsetof(rural_grove_cas_op, has_expected) == 16, "Zig CasOp.has_expected");
_Static_assert(offsetof(rural_grove_cas_op, expected) == 20, "Zig CasOp.expected");
_Static_assert(offsetof(rural_grove_cas_op, has_new) == 56, "Zig CasOp.has_new");
_Static_assert(offsetof(rural_grove_cas_op, new_value) == 60, "Zig CasOp.new");
_Static_assert(RURAL_GROVE_ABI_VERSION == 1u, "legacy macro");
_Static_assert(RURAL_GROVE_ADAPTER == 8 && RURAL_GROVE_WRONG_NODE == 11, "busy versus wrong-node refusal");
_Static_assert(RURAL_GROVE_REDACTED == 9 && RURAL_GROVE_CORRUPT == 10, "typed errors");
#define U(s) ((const uint8_t *)(s))
#define OK(expr) do { int rc_ = (expr); if (rc_ != 0) { fprintf(stderr, "%s:%d %s -> %d\n", __FILE__, __LINE__, #expr, rc_); abort(); } } while (0)
static void freebuf(rural_grove_buf *b) { rural_grove_buf_free(*b); *b = (rural_grove_buf){0}; }
struct scan_walk {
    uint32_t kind;
    uint64_t generation;
    size_t key_len;
    uint8_t key[512];
};
static uint32_t u32le(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void scan_page(rural_grove_engine *e, struct scan_walk *walk,
                      const uint8_t *expected, size_t expected_len, int32_t expected_more) {
    rural_grove_buf b = {0};
    int32_t more = -1;
    uint64_t previous = walk->generation;
    OK(rural_grove_scan(e, walk->kind, walk->key_len ? walk->key : NULL, walk->key_len,
                        1, &walk->generation, &b, &more));
    assert(walk->generation && (!previous || walk->generation == previous));
    assert(more == expected_more && b.ptr && b.len >= 8);
    size_t key_len = u32le(b.ptr);
    assert(key_len == expected_len && key_len <= sizeof(walk->key) && key_len <= b.len - 8);
    assert(!memcmp(b.ptr + 4, expected, key_len));
    size_t value_len = u32le(b.ptr + 4 + key_len);
    assert(value_len == b.len - 8 - key_len); /* exactly one complete row */
    if (walk->kind == 1) assert(value_len == RURAL_GROVE_HASH_LEN);
    memcpy(walk->key, b.ptr + 4, key_len);
    walk->key_len = key_len;
    freebuf(&b);
}
static void refuse_and_restart(rural_grove_engine *e, struct scan_walk *walk) {
    uint8_t sentinel = 0, err[512];
    rural_grove_buf b = {&sentinel, 1};
    int32_t more = 1;
    uint64_t saved = walk->generation;
    assert(rural_grove_scan(e, walk->kind, walk->key, walk->key_len, 1,
                            &walk->generation, &b, &more) == RURAL_GROVE_ADAPTER);
    size_t n = rural_grove_last_error(e, err, sizeof(err));
    assert(n == sizeof("ScanChanged") - 1 && !memcmp(err, "ScanChanged", n));
    assert(walk->generation == saved && b.ptr == NULL && b.len == 0 && more == 0);
    freebuf(&b);
    walk->generation = 0;
    walk->key_len = 0;
}
static int compare_hashes(const void *a, const void *b) {
    return memcmp(a, b, RURAL_GROVE_HASH_LEN);
}
static void blob_walk(rural_grove_engine *e, uint8_t hello[34]) {
    uint8_t keys[3][RURAL_GROVE_HASH_LEN];
    OK(rural_grove_map_empty(e, keys[0])); /* published during open */
    OK(rural_grove_arena_put(e, NULL, 0, keys[1]));
    qsort(keys, 2, sizeof(keys[0]), compare_hashes);
    struct scan_walk walk = {.kind = 3};
    scan_page(e, &walk, keys[0], sizeof(keys[0]), 1);
    OK(rural_grove_arena_put(e, U("hello"), 5, hello));
    refuse_and_restart(e, &walk);
    memcpy(keys[2], hello, sizeof(keys[2]));
    qsort(keys, 3, sizeof(keys[0]), compare_hashes);
    for (size_t i = 0; i < 3; ++i) scan_page(e, &walk, keys[i], sizeof(keys[i]), i < 2);
}
static void append_receipt(rural_grove_engine *e, const char *node) {
    rural_grove_buf b = {0};
    OK(rural_grove_log_append(e, U(node), strlen(node), U("t"), 1, U("2026-11-06T00:00:00Z"), 20, U("{}"), 2, &b));
    freebuf(&b);
}
static void node_and_proof_walks(const char *parent) {
    char dir[8192], path[8192];
    int len = snprintf(dir, sizeof(dir), "%s/scan.XXXXXX", parent);
    assert(len > 0 && (size_t)len < sizeof(dir) && mkdtemp(dir));
    rural_grove_engine *e = NULL;
    OK(rural_grove_open_v1(U(dir), strlen(dir), U("local"), 5, &e));
    append_receipt(e, "local");
    append_receipt(e, "peer");
    struct scan_walk nodes = {.kind = 2};
    scan_page(e, &nodes, U("local"), 5, 1);
    append_receipt(e, "early");
    refuse_and_restart(e, &nodes);
    scan_page(e, &nodes, U("early"), 5, 1);
    scan_page(e, &nodes, U("local"), 5, 1);
    scan_page(e, &nodes, U("peer"), 4, 0);
    rural_grove_close(e);

    /* Reopen repairs both private tails and commits local audit receipts 2 and 3. */
    const char *damaged_nodes[] = {"early", "peer"};
    for (size_t i = 0; i < 2; ++i) {
        len = snprintf(path, sizeof(path), "%s/log/%s/seg-000001.log", dir, damaged_nodes[i]);
        assert(len > 0 && (size_t)len < sizeof(path));
        int fd = open(path, O_WRONLY | O_APPEND);
        assert(fd >= 0 && write(fd, "torn", 4) == 4 && fsync(fd) == 0 && close(fd) == 0);
    }
    OK(rural_grove_open_v1(U(dir), strlen(dir), U("local"), 5, &e));
    const uint8_t seq2[8] = {[7] = 2}, seq3[8] = {[7] = 3};
    struct scan_walk proofs = {.kind = 4};
    scan_page(e, &proofs, seq2, sizeof(seq2), 1);
    append_receipt(e, "local"); /* Ordinary receipt 4 invalidates the walk without adding a proof. */
    refuse_and_restart(e, &proofs);
    scan_page(e, &proofs, seq2, sizeof(seq2), 1);
    scan_page(e, &proofs, seq3, sizeof(seq3), 0);
    rural_grove_close(e);
}
static int contains(rural_grove_buf b, const char *s) {
    size_t n = strlen(s);
    for (size_t i = 0; i + n <= b.len; ++i) if (memcmp(b.ptr + i, s, n) == 0) return 1;
    return 0;
}
static size_t fds(void) {
#ifdef __linux__
    DIR *d = opendir("/proc/self/fd"); assert(d);
    size_t n = 0; while (readdir(d)) ++n; closedir(d); return n;
#else
    return 0;
#endif
}
static pthread_mutex_t call_lock = PTHREAD_MUTEX_INITIALIZER;
static void *worker(void *arg) {
    rural_grove_engine *e = arg;
    for (int i = 0; i < 50; ++i) {
        pthread_mutex_lock(&call_lock);
        rural_grove_buf b = {0}; uint8_t err[512];
        assert(rural_grove_scan(e, 99, NULL, 0, 1, &(uint64_t){0}, &b, &(int32_t){0}) == 3);
        size_t n = rural_grove_last_error(e, err, sizeof(err));
        assert(n == strlen("InvalidScan") && memcmp(err, "InvalidScan", n) == 0);
        freebuf(&b);
        pthread_mutex_unlock(&call_lock);
    }
    return NULL;
}
static void damage(const char *path, const char *bytes) {
    FILE *f = fopen(path, "wb"); assert(f); assert(fwrite(bytes, 1, strlen(bytes), f) == strlen(bytes)); assert(fclose(f) == 0);
}
static void substrate_tier_paths(const char *parent) {
    char dir[4096], child[4096];
    int len = snprintf(dir, sizeof(dir), "%s/tier.XXXXXX", parent);
    assert(len > 0 && (size_t)len < sizeof(dir));
    assert(mkdtemp(dir));

    int32_t tier = -1;
    OK(rural_grove_substrate_tier(U(dir), strlen(dir), &tier));
    /* The ABI probes on 64-bit Linux, and this caller requires 64 bits. */
#ifdef __linux__
    assert(tier == RURAL_GROVE_TIER_COLD || tier == RURAL_GROVE_TIER_HOT);
#else
    assert(tier == RURAL_GROVE_TIER_UNKNOWN);
#endif

    len = snprintf(child, sizeof(child), "%s/missing", dir);
    assert(len > 0 && (size_t)len < sizeof(child));
    tier = -1;
    assert(rural_grove_substrate_tier(U(child), (size_t)len, &tier) == RURAL_GROVE_NOT_FOUND);
    assert(tier == RURAL_GROVE_TIER_UNKNOWN);

    len = snprintf(child, sizeof(child), "%s/file\n\x1b\"", dir);
    assert(len > 0 && (size_t)len < sizeof(child));
    int fd = open(child, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && close(fd) == 0);
    tier = -1;
    assert(rural_grove_substrate_tier(U(child), (size_t)len, &tier) == RURAL_GROVE_INVALID_PATH);
    assert(tier == RURAL_GROVE_TIER_UNKNOWN);

    tier = -1;
    assert(rural_grove_substrate_tier(NULL, 0, &tier) == RURAL_GROVE_INVALID_PATH);
    assert(tier == RURAL_GROVE_TIER_UNKNOWN);
    assert(unlink(child) == 0 && rmdir(dir) == 0);
    puts("ABI 1.5: 4 substrate tier cases passed");
}
static void blobpath(char *out, size_t cap, const char *dir, const uint8_t h[34]) {
    char hex[69]; for (int i = 0; i < 34; ++i) snprintf(hex + i*2, 3, "%02x", h[i]);
    assert(snprintf(out, cap, "%s/arena/%.2s/%s", dir, hex + 4, hex) > 0);
}
/* Serialize paths, types, modes and bytes, excluding access/modification times.
 * Refusal must preserve opaque embedder contents as well as engine data. */
static void snapshot(FILE *out, const char *path) {
    struct stat st; assert(lstat(path, &st) == 0);
    assert(fprintf(out, "%s %lo\n", path, (unsigned long)st.st_mode) > 0);
    if (S_ISDIR(st.st_mode)) {
        struct dirent **entries;
        int n = scandir(path, &entries, NULL, alphasort); assert(n >= 0);
        for (int i = 0; i < n; ++i) {
            const char *name = entries[i]->d_name;
            if (strcmp(name, ".") && strcmp(name, "..")) {
                char child[8192]; int len = snprintf(child, sizeof(child), "%s/%s", path, name);
                assert(len > 0 && (size_t)len < sizeof(child)); snapshot(out, child);
            }
            free(entries[i]);
        }
        free(entries);
    } else if (S_ISREG(st.st_mode)) {
        assert(fprintf(out, "%lld\n", (long long)st.st_size) > 0);
        FILE *in = fopen(path, "rb"); assert(in);
        int c; while ((c = fgetc(in)) != EOF) assert(fputc(c, out) != EOF);
        assert(!ferror(in) && fclose(in) == 0);
    } else {
        assert(S_ISLNK(st.st_mode)); char target[8192];
        ssize_t n = readlink(path, target, sizeof(target)); assert(n > 0 && (size_t)n < sizeof(target));
        assert(fwrite(target, 1, (size_t)n, out) == (size_t)n);
    }
}
static void unchanged(FILE *before, const char *path) {
    FILE *after = tmpfile(); assert(after); snapshot(after, path);
    rewind(before); rewind(after);
    int a, b;
    do { a = fgetc(before); b = fgetc(after); assert(a == b); } while (a != EOF);
    assert(!ferror(before) && !ferror(after)); assert(fclose(after) == 0);
}
static void unmarked_refusals(const char *parent) {
    size_t before_fds = fds();
    for (int with_lock = 0; with_lock < 2; ++with_lock) {
        for (int shape = 0; shape < 5; ++shape) {
            char path[8192], file[8192];
            snprintf(path, sizeof(path), "%s/unmarked-%d-%d", parent, with_lock, shape);
            assert(mkdir(path, 0750) == 0);
            if (with_lock) { snprintf(file, sizeof(file), "%s/LOCK", path); damage(file, "retained fence"); }
            snprintf(file, sizeof(file), "%s/.embedder", path); assert(mkdir(file, 0700) == 0);
            snprintf(file, sizeof(file), "%s/.embedder/opaque", path); damage(file, "opaque bytes");
            assert(chmod(file, 0400) == 0);
            snprintf(file, sizeof(file), "%s/.embedder/link", path); assert(symlink("missing", file) == 0);
            snprintf(file, sizeof(file), "%s/%s", path,
                     shape == 0 ? "unknown" : shape == 1 ? "FORMAT.next" : shape == 2 ? "log" : shape == 3 ? "GROVE" : ".cli-lock");
            if (shape == 2) {
                assert(mkdir(file, 0700) == 0);
                snprintf(file, sizeof(file), "%s/log/heads.bin", path); damage(file, "legacy heads");
            } else damage(file, "retain these bytes");
            /* A bare torn intent cannot justify creating a fence. With an
             * existing fence it is retryable, so add unknown data to refuse. */
            if (with_lock && shape == 1) {
                snprintf(file, sizeof(file), "%s/unknown", path); damage(file, "retain too");
            }
            FILE *before = tmpfile(); assert(before); snapshot(before, path);
            for (int compat = 0; compat < 2; ++compat) {
                rural_grove_engine *e = NULL;
                int rc = compat ? rural_grove_open(U(path), strlen(path), &e)
                                : rural_grove_open_v1(U(path), strlen(path), U("local"), 5, &e);
                assert(rc == RURAL_GROVE_CORRUPT && !e); unchanged(before, path);
            }
            if (with_lock) {
                snprintf(file, sizeof(file), "%s/LOCK", path);
                int fd = open(file, O_RDWR); assert(fd >= 0);
                assert(flock(fd, LOCK_EX | LOCK_NB) == 0); assert(close(fd) == 0);
            }
            assert(fclose(before) == 0);
        }
    }
    assert(fds() == before_fds);
    puts("ABI 1.4: 10 unmarked fixtures, 20 unchanged refusals; no fence or descriptor leaks");
}
static void held_bootstrap(const char *parent) {
    char path[8192], file[8192];
    snprintf(path, sizeof(path), "%s/held-bootstrap", parent); assert(mkdir(path, 0700) == 0);
    snprintf(file, sizeof(file), "%s/LOCK", path);
    int fd = open(file, O_CREAT | O_RDWR, 0600); assert(fd >= 0);
    assert(flock(fd, LOCK_EX | LOCK_NB) == 0);
    for (int stage = 0; stage < 3; ++stage) {
        if (stage == 1) { snprintf(file, sizeof(file), "%s/FORMAT.next", path); damage(file, "torn intent"); }
        if (stage == 2) { snprintf(file, sizeof(file), "%s/arena", path); assert(mkdir(file, 0700) == 0); }
        FILE *before = tmpfile(); assert(before); snapshot(before, path);
        rural_grove_engine *e = NULL;
        assert(rural_grove_open_v1(U(path), strlen(path), U("local"), 5, &e) == RURAL_GROVE_ADAPTER && !e);
        assert(rural_grove_open(U(path), strlen(path), &e) == RURAL_GROVE_ADAPTER && !e);
        unchanged(before, path); assert(fclose(before) == 0);
    }
    assert(close(fd) == 0);
    puts("ABI 1.4: 6 held-bootstrap opens return busy, never Corrupt; unchanged fixtures");
}
struct open_race {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    const char *path;
    int ready, done, codes[2];
};
struct open_arg { struct open_race *race; int index; };
static void *open_worker(void *arg_) {
    struct open_arg *arg = arg_;
    struct open_race *r = arg->race;
    pthread_mutex_lock(&r->mutex);
    ++r->ready; pthread_cond_broadcast(&r->changed);
    while (r->ready != 2) pthread_cond_wait(&r->changed, &r->mutex);
    pthread_mutex_unlock(&r->mutex);
    rural_grove_engine *e = NULL;
    int rc = rural_grove_open_v1(U(r->path), strlen(r->path), U("local"), 5, &e);
    assert((rc == 0 && e) || (rc == 8 && !e));
    pthread_mutex_lock(&r->mutex);
    r->codes[arg->index] = rc;
    ++r->done; pthread_cond_broadcast(&r->changed);
    /* The winner holds its handle until both opens have returned. */
    while (r->done != 2) pthread_cond_wait(&r->changed, &r->mutex);
    pthread_mutex_unlock(&r->mutex);
    rural_grove_close(e);
    return NULL;
}
static void concurrent_opens(const char *parent) {
    for (int round = 0; round < 25; ++round) {
        char path[8192]; snprintf(path, sizeof(path), "%s/open-race-%d", parent, round);
        assert(mkdir(path, 0700) == 0);
        struct open_race race = {.mutex=PTHREAD_MUTEX_INITIALIZER, .changed=PTHREAD_COND_INITIALIZER, .path=path};
        struct open_arg args[2] = {{&race, 0}, {&race, 1}};
        pthread_t threads[2];
        for (int i=0;i<2;++i) assert(!pthread_create(&threads[i], NULL, open_worker, &args[i]));
        for (int i=0;i<2;++i) assert(!pthread_join(threads[i], NULL));
        assert((race.codes[0] == 0 && race.codes[1] == 8) || (race.codes[0] == 8 && race.codes[1] == 0));
        pthread_cond_destroy(&race.changed); pthread_mutex_destroy(&race.mutex);
        rural_grove_engine *e = NULL;
        OK(rural_grove_open(U(path), strlen(path), &e)); rural_grove_close(e);
    }
    puts("ABI 1.4: 25 concurrent empty-directory open pairs: one success, one busy (8)");
}
/* Two pipes keep the child alive with the inherited open description until
 * after parent close and reopen. The retained child only uses pipes; the
 * separate busy probe exits before the close/reopen test. No sleeps or exec. */
static void inherited_lock_lifetime(const char *parent) {
    for (int mode = 0; mode < 3; ++mode) {
        char path[8192], distinct[8192];
        snprintf(path, sizeof(path), "%s/lock-lifetime-%d", parent, mode);
        snprintf(distinct, sizeof(distinct), "%s/lock-distinct-%d", parent, mode);
        rural_grove_engine *e = NULL, *other = NULL;
        if (mode != 2) {
            OK(rural_grove_open_v1(U(path), strlen(path), U("local"), 5, &e));
            if (mode == 1) { rural_grove_close(e); e = NULL; }
        }
        if (mode != 0) OK(rural_grove_open(U(path), strlen(path), &e));
        assert(rural_grove_open(U(path), strlen(path), &other) == RURAL_GROVE_ADAPTER && !other);
        OK(rural_grove_open_v1(U(distinct), strlen(distinct), U("local"), 5, &other));
        rural_grove_close(other); other = NULL;
        /* A separate process must also see busy while the parent owns it. */
        pid_t probe = fork(); assert(probe >= 0);
        if (probe == 0) {
            rural_grove_engine *blocked = NULL;
            int rc = rural_grove_open(U(path), strlen(path), &blocked);
            _exit(rc == RURAL_GROVE_ADAPTER && !blocked ? 0 : 1);
        }
        int status = 0; assert(waitpid(probe, &status, 0) == probe);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        int ready[2], release[2]; assert(pipe(ready) == 0 && pipe(release) == 0);
        pid_t child = fork(); assert(child >= 0);
        if (child == 0) {
            close(ready[0]); close(release[1]);
            char byte = 'r';
            if (write(ready[1], &byte, 1) != 1 || read(release[0], &byte, 1) != 1) _exit(2);
            _exit(0);
        }
        close(ready[1]); close(release[0]);
        char byte; assert(read(ready[0], &byte, 1) == 1);
        rural_grove_close(e); e = NULL;
        /* Child still retains both LOCK and (legacy mode) owner.lock. */
        if (mode == 0) OK(rural_grove_open_v1(U(path), strlen(path), U("local"), 5, &e));
        else OK(rural_grove_open(U(path), strlen(path), &e));
        assert(write(release[1], "x", 1) == 1);
        close(ready[0]); close(release[1]);
        assert(waitpid(child, &status, 0) == child);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        assert(rural_grove_open(U(path), strlen(path), &other) == RURAL_GROVE_ADAPTER && !other);
        rural_grove_close(e); e = NULL;
        OK(rural_grove_open(U(path), strlen(path), &e)); rural_grove_close(e);
    }
    puts("ABI 1.4: 3 inherited-descriptor close/reopen cases; per-root, same/cross-process busy");
}
int main(int argc, char **argv) {
    assert(argc == 2); const char *dir = argv[1]; size_t len = strlen(dir);
    assert(rural_grove_abi_version() == RURAL_GROVE_ABI_VERSION_FULL);
    char race_parent[8192]; snprintf(race_parent, sizeof(race_parent), "%s-races", dir);
    assert(mkdir(race_parent, 0700) == 0);
    unmarked_refusals(race_parent); held_bootstrap(race_parent); concurrent_opens(race_parent);
    inherited_lock_lifetime(race_parent);
    node_and_proof_walks(race_parent);
    char embedder[8192];
    snprintf(embedder, sizeof(embedder), "%s/.embedder", dir); assert(mkdir(embedder, 0700) == 0);
    snprintf(embedder, sizeof(embedder), "%s/.embedder/arbitrary", dir); damage(embedder, "opaque embedder bytes");
    rural_grove_engine *e = NULL, *other = NULL;
    assert(rural_grove_open_v1(NULL, 1, U("local"), 5, &e) == 3 && e == NULL);
    assert(rural_grove_open_v1(U(dir), len, NULL, 0, &e) == 3 && e == NULL);
    OK(rural_grove_open_v1(U(dir), len, U("local"), 5, &e)); assert(e);
    assert(rural_grove_open_v1(U(dir), len, U("local"), 5, &other) == 8 && other == NULL);
    rural_grove_buf b = {0}; uint8_t hash[34], ct[34], dest[34], empty[34], root[34], leaf[48] = {0}, got[48], current[34];
    int32_t found = 0, more = 0; uint64_t n = 0, fork = 0, gen = 0;
    blob_walk(e, hash);
    OK(rural_grove_arena_has(e, hash, &found)); assert(found == 1);
    OK(rural_grove_arena_get(e, hash, 1, 0, 0, &b)); assert(b.len == 5 && !memcmp(b.ptr, "hello", 5)); freebuf(&b);
    OK(rural_grove_arena_put_sealed(e, U("secret"), 6, U("key"), 3, 64, ct));
    OK(rural_grove_arena_sealed_meta(e, ct, &found, &n, &b)); assert(found && n == 64 && b.len == 3); freebuf(&b);
    OK(rural_grove_arena_put(e, U("plain"), 5, dest));
    assert(rural_grove_arena_redact(e, dest, dest) == RURAL_GROVE_IMMUTABLE);
    assert(rural_grove_arena_redact(e, dest, hash) == RURAL_GROVE_IMMUTABLE);
    OK(rural_grove_arena_redact(e, dest, ct));
    assert(rural_grove_arena_get(e, dest, 1, 0, 0, &b) == 9 && b.ptr == NULL); freebuf(&b);
    OK(rural_grove_arena_import_redaction(e, dest, ct));
    dest[3] ^= 42; /* well-formed, absent content address */
    OK(rural_grove_arena_import_redaction(e, dest, ct));
    OK(rural_grove_arena_import_redaction(e, dest, ct));
    assert(rural_grove_arena_get(e, dest, 1, 0, 0, &b) == 9); freebuf(&b);
    assert(rural_grove_arena_import_redaction(e, hash, ct) == 2);
    OK(rural_grove_map_empty(e, empty));
    OK(rural_grove_map_fork(e, empty, &fork));
    memcpy(leaf + 1, hash, 34); leaf[35] = 0xa4; leaf[36] = 0x81; /* 0100644 */
    OK(rural_grove_map_set(e, fork, U("d/a"), 3, leaf));
    OK(rural_grove_map_get(e, fork, U("d/a"), 3, &found, got)); assert(found && !memcmp(got, leaf, 48));
    OK(rural_grove_map_list(e, fork, U("d"), 1, &b)); assert(b.len == 53); freebuf(&b);
    OK(rural_grove_map_list_entries(e, fork, NULL, 0, &b)); assert(b.len == 6 && b.ptr[0] == 1); freebuf(&b);
    OK(rural_grove_map_seal(e, fork, root));
    OK(rural_grove_map_get_sealed(e, root, U("d/a"), 3, &found, got)); assert(found);
    OK(rural_grove_map_len(e, root, &n)); assert(n == 1);
    OK(rural_grove_map_diff(e, empty, root, &b)); assert(b.len > 0); freebuf(&b);
    OK(rural_grove_map_fork(e, root, &fork)); OK(rural_grove_map_drop(e, fork));
    append_receipt(e, "local");
    OK(rural_grove_log_head(e, U("local"), 5, &n)); assert(n == 1);
    OK(rural_grove_log_read(e, U("local"), 5, 1, 10, &b)); assert(b.len > 0);
    OK(rural_grove_log_import(e, U("local"), 5, b.ptr, b.len, &n)); assert(n == 1); freebuf(&b);
    assert(rural_grove_log_import(e, U("local"), 5, U("bad"), 3, &n) == 5 && n == 0);
    OK(rural_grove_log_import(e, U("local"), 5, NULL, 0, &n));
    OK(rural_grove_cas(e, U("key"), 3, NULL, hash, &found, current));
    OK(rural_grove_get_key(e, U("key"), 3, &found, current)); assert(found);
    /* Input and output alias. */
    OK(rural_grove_cas(e, U("key"), 3, current, root, &found, current));
    rural_grove_cas_op op = {.key=U("key"), .key_len=3, .has_expected=1, .has_new=0}; memcpy(op.expected, root, 34);
    OK(rural_grove_cas_all(e, &op, 1, &n, &found, current));
    OK(rural_grove_cas(e, U("a"), 1, NULL, root, &found, current));
    OK(rural_grove_cas(e, U("z"), 1, NULL, root, &found, current));
    struct scan_walk cas = {.kind = 1};
    scan_page(e, &cas, U("a"), 1, 1);
    const uint8_t hostile[] = {'\n', 0x1b, '"'};
    OK(rural_grove_cas(e, hostile, sizeof(hostile), NULL, root, &found, current));
    refuse_and_restart(e, &cas);
    scan_page(e, &cas, hostile, sizeof(hostile), 1);
    scan_page(e, &cas, U("a"), 1, 1);
    scan_page(e, &cas, U("z"), 1, 0);
    puts("ABI 1.4: 4 interrupted scan walks refused and restarted to exhaustion");
    OK(rural_grove_arena_put(e, U("mutate"), 6, hash));
    for (uint32_t kind = 1; kind <= 4; ++kind) {
        uint64_t generation = 0;
        OK(rural_grove_scan(e, kind, NULL, 0, 1024, &generation, &b, &more));
        assert(generation && more == 0);
        freebuf(&b);
    }
    assert(rural_grove_scan(e, 3, NULL, 0, 0, &gen, &b, &more) == 3);
    assert(rural_grove_scan(e, 3, NULL, 0, 1025, &gen, &b, &more) == 3);
    assert(rural_grove_scan(e, 3, NULL, 2, 1, &gen, &b, &more) == 3);
    OK(rural_grove_checkpoint(e));
    /* ABI 1.5: tier query, barrier, sync mode (SOFT refused, handle unchanged). */
    substrate_tier_paths(race_parent);
    OK(rural_grove_barrier(e));
    OK(rural_grove_sync_mode(e, RURAL_GROVE_SYNC_HARD));
    assert(rural_grove_sync_mode(e, RURAL_GROVE_SYNC_SOFT) == 3);
    assert(rural_grove_sync_mode(e, 7u) == 3);
    OK(rural_grove_barrier(e));
    /* ABI 1.6: shared read-only open beside the live writer (RS-03), change notification (RS-04). */
    {
        rural_grove_engine *ro = NULL; int32_t flag = -1, fd = -1; uint64_t w_head = 0, r_head = 0, g0 = 0, g1 = 0;
        uint8_t ro_empty[34], w_empty[34];
        assert(rural_grove_open_read(NULL, 1, &ro) == 3 && ro == NULL);
        OK(rural_grove_open_read(U(dir), len, &ro)); assert(ro);
        OK(rural_grove_is_read_only(ro, &flag)); assert(flag == 1);
        assert(rural_grove_open_v1(U(dir), len, U("local"), 5, &other) == 8 && other == NULL); /* RO-6 */
        { rural_grove_engine *ro2 = NULL; OK(rural_grove_open_read(U(dir), len, &ro2)); rural_grove_close(ro2); }
        OK(rural_grove_is_read_only(e, &flag)); assert(flag == 0);
        OK(rural_grove_map_empty(ro, ro_empty)); OK(rural_grove_map_empty(e, w_empty)); assert(!memcmp(ro_empty, w_empty, 34));
        uint8_t rs03[34]; OK(rural_grove_arena_put(e, U("rs03"), 4, rs03));
        OK(rural_grove_arena_get(ro, rs03, 1, 0, 0, &b)); assert(b.len == 4 && !memcmp(b.ptr, "rs03", 4)); freebuf(&b);
        OK(rural_grove_log_head(e, U("local"), 5, &w_head)); OK(rural_grove_log_head(ro, U("local"), 5, &r_head)); assert(w_head == r_head);
        assert(rural_grove_arena_put(ro, U("x"), 1, dest) == RURAL_GROVE_IMMUTABLE);
        assert(rural_grove_checkpoint(ro) == RURAL_GROVE_IMMUTABLE);
        assert(rural_grove_barrier(ro) == RURAL_GROVE_IMMUTABLE);
        assert(rural_grove_sync_mode(ro, RURAL_GROVE_SYNC_HARD) == RURAL_GROVE_IMMUTABLE);
        assert(rural_grove_map_fork(ro, w_empty, &fork) == RURAL_GROVE_IMMUTABLE && fork == 0);
        assert(rural_grove_log_append(ro, U("local"), 5, U("t"), 1, U("2026-11-06T00:00:00Z"), 20, U("{}"), 2, &b) == RURAL_GROVE_IMMUTABLE); freebuf(&b);
        OK(rural_grove_notify_fd(ro, &fd)); assert(fd >= 0);
        OK(rural_grove_notify_drain(ro, &g0));
        OK(rural_grove_log_append(e, U("local"), 5, U("t"), 1, U("2026-11-06T00:00:00Z"), 20, U("{}"), 2, &b)); freebuf(&b);
        struct pollfd pfd = { .fd = fd, .events = POLLIN }; assert(poll(&pfd, 1, 0) == 1);
        OK(rural_grove_notify_drain(ro, &g1)); assert(g1 > g0); assert(poll(&pfd, 1, 0) == 0);
        OK(rural_grove_log_head(ro, U("local"), 5, &r_head)); assert(r_head == w_head); /* RO-3: stable view */
        OK(rural_grove_refresh(ro, &g0)); assert(g0 >= g1);
        OK(rural_grove_log_head(ro, U("local"), 5, &r_head)); assert(r_head == w_head + 1);
        OK(rural_grove_refresh(e, &g0));
        /* ABI 1.6: RS-08 open report and RS-11 stats on both handle kinds. */
        OK(rural_grove_open_report(e, &b)); assert(contains(b, "\"read_only\":false") && contains(b, "\"abi\":65545")); freebuf(&b);
        OK(rural_grove_open_report(ro, &b)); assert(contains(b, "\"read_only\":true")); freebuf(&b);
        OK(rural_grove_stats(e, 0, &b)); assert(contains(b, "\"since_open\"")); freebuf(&b);
        OK(rural_grove_stats(e, 1, &b)); assert(contains(b, "\"space\"")); freebuf(&b);
        OK(rural_grove_stats(ro, 0, &b)); freebuf(&b);
        assert(rural_grove_stats(e, 2, &b) == 3 && !b.ptr);
        close(fd); rural_grove_close(ro);
    }
    /* ABI 1.7 (root-2.4): RS-07 streaming put, RS-06 snapshot, RS-05 reclamation, RS-09 upgrade-copy. */
    {
        rural_grove_put *p = NULL; uint8_t whole[34], streamed[34], ph[34]; int32_t got = -1, rc;
        OK(rural_grove_arena_put(e, U("abi17 stream"), 12, whole));
        OK(rural_grove_arena_put_begin(e, &p)); assert(p);
        OK(rural_grove_arena_put_chunk(p, U("abi17 "), 6));
        OK(rural_grove_arena_put_chunk(p, NULL, 0));
        OK(rural_grove_arena_put_chunk(p, U("stream"), 6));
        OK(rural_grove_arena_put_finish(p, streamed)); assert(!memcmp(whole, streamed, 34));
        p = NULL; OK(rural_grove_arena_put_begin(e, &p)); assert(p);
        rural_grove_arena_put_abort(p); rural_grove_arena_put_abort(NULL);
        OK(rural_grove_arena_collected(e, whole, &got)); assert(got == 0);
        char snap[8400]; snprintf(snap, sizeof snap, "%s-snap17", dir);
        assert(rural_grove_snapshot(e, U(snap), strlen(snap), NULL, 0, 9, &b) == 3); freebuf(&b);
        rc = rural_grove_snapshot(e, U(snap), strlen(snap), NULL, 0, 0, &b);
        assert((rc == 0 && contains(b, "\"rural-grove-snapshot\"")) || (rc == 8 && !b.ptr)); freebuf(&b);
        assert(rural_grove_reclaim_plan(e, 0, NULL, 0, &b, ph) == 3); freebuf(&b);
        rc = rural_grove_reclaim_plan(e, 1, NULL, 0, &b, ph);
        assert(rc == 0 || rc == 8); freebuf(&b);
        if (rc == 0) { OK(rural_grove_reclaim_apply(e, ph, &b)); freebuf(&b); }
        memset(ph, 0x5a, sizeof ph); assert(rural_grove_reclaim_apply(e, ph, &b) != 0); freebuf(&b);
        assert(rural_grove_upgrade_copy(U(dir), len, U(snap), strlen(snap), NULL, 0, 4, &b) == 3); freebuf(&b);
        puts("ABI 1.7: streaming put, snapshot, reclaim, collected and upgrade-copy names called from C");
    }
    assert(rural_grove_fsck(U(dir), len, 1, &b) == 3 && !b.ptr);
    assert(rural_grove_fsck(U(dir), len, 0, &b) == 8 && contains(b, "refused")); freebuf(&b);
    pthread_t threads[4]; for (int i=0;i<4;++i) assert(!pthread_create(&threads[i], NULL, worker, e));
    for (int i=0;i<4;++i) assert(!pthread_join(threads[i], NULL));
    rural_grove_close(e); e = NULL;
    OK(rural_grove_fsck(U(dir), len, 0, &b)); assert(contains(b, "\"clean\":true") && contains(b, "\"complete\":true"));
    assert(contains(b, "embedder namespace: present, opaque"));
    freebuf(&b);
    const char *unknown_names[] = {"GROVE", ".cli-lock", "owner.lock"};
    for (size_t i = 0; i < sizeof(unknown_names) / sizeof(unknown_names[0]); ++i) {
        snprintf(embedder, sizeof(embedder), "%s/%s", dir, unknown_names[i]);
        damage(embedder, i == 2 ? "" : "embedder metadata");
        assert(chmod(embedder, 0600) == 0);
        FILE *before_fsck = tmpfile(); assert(before_fsck); snapshot(before_fsck, dir);
        assert(rural_grove_fsck(U(dir), len, 0, &b) == RURAL_GROVE_ADAPTER);
        assert(contains(b, unknown_names[i]) && contains(b, "unsupported object class"));
        assert(contains(b, "\"category\":\"unsupported\"") && contains(b, "\"severity\":\"error\""));
        assert(contains(b, "\"clean\":false") && contains(b, "\"complete\":false")); freebuf(&b);
        unchanged(before_fsck, dir); assert(fclose(before_fsck) == 0);
        assert(unlink(embedder) == 0);
    }
    puts("ABI 1.4: GROVE, .cli-lock and empty 0600 owner.lock are unchanged unknown-entry fsck refusals");
    snprintf(embedder, sizeof(embedder), "%s/unknown-root-file", dir); damage(embedder, "unknown");
    assert(rural_grove_fsck(U(dir), len, 0, &b) == RURAL_GROVE_ADAPTER);
    assert(contains(b, "unsupported object class") && contains(b, "\"clean\":false")); freebuf(&b);
    assert(unlink(embedder) == 0);
    OK(rural_grove_open(U(dir), len, &e)); /* derives identity from valid FORMAT */
    OK(rural_grove_log_head(e, U("local"), 5, &n)); assert(n == 2); /* +1: the ABI 1.6 notify append */
    assert(rural_grove_arena_get(e, dest, 1, 0, 0, &b) == 9); freebuf(&b);
    OK(rural_grove_map_get_sealed(e, root, U("d/a"), 3, &found, got)); assert(found);
    rural_grove_close(e); e = NULL;
    size_t before = fds();
    for (int i=0;i<100;++i) { OK(rural_grove_open_v1(U(dir),len,U("local"),5,&e)); rural_grove_close(e); }
    assert(before == fds()); e = NULL;
    assert(rural_grove_open_v1(U(dir),len,U("other"),5,&e) == RURAL_GROVE_WRONG_NODE && !e);
    OK(rural_grove_open_v1(U(dir),len,U("local"),5,&e));
    char path[8192]; blobpath(path,sizeof(path),dir,hash); damage(path,"bad");
    assert(rural_grove_arena_get(e,hash,1,0,0,&b) == 10 && !b.ptr);
    blobpath(path,sizeof(path),dir,root); damage(path,"bad");
    assert(rural_grove_map_len(e,root,&n) == 10 && n == 0);
    /* Hash-valid malformed tree. */
    OK(rural_grove_arena_put(e,U("invalid tree"),12,hash));
    assert(rural_grove_map_len(e,hash,&n) == 10);
    rural_grove_close(e); e = NULL;
    assert(rural_grove_fsck(U(dir),len,0,&b) == 10 && contains(b,"corrupt")); freebuf(&b);
    snprintf(path,sizeof(path),"%s/log/heads.bin",dir); damage(path,"bad");
    before = fds();
    for (int i=0;i<50;++i) { assert(rural_grove_open(U(dir),len,&e) == 10 && !e); }
    assert(before == fds());
    rural_grove_close(NULL);
    puts("ABI 1.6: all 44 names, layouts, corruption/open, aliasing, scans, ownership, threads and fd checks passed");
    return 0;
}
