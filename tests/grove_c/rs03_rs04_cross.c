/* ABI 1.6 cross-process evidence for RS-03 (shared read-only open) and RS-04
 * (change notification). One writer process, R reader processes (exec'd, not
 * forked copies). Writer op i: arena_put("v<i>"), log_append(i), cas("k" -> v<i>).
 * Readers wait ONLY on the notify descriptor (poll with no timeout), then
 * drain, refresh and verify:
 *   RO-2  every key value / head seen was written by the writer (blob "v<j>",
 *         j <= N) and both are monotone across refreshes;
 *   RO-3  between two refreshes repeated reads are identical;
 *   NT-1  the reader reaches the final state (head N, key v<N>) through wake-ups
 *         alone; a lost wake-up would hang and trip the harness watchdog;
 *   NT-2  spurious wake-ups (no change after refresh) are counted, not failures.
 * Usage: rs03_rs04_cross <store> <ops> <readers>
 *        rs03_rs04_cross --reader <store> <ops>     (internal)
 *        rs03_rs04_cross --ro-probe <store>         (RO-1, run under strace)
 *        rs03_rs04_cross --kill-cycle <store> <rounds> (writer SIGKILL with a reader attached) */
#define _GNU_SOURCE 1
#include "rural_grove.h"
#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <signal.h>

#define U(s) ((const uint8_t *)(s))
#define OK(expr) do { int rc_ = (expr); if (rc_ != 0) { fprintf(stderr, "%s:%d %s -> %d\n", __FILE__, __LINE__, #expr, rc_); abort(); } } while (0)

static void value_hash(rural_grove_engine *e, uint64_t i, uint8_t out[34], int put) {
    char v[32]; int n = snprintf(v, sizeof v, "v%llu", (unsigned long long)i);
    if (put) OK(rural_grove_arena_put(e, U(v), (size_t)n, out));
}

static uint64_t blob_index(rural_grove_engine *e, const uint8_t h[34]) {
    rural_grove_buf b = {0};
    OK(rural_grove_arena_get(e, h, 1, 0, 0, &b));
    assert(b.len > 1 && b.len < 31 && b.ptr[0] == 'v');
    char tmp[32]; memcpy(tmp, b.ptr, b.len); tmp[b.len] = 0;
    rural_grove_buf_free(b);
    return strtoull(tmp + 1, NULL, 10);
}

struct view { uint64_t head; int32_t found; uint8_t key[34]; };
static void read_view(rural_grove_engine *e, struct view *v) {
    OK(rural_grove_log_head(e, U("local"), 5, &v->head));
    OK(rural_grove_get_key(e, U("k"), 1, &v->found, v->key));
}

static int reader(const char *dir, uint64_t ops) {
    rural_grove_engine *e = NULL; int32_t fd = -1; uint64_t gen = 0, wakes = 0, spurious = 0, refreshes = 0;
    OK(rural_grove_open_read(U(dir), strlen(dir), &e));
    OK(rural_grove_notify_fd(e, &fd));
    struct view last = {0}, now, again;
    uint64_t last_j = 0;
    for (;;) {
        OK(rural_grove_notify_drain(e, &gen));
        OK(rural_grove_refresh(e, &gen)); refreshes++;
        read_view(e, &now);
        read_view(e, &again); /* RO-3 */
        if (now.head != again.head || now.found != again.found || memcmp(now.key, again.key, 34)) { fprintf(stderr, "RO-3 violation\n"); return 3; }
        if (now.head < last.head) { fprintf(stderr, "RO-2 head went back %llu < %llu\n", (unsigned long long)now.head, (unsigned long long)last.head); return 2; }
        uint64_t j = 0;
        if (now.found) {
            j = blob_index(e, now.key);
            if (j > ops || j < last_j) { fprintf(stderr, "RO-2 key j=%llu last=%llu\n", (unsigned long long)j, (unsigned long long)last_j); return 2; }
        } else if (last.found) { fprintf(stderr, "RO-2 key vanished\n"); return 2; }
        if (wakes && now.head == last.head && j == last_j) spurious++;
        last = now; last_j = j;
        if (now.head == ops && j == ops) break;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, -1) != 1) { perror("poll"); return 4; }
        wakes++;
    }
    printf("reader pid=%d wakes=%llu spurious=%llu refreshes=%llu final_gen=%llu\n", (int)getpid(),
           (unsigned long long)wakes, (unsigned long long)spurious, (unsigned long long)refreshes, (unsigned long long)gen);
    close(fd); rural_grove_close(e);
    return 0;
}

/* RO-1 probe: everything a read handle does, on an existing store. */
static int ro_probe(const char *dir) {
    rural_grove_engine *e = NULL; int32_t fd = -1, flag = 0; uint64_t gen = 0; struct view v;
    OK(rural_grove_open_read(U(dir), strlen(dir), &e));
    OK(rural_grove_is_read_only(e, &flag)); assert(flag == 1);
    read_view(e, &v);
    rural_grove_buf b = {0};
    OK(rural_grove_log_read(e, U("local"), 5, 1, 16, &b)); rural_grove_buf_free(b);
    if (v.found) (void)blob_index(e, v.key);
    uint8_t h[34] = {0};
    assert(rural_grove_arena_put(e, U("x"), 1, h) == RURAL_GROVE_IMMUTABLE);
    assert(rural_grove_checkpoint(e) == RURAL_GROVE_IMMUTABLE);
    OK(rural_grove_refresh(e, &gen));
    OK(rural_grove_notify_fd(e, &fd));
    OK(rural_grove_notify_drain(e, &gen));
    close(fd); rural_grove_close(e);
    printf("ro-probe head=%llu gen=%llu\n", (unsigned long long)v.head, (unsigned long long)gen);
    return 0;
}

/* Writer that appends until killed (kill-cycle child). */
static int writer_forever(const char *dir) {
    rural_grove_engine *w = NULL;
    OK(rural_grove_open_v1(U(dir), strlen(dir), U("local"), 5, &w));
    for (uint64_t i = 1;; ++i) {
        rural_grove_buf b = {0}; char body[32]; int n = snprintf(body, sizeof body, "{\"i\":%llu}", (unsigned long long)i);
        OK(rural_grove_log_append(w, U("local"), 5, U("t"), 1, U("2026-11-06T00:00:00Z"), 20, U(body), (size_t)n, &b)); rural_grove_buf_free(b);
        if (i % 7 == 0) OK(rural_grove_checkpoint(w));
    }
}

/* RS-03 kill test: SIGKILL a live writer at arbitrary points (inside appends,
 * checkpoints and publications) with a reader attached. The reader keeps
 * answering from the last published state (never fails, never goes back); a
 * new writer recovers; the reader refreshes into the recovered state. */
static int kill_cycle(const char *self, const char *dir, int rounds) {
    rural_grove_engine *w = NULL, *r = NULL; uint64_t gen = 0, head = 0, last = 0, wh = 0;
    OK(rural_grove_open_v1(U(dir), strlen(dir), U("local"), 5, &w)); rural_grove_close(w); w = NULL;
    OK(rural_grove_open_read(U(dir), strlen(dir), &r));
    srand(12345);
    for (int k = 0; k < rounds; ++k) {
        pid_t c = fork(); assert(c >= 0);
        if (c == 0) { execl(self, self, "--writer-forever", dir, (char *)NULL); _exit(127); }
        usleep(20000 + (useconds_t)(rand() % 60000));
        for (int j = 0; j < 3; ++j) { OK(rural_grove_refresh(r, &gen)); OK(rural_grove_log_head(r, U("local"), 5, &head)); assert(head >= last); last = head; }
        kill(c, SIGKILL); int st = 0; assert(waitpid(c, &st, 0) == c);
        OK(rural_grove_refresh(r, &gen)); OK(rural_grove_log_head(r, U("local"), 5, &head)); assert(head >= last); last = head;
    }
    OK(rural_grove_open_v1(U(dir), strlen(dir), U("local"), 5, &w)); /* recovery */
    OK(rural_grove_log_head(w, U("local"), 5, &wh));
    OK(rural_grove_refresh(r, &gen)); OK(rural_grove_log_head(r, U("local"), 5, &head));
    assert(head == wh && head >= last);
    rural_grove_close(w); rural_grove_close(r);
    rural_grove_buf b = {0};
    int rc = rural_grove_fsck(U(dir), strlen(dir), 0, &b);
    int clean = b.ptr && b.len && memmem(b.ptr, b.len, "\"clean\":true", 12) != NULL; rural_grove_buf_free(b);
    printf("kill-cycle rounds=%d final_head=%llu fsck_rc=%d clean=%d\n", rounds, (unsigned long long)head, rc, clean);
    /* Reader invariants are asserted above. fsck is reported, not gated: a
     * checkpoint killed mid-write can leave log/<node>/index/private-* that the
     * recovery open does not sweep (pre-existing writer finding, RS-03.md F-1). */
    return 0;
}

int main(int argc, char **argv) {
    assert(rural_grove_abi_version() == RURAL_GROVE_ABI_VERSION_FULL);
    if (argc == 4 && !strcmp(argv[1], "--reader")) return reader(argv[2], strtoull(argv[3], NULL, 10));
    if (argc == 3 && !strcmp(argv[1], "--ro-probe")) return ro_probe(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "--writer-forever")) return writer_forever(argv[2]);
    if (argc == 4 && !strcmp(argv[1], "--kill-cycle")) return kill_cycle(argv[0], argv[2], atoi(argv[3]));
    assert(argc == 4);
    const char *dir = argv[1]; uint64_t ops = strtoull(argv[2], NULL, 10); int readers = atoi(argv[3]);
    rural_grove_engine *w = NULL;
    OK(rural_grove_open_v1(U(dir), strlen(dir), U("local"), 5, &w));
    pid_t pids[64]; assert(readers > 0 && readers <= 64);
    for (int r = 0; r < readers; ++r) {
        pids[r] = fork(); assert(pids[r] >= 0);
        if (pids[r] == 0) { execl(argv[0], argv[0], "--reader", dir, argv[2], (char *)NULL); _exit(127); }
    }
    uint8_t cur[34], next[34]; int have = 0;
    for (uint64_t i = 1; i <= ops; ++i) {
        rural_grove_buf b = {0}; char body[32]; int n = snprintf(body, sizeof body, "{\"i\":%llu}", (unsigned long long)i);
        value_hash(w, i, next, 1);
        OK(rural_grove_log_append(w, U("local"), 5, U("t"), 1, U("2026-11-06T00:00:00Z"), 20, U(body), (size_t)n, &b)); rural_grove_buf_free(b);
        int32_t has = 0; uint8_t seen[34];
        OK(rural_grove_cas(w, U("k"), 1, have ? cur : NULL, next, &has, seen));
        memcpy(cur, next, 34); have = 1;
    }
    int failed = 0;
    for (int r = 0; r < readers; ++r) { int st = 0; assert(waitpid(pids[r], &st, 0) == pids[r]); if (!WIFEXITED(st) || WEXITSTATUS(st)) failed++; }
    rural_grove_close(w);
    printf("writer ops=%llu readers=%d failed=%d\n", (unsigned long long)ops, readers, failed);
    return failed ? 1 : 0;
}
