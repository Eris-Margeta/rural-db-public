#define _POSIX_C_SOURCE 200809L
/* One invocation is one fresh process. Include admission, first head and history. */
#include "rural_grove.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static long long ns(void) {
    struct timespec t; if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(2);
    return (long long)t.tv_sec * 1000000000 + t.tv_nsec;
}
static int fds(void) {
    DIR *d = opendir("/proc/self/fd"); if (!d) exit(2);
    int n = 0; while (readdir(d)) ++n; closedir(d); return n;
}

/* Receipt record layout: see src/storage/receipt_log.zig. */
static int first_receipt(rural_grove_buf b) {
    static const uint8_t seq_one[8] = {1};
    static const uint8_t genesis[RURAL_GROVE_HASH_LEN] = {0x12, 0x20};
    const size_t header = sizeof seq_one + 2 * RURAL_GROVE_HASH_LEN;
    if (!b.ptr || b.len < header || memcmp(b.ptr, seq_one, sizeof seq_one) ||
        memcmp(b.ptr + sizeof seq_one, genesis, sizeof genesis)) return 0;

    const uint8_t *hash = b.ptr + sizeof seq_one + sizeof genesis;
    if (hash[0] != 0x12 || hash[1] != 0x20) return 0;

    const uint8_t *field = b.ptr + header;
    size_t remaining = b.len - header;
    /* Consume kind, at and body using the binary codec's field limit. */
    for (unsigned i = 0; i < 3; ++i) {
        if (remaining < 4) return 0;
        uint32_t len = (uint32_t)field[0] | ((uint32_t)field[1] << 8) |
                       ((uint32_t)field[2] << 16) | ((uint32_t)field[3] << 24);
        field += 4;
        remaining -= 4;
        if (len > (1u << 20) || len > remaining) return 0;
        field += len;
        remaining -= len;
    }
    return remaining == 0;
}

#define CHECK(call) do { int rc = (call); if (rc) { fprintf(stderr, "%s rc=%d\n", #call, rc); return 1; } } while (0)
int main(int argc, char **argv) {
    if (argc != 3 && argc != 4) { fprintf(stderr, "usage: reopen <store> <head> [node-count]\n"); return 2; }
    uint64_t expected = strtoull(argv[2], NULL, 10), head = 0;
    unsigned nodes = argc == 4 ? (unsigned)strtoul(argv[3], NULL, 10) : 1;
    if (!expected || !nodes || rural_grove_abi_version() != RURAL_GROVE_ABI_VERSION_FULL) return 2;
    int before = fds(); rural_grove_engine *e = NULL;
    long long start = ns();
    CHECK(rural_grove_open_v1((const uint8_t *)argv[1], strlen(argv[1]), (const uint8_t *)"local", 5, &e));
    for (unsigned i = 0; i < nodes; ++i) {
        char node[32]; if (i) snprintf(node, sizeof node, "peer%06u", i); else strcpy(node, "local");
        CHECK(rural_grove_log_head(e, (const uint8_t *)node, strlen(node), &head));
        if (head != expected) { fprintf(stderr, "head=%llu expected=%llu\n", (unsigned long long)head, (unsigned long long)expected); return 1; }
        rural_grove_buf b = {0};
        CHECK(rural_grove_log_read(e, (const uint8_t *)node, strlen(node), 1, 1, &b));
        int valid = first_receipt(b);
        rural_grove_buf_free(b);
        if (!valid) {
            fprintf(stderr, "invalid first receipt for %s\n", node);
            rural_grove_close(e);
            return 1;
        }
    }
    long long elapsed = ns() - start;
    struct rusage ru; if (getrusage(RUSAGE_SELF, &ru)) return 2;
    rural_grove_close(e); int after = fds();
    printf("{\"operation\":\"reopen\",\"receipts\":%llu,\"nodes\":%u,\"elapsed_ns\":%lld,\"peak_rss_kib\":%ld,\"fds_before\":%d,\"fds_after\":%d}\n",
           (unsigned long long)expected, nodes, elapsed, ru.ru_maxrss, before, after);
    return after != before || ru.ru_maxrss > 65536;
}
