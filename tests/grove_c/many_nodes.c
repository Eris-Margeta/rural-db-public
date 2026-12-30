/* many_nodes.c: one store with many nodes. Uses only names of ABI 1.6 and later
 * (rural_grove_*), so the same file also runs against older archives.
 *
 * run <store-a> <store-b> <nodes> <ack-file>
 *   Five appends on each node of a; each record goes into b by import, in a shuffled order, then all again. Every
 *   call that returned 0 is written to <ack-file> after it returned. Last line: "done <nodes>".
 *   root-2.5 died here with SIGSEGV after "ok 201": the append after the 204th node made the node map grow.
 * reopen <store> <nodes>
 *   Adds nodes one by one. At every count up to 30, and at the counts beside a growth of the node map: close,
 *   open, append to a node that is already there. A store that holds exactly as many nodes as fit the map must
 *   open and take the append. Last line: "done <nodes>".
 * check <store-a> <store-b> <ack-file>
 *   Opens both stores and reads every acknowledged record back, byte for byte (FNV-1a). Last line:
 *   "kept <records>". Any missing or changed record: exit 1. */
#include "rural_grove.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define U(s) ((const uint8_t *)(s))
#define KIND U("test"), 4
#define AT U("2026-10-25T00:00:00Z"), 20
#define BODY U("{}"), 2
enum { slices = 5, name_cap = 32 };

static int fail(const char *what, int index, int rc) {
    fprintf(stderr, "many_nodes: %s %d rc=%d\n", what, index, rc);
    return 1;
}

static uint64_t fnv(const uint8_t *bytes, size_t len) {
    uint64_t h = 14695981039346656037u;
    for (size_t i = 0; i < len; i++) h = (h ^ bytes[i]) * 1099511628211u;
    return h;
}

static size_t node_name(char out[name_cap], int index) { return (size_t)snprintf(out, name_cap, "n%d", index); }

static int open_store(const char *path, const char *local, rural_grove_engine **out) {
    return rural_grove_open_v1(U(path), strlen(path), U(local), strlen(local), out);
}

static int append(rural_grove_engine *e, int index, rural_grove_buf *record) {
    char node[name_cap];
    size_t n = node_name(node, index);
    return rural_grove_log_append(e, U(node), n, KIND, AT, BODY, record);
}

static int run(char **argv) {
    const int nodes = atoi(argv[4]);
    rural_grove_engine *a = NULL, *b = NULL;
    FILE *acks = fopen(argv[5], "w");
    int rc;
    if (!acks || nodes < 1) return fail("bad arguments", errno, 2);
    setvbuf(acks, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    if ((rc = open_store(argv[2], "a", &a)) || (rc = open_store(argv[3], "b", &b))) return fail("open", 0, rc);
    printf("abi=%#x\n", (unsigned)rural_grove_abi_version());
    for (int i = 0; i < nodes; i++) {
        char node[name_cap];
        const size_t n = node_name(node, i);
        uint8_t all[4096];
        uint64_t sums[slices], head = 0, seen = 0;
        size_t at[slices + 1] = {0};
        for (int k = 0; k < slices; k++) {
            rural_grove_buf r = {0};
            if ((rc = append(a, i, &r))) return fail("append", i, rc);
            if (at[k] + r.len > sizeof all) return fail("record size", i, (int)r.len);
            memcpy(all + at[k], r.ptr, r.len);
            at[k + 1] = at[k] + r.len;
            sums[k] = fnv(r.ptr, r.len);
            rural_grove_buf_free(r);
            fprintf(acks, "a %d %d %llx\n", i, k + 1, (unsigned long long)sums[k]);
        }
        /* Shuffled single records; a gap is refused with 5 (CHAIN_BROKEN). When all are in, one pass repeats them. */
        const int order[slices] = {i % 5, (i + 2) % 5, (i + 4) % 5, (i + 1) % 5, (i + 3) % 5};
        for (int again = 0, pass = 0; pass <= slices && !again; pass++) {
            again = seen == slices;
            for (int k = 0; k < slices; k++) {
                const int s = order[k];
                rc = rural_grove_log_import(b, U(node), n, all + at[s], at[s + 1] - at[s], &head);
                if (rc && rc != 5) return fail("import", i, rc);
                for (; !rc && seen < head; seen++)
                    fprintf(acks, "b %d %d %llx\n", i, (int)seen + 1, (unsigned long long)sums[seen]);
            }
        }
        if (seen != slices) return fail("imported head", i, (int)seen);
        printf("ok %d\n", i);
    }
    rural_grove_close(a);
    rural_grove_close(b);
    if (fclose(acks)) return fail("ack file", 0, errno);
    printf("done %d\n", nodes);
    return 0;
}

/* The map holds 80 % of a power of two and then moves; one count to each side as well. */
static int beside_growth(int count) {
    for (int size = 8; size <= 1 << 20; size *= 2)
        if (abs(count - size * 4 / 5) <= 1) return 1;
    return count <= 30;
}

static int reopen(char **argv) {
    const int nodes = atoi(argv[3]);
    rural_grove_engine *e = NULL;
    int rc;
    setvbuf(stdout, NULL, _IONBF, 0);
    if ((rc = open_store(argv[2], "a", &e))) return fail("open", 0, rc);
    for (int i = 0; i < nodes; i++) {
        rural_grove_buf r = {0};
        uint64_t head = 0;
        if ((rc = append(e, i, &r))) return fail("append to a new node", i, rc);
        rural_grove_buf_free(r);
        if (beside_growth(i + 2)) { /* i + 1 nodes of ours and the local node "a" */
            rural_grove_close(e);
            e = NULL;
            if ((rc = open_store(argv[2], "a", &e))) return fail("open with nodes", i + 2, rc);
        }
        r = (rural_grove_buf){0};
        if ((rc = append(e, 0, &r))) return fail("append to a known node", i, rc);
        rural_grove_buf_free(r);
        if ((rc = rural_grove_log_head(e, U("n0"), 2, &head)) || head != (uint64_t)i + 2)
            return fail("head", (int)head, rc);
        printf("ok %d\n", i);
    }
    rural_grove_close(e);
    printf("done %d\n", nodes);
    return 0;
}

static int check(char **argv) {
    rural_grove_engine *e[2] = {NULL, NULL};
    FILE *acks = fopen(argv[4], "r");
    char store;
    int index, seq, rc, kept = 0;
    unsigned long long sum;
    if (!acks) return fail("ack file", errno, 2);
    if ((rc = open_store(argv[2], "a", &e[0])) || (rc = open_store(argv[3], "b", &e[1]))) return fail("open", 0, rc);
    while (fscanf(acks, " %c %d %d %llx", &store, &index, &seq, &sum) == 4) {
        char node[name_cap];
        const size_t n = node_name(node, index);
        rural_grove_buf r = {0};
        rc = rural_grove_log_read(e[store == 'b'], U(node), n, (uint64_t)seq, 1, &r);
        if (rc || !r.len || fnv(r.ptr, r.len) != sum) return fail("acknowledged record lost, node", index, rc);
        rural_grove_buf_free(r);
        kept++;
    }
    fclose(acks);
    rural_grove_close(e[0]);
    rural_grove_close(e[1]);
    if (!kept) return fail("no acknowledged record in the file", 0, 0);
    printf("kept %d\n", kept);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 6 && !strcmp(argv[1], "run")) return run(argv);
    if (argc == 4 && !strcmp(argv[1], "reopen")) return reopen(argv);
    if (argc == 5 && !strcmp(argv[1], "check")) return check(argv);
    fputs("usage: many_nodes run A B NODES ACKS | reopen STORE NODES | check A B ACKS\n", stderr);
    return 2;
}
