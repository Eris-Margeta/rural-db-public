#include "rural_grove.h"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const uint8_t *dir = (const uint8_t *)argv[2];
    size_t len = strlen(argv[2]);
    if (strcmp(argv[1], "create") == 0) {
        rural_grove_engine *e = NULL;
        int rc = rural_grove_open_v1(dir, len, (const uint8_t *)"i01", 3, &e);
        if (rc) { fprintf(stderr, "open_v1=%d\n", rc); return rc; }
        uint8_t hash[34];
        rc = rural_grove_arena_put(e, (const uint8_t *)"I-01 fresh fixture", 18, hash);
        rural_grove_buf receipt = {0};
        if (!rc) rc = rural_grove_log_append(e, (const uint8_t *)"i01", 3,
            (const uint8_t *)"evidence", 8, (const uint8_t *)"2026-11-06T00:00:00Z", 20,
            (const uint8_t *)"{}", 2, &receipt);
        rural_grove_buf_free(receipt);
        rural_grove_close(e);
        if (rc) return rc;
    } else if (strcmp(argv[1], "fsck") != 0) return 2;
    rural_grove_buf report = {0};
    int rc = rural_grove_fsck(dir, len, 0, &report);
    if (report.ptr) fwrite(report.ptr, 1, report.len, stdout);
    putchar('\n');
    rural_grove_buf_free(report);
    return rc;
}
