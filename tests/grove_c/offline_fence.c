#include "rural_grove.h"

#include <stdio.h>
#include <string.h>

static int create_store(const uint8_t *path, size_t path_len) {
    static const uint8_t node[] = "fence";
    static const uint8_t blob[] = "offline fence fixture";
    static const uint8_t kind[] = "evidence";
    static const uint8_t timestamp[] = "2026-11-23T00:00:00Z";
    static const uint8_t body[] = "{}";
    rural_grove_engine *engine = NULL;
    int rc = rural_grove_open_v1(path, path_len, node, sizeof(node) - 1, &engine);
    if (rc != RURAL_GROVE_OK) return rc;

    uint8_t hash[34];
    rc = rural_grove_arena_put(engine, blob, sizeof(blob) - 1, hash);
    if (rc == RURAL_GROVE_OK) {
        rural_grove_buf receipt = {0};
        rc = rural_grove_log_append(engine, node, sizeof(node) - 1,
            kind, sizeof(kind) - 1, timestamp, sizeof(timestamp) - 1,
            body, sizeof(body) - 1, &receipt);
        rural_grove_buf_free(receipt);
    }
    rural_grove_close(engine);
    return rc;
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const uint8_t *path = (const uint8_t *)argv[2];
    size_t path_len = strlen(argv[2]);
    if (strcmp(argv[1], "create") == 0) return create_store(path, path_len);
    if (strcmp(argv[1], "fsck") != 0) return 2;

    rural_grove_buf report = {0};
    int rc = rural_grove_fsck(path, path_len, 0, &report);
    if (report.ptr && fwrite(report.ptr, 1, report.len, stdout) != report.len) rc = 125;
    rural_grove_buf_free(report);
    if (fflush(stdout) == EOF) rc = 125;
    return rc;
}
