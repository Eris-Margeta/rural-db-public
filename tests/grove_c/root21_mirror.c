/* Mirror a small file fixture through the same public ABI as GROVE's rural engine.
   Read it back after close/reopen before reporting the sealed map root. */
#include <rural_grove.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OK(call) do { int32_t rc_ = (call); if (rc_) { \
    fprintf(stderr, "%s: %d\n", #call, rc_); goto cleanup; } } while (0)

static void hex(const uint8_t *bytes, size_t len) {
    for (size_t i = 0; i < len; ++i) printf("%02x", bytes[i]);
}

static uint8_t *read_file(const char *root, const char *name, size_t *len) {
    size_t cap = strlen(root) + strlen(name) + 2;
    char *path = malloc(cap);
    if (!path) return NULL;
    snprintf(path, cap, "%s/%s", root, name);
    FILE *file = fopen(path, "rb");
    free(path);
    if (!file) return NULL;
    if (fseek(file, 0, SEEK_END)) { fclose(file); return NULL; }
    long size = ftell(file);
    if (size < 0 || fseek(file, 0, SEEK_SET)) { fclose(file); return NULL; }
    *len = (size_t)size;
    uint8_t *data = malloc(*len + 1);
    if (!data) { fclose(file); return NULL; }
    if (fread(data, 1, *len, file) != *len) { free(data); fclose(file); return NULL; }
    fclose(file);
    return data;
}

int main(int argc, char **argv) {
    if (argc < 5 || rural_grove_abi_version() != RURAL_GROVE_ABI_VERSION_FULL) return 2;
    uint8_t (*expected)[48] = calloc((size_t)(argc - 3), sizeof(*expected));
    if (!expected) return 1;
    int result = 1;
    rural_grove_engine *engine = NULL;
    uint8_t *data = NULL;
    const uint8_t *dir = (const uint8_t *)argv[1];
    const uint8_t *node = (const uint8_t *)"root21";
    uint8_t tree[34], current[34];
    uint64_t fork;
    int32_t found;
    OK(rural_grove_open_v1(dir, strlen(argv[1]), node, 6, &engine));
    OK(rural_grove_map_empty(engine, tree));
    OK(rural_grove_map_fork(engine, tree, &fork));
    for (int i = 3; i < argc; ++i) {
        size_t len;
        data = read_file(argv[2], argv[i], &len);
        if (!data) goto cleanup;
        uint8_t *leaf = expected[i - 3];
        OK(rural_grove_arena_put(engine, data, len, leaf + 1));
        free(data);
        data = NULL;
        leaf[35] = 0xa4; leaf[36] = 0x81; /* canonical file 0100644 */
        for (int b = 0; b < 8; ++b) leaf[40 + b] = (uint8_t)((uint64_t)len >> (8 * b));
        OK(rural_grove_map_set(engine, fork, (const uint8_t *)argv[i], strlen(argv[i]), leaf));
    }
    OK(rural_grove_map_seal(engine, fork, tree));
    OK(rural_grove_cas(engine, (const uint8_t *)"fixture/root", 12, NULL, tree, &found, current));
    rural_grove_buf receipt = {0};
    OK(rural_grove_log_append(engine, node, 6, (const uint8_t *)"mirror", 6,
        (const uint8_t *)"2026-11-10T00:00:00Z", 20, (const uint8_t *)"{}", 2, &receipt));
    rural_grove_buf_free(receipt);
    rural_grove_close(engine);
    engine = NULL;
    OK(rural_grove_open_v1(dir, strlen(argv[1]), node, 6, &engine));
    OK(rural_grove_get_key(engine, (const uint8_t *)"fixture/root", 12, &found, current));
    if (!found || memcmp(current, tree, 34)) goto cleanup;
    uint64_t count, head;
    OK(rural_grove_map_len(engine, tree, &count));
    OK(rural_grove_log_head(engine, node, 6, &head));
    if (count != (uint64_t)(argc - 3) || head != 1) goto cleanup;
    for (int i = 3; i < argc; ++i) {
        uint8_t leaf[48];
        OK(rural_grove_map_get_sealed(engine, tree, (const uint8_t *)argv[i], strlen(argv[i]), &found, leaf));
        if (!found || memcmp(leaf, expected[i - 3], sizeof(leaf))) {
            fputs("reopened leaf mismatch\n", stderr);
            goto cleanup;
        }
        rural_grove_buf blob = {0};
        OK(rural_grove_arena_get(engine, leaf + 1, 1, 0, 0, &blob));
        size_t len;
        data = read_file(argv[2], argv[i], &len);
        int matches = data && blob.len == len && (len == 0 || !memcmp(blob.ptr, data, len));
        free(data);
        data = NULL;
        rural_grove_buf_free(blob);
        if (!matches) {
            fputs("reopened blob mismatch\n", stderr);
            goto cleanup;
        }
    }
    result = 0;
cleanup:
    free(data);
    free(expected);
    rural_grove_close(engine);
    if (result) return result;
    printf("{\"files\":%d,\"receipts\":1,\"reopened\":true,\"store_root_hash\":\"", argc - 3);
    hex(tree, 34);
    puts("\"}");
    return 0;
}
