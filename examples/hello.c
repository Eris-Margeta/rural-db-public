#include <rural.h>
#include <stdio.h>
#include <string.h>

#define BYTES(text) (const uint8_t *)(text), sizeof(text) - 1

static int failed(rural_engine *engine, const char *what, int32_t code) {
    if (code == RURAL_OK) return 0;
    uint8_t message[256] = {0};
    if (engine) rural_last_error(engine, message, sizeof message - 1);
    fprintf(stderr, "%s failed (%d) %s\n", what, code, (const char *)message);
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fputs("Usage: rural-hello <empty directory>\n", stderr);
        return 2;
    }

    const uint32_t version = rural_abi_version();
    if (version != RURAL_ABI_VERSION_FULL) {
        fputs("The Rural header and library use different ABI versions.\n", stderr);
        return 1;
    }

    const char *directory = argv[1];
    const size_t directory_len = strlen(directory);
    rural_engine *engine = NULL;
    uint8_t address[RURAL_HASH_LEN];
    uint8_t current[RURAL_HASH_LEN];
    int32_t found = 0;
    rural_buf result = {0};
    const char value[] = "hello, rural";
    int status = 1;

    if (failed(NULL, "Open", rural_open_v1((const uint8_t *)directory, directory_len, BYTES("local"), &engine))) goto done;
    if (failed(engine, "Store value", rural_arena_put(engine, BYTES(value), address))) goto done;
    if (failed(engine, "Set key", rural_cas(engine, BYTES("greeting"), NULL, address, &found, current))) goto done;
    rural_close(engine);
    engine = NULL;

    if (failed(NULL, "Reopen", rural_open_read((const uint8_t *)directory, directory_len, &engine))) goto done;
    if (failed(engine, "Read key", rural_get_key(engine, BYTES("greeting"), &found, current))) goto done;
    if (!found) {
        fputs("The greeting key is missing after reopening.\n", stderr);
        goto done;
    }
    if (failed(engine, "Read value", rural_arena_get(engine, current, 1, 0, 0, &result))) goto done;
    if (result.len == sizeof value - 1 && memcmp(result.ptr, value, result.len) == 0) {
        printf("Reopened value: %.*s\nC ABI: %u.%u\n", (int)result.len, (const char *)result.ptr,
               (unsigned int)(version >> 16), (unsigned int)(version & 0xffff));
        status = 0;
    } else {
        fputs("The stored greeting changed after reopening.\n", stderr);
    }
    rural_buf_free(result);

done:
    if (engine) rural_close(engine);
    return status;
}
