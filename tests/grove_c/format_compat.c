/* Candidate ABI 1.4 client. Missing declarations must fail compilation. */
#include <rural_grove.h>
#include <stdio.h>
#include <string.h>

static int fail(const char *step, int32_t rc) {
    fprintf(stderr, "format_compat: FAIL %s rc=%d\n", step, rc);
    return 1;
}

int main(int argc, char **argv) {
    uint32_t abi = rural_grove_abi_version();
    if (argc == 2 && strcmp(argv[1], "abi") == 0) {
        printf("%08x\n", abi);
        return abi == RURAL_GROVE_ABI_VERSION_FULL ? 0 : 1;
    }
    if (argc != 3 || abi != RURAL_GROVE_ABI_VERSION_FULL) return fail("usage/ABI 1.5 required", (int32_t)abi);
    const char *mode = argv[1];
    int reject = strcmp(mode, "reject") == 0;
    int create = strcmp(mode, "create") == 0 || strcmp(mode, "create-empty") == 0;
    int keys = strcmp(mode, "create") == 0 || strcmp(mode, "verify") == 0;
    if (!reject && !create && strcmp(mode, "verify") != 0 && strcmp(mode, "verify-empty") != 0)
        return fail("mode", -1);
    rural_grove_engine *e = NULL;
    int32_t rc = rural_grove_open_v1((const uint8_t *)argv[2], strlen(argv[2]),
                                    (const uint8_t *)"local", 5, &e);
    if (reject) {
        if (rc != RURAL_GROVE_CORRUPT || e != NULL) {
            if (e) rural_grove_close(e);
            return fail("expected Corrupt and null handle", rc);
        }
        puts("format_compat: REJECTED Corrupt=10");
        return 0;
    }
    if (rc != RURAL_GROVE_OK || e == NULL) return fail("open_v1", rc);
    int result = 1;
    uint8_t value[34] = {0x12, 0x20, 1}, current[34];
    int32_t found = 0;
    if (create) {
        if (keys) {
            rc = rural_grove_cas(e, (const uint8_t *)"compat", 6, NULL, value, &found, current);
            if (rc != RURAL_GROVE_OK) { fail("cas", rc); goto done; }
        }
        /* Three generations exercise A -> B -> A with distinct retained heads. */
        for (int i = 0; i < 3; ++i) {
            rural_grove_buf receipt = {0};
            rc = rural_grove_log_append(e, (const uint8_t *)"local", 5,
                (const uint8_t *)"test", 4, (const uint8_t *)"2026-11-05T00:00:00Z", 20,
                (const uint8_t *)"{}", 2, &receipt);
            rural_grove_buf_free(receipt);
            if (rc != RURAL_GROVE_OK) { fail("append", rc); goto done; }
        }
    }
    uint64_t head = 0;
    rc = rural_grove_log_head(e, (const uint8_t *)"local", 5, &head);
    if (rc != RURAL_GROVE_OK || head != 3) { fail("head must remain 3", rc); goto done; }
    rc = rural_grove_get_key(e, (const uint8_t *)"compat", 6, &found, current);
    if (rc != RURAL_GROVE_OK || found != keys || (keys && memcmp(value, current, 34))) {
        fail("CAS value", rc); goto done;
    }
    result = 0;
    printf("format_compat: VERIFIED receipts=3 keys=%d\n", keys);
done:
    rural_grove_close(e);
    return result;
}
