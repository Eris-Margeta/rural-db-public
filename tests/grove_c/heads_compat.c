/* Old-pin-only client, compiled with the header from that pin's hashed source capsule.
   Every store passed here is a disposable fixture owned by the wrapper. */
#include <rural_grove.h>
#include <stdio.h>
#include <string.h>

static int fail(const char *step, int32_t rc) {
    fprintf(stderr, "heads_compat: FAIL %s rc=%d\n", step, rc);
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "abi") == 0) {
        printf("%08x\n", rural_grove_abi_version());
        return rural_grove_abi_version() == 0x00010003u ? 0 : 1;
    }
    if (argc != 3) return fail("usage", -1);
    int reject = strcmp(argv[1], "reject") == 0;
    int keys = strcmp(argv[1], "write") == 0;
    if (!reject && !keys && strcmp(argv[1], "write-empty") != 0) return fail("mode", -1);
    rural_grove_engine *e = NULL;
    int32_t rc = rural_grove_open((const uint8_t *)argv[2], strlen(argv[2]), &e);
    if (reject) {
        if (rc == RURAL_GROVE_OK || e != NULL) {
            if (e) rural_grove_close(e);
            return fail("old pin admitted format 2", rc);
        }
        printf("heads_compat: REJECTED rc=%d\n", rc);
        return 0;
    }
    if (rc != RURAL_GROVE_OK || e == NULL) return fail("open", rc);
    if (keys) {
        for (int k = 0; k < 20; ++k) {
            char key[4];
            uint8_t value[34] = {0x12, 0x20}, current[34];
            int32_t found = 0;
            snprintf(key, sizeof key, "k%02d", k);
            value[2] = (uint8_t)(k + 1);
            rc = rural_grove_cas(e, (const uint8_t *)key, 3, NULL, value, &found, current);
            if (rc != RURAL_GROVE_OK) { rural_grove_close(e); return fail("cas", rc); }
        }
    }
    rural_grove_buf receipt = {0};
    rc = rural_grove_log_append(e, (const uint8_t *)"local", 5,
        (const uint8_t *)"test", 4, (const uint8_t *)"2026-11-05T00:00:00Z", 20,
        (const uint8_t *)"{}", 2, &receipt);
    rural_grove_buf_free(receipt);
    rural_grove_close(e);
    if (rc != RURAL_GROVE_OK) return fail("append", rc);
    printf("heads_compat: WROTE keys=%d receipts=1\n", keys ? 20 : 0);
    return 0;
}
