/* smoke.c: C11 full round trip through the rural_grove C ABI (see include/rural_grove.h). */
#include <rural_grove.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

static int fail(const char *step) {
    printf("grove_c_smoke: FAIL %s\n", step);
    return 1;
}

int main(int argc, char *argv[]) {
    if (argc < 2)
        return fail("usage");
    uint8_t data[1000], hash[34];
    uint8_t cur[34], val[34];
    rural_grove_engine *e;
    rural_grove_buf buf;
    int32_t has_cur, found;
    uint64_t head;
    const char *node = "c", *kind = "k", *at = "2026-10-30T00:00:00Z";
    const char *key = "key";

    if (rural_grove_abi_version() != 0x00010009)
        return fail("abi_version");

    if (rural_grove_open((const uint8_t *)argv[1], strlen(argv[1]), &e))
        return fail("open");
    for (int i = 0; i < 1000; i++)
        data[i] = (uint8_t)(i % 251);
    if (rural_grove_arena_put(e, data, sizeof(data), hash))
        return fail("arena_put");
    if (rural_grove_arena_get(e, hash, 1, 0, 0, &buf))
        return fail("arena_get");
    if (buf.len != sizeof(data) || memcmp(buf.ptr, data, buf.len) != 0)
        return fail("arena_get_bytes");
    rural_grove_buf_free(buf);

    for (int n = 1; n <= 3; n++) {
        char body[16];
        int blen = snprintf(body, sizeof(body), "{\"n\":%d}", n);
        if (rural_grove_log_append(e, (const uint8_t *)node, strlen(node),
                                   (const uint8_t *)kind, strlen(kind),
                                   (const uint8_t *)at, strlen(at),
                                   (const uint8_t *)body, (size_t)blen, &buf))
            return fail("log_append");
        rural_grove_buf_free(buf);
    }
    if (rural_grove_log_head(e, (const uint8_t *)node, strlen(node), &head))
        return fail("log_head");
    if (head != 3)
        return fail("log_head_value");

    if (rural_grove_cas(e, (const uint8_t *)key, strlen(key), NULL, hash, &has_cur, cur))
        return fail("cas");
    if (rural_grove_get_key(e, (const uint8_t *)key, strlen(key), &found, val))
        return fail("get_key");
    if (found != 1 || memcmp(val, hash, sizeof(hash)) != 0)
        return fail("get_key_value");

    rural_grove_close(e);
    if (rural_grove_open((const uint8_t *)argv[1], strlen(argv[1]), &e))
        return fail("reopen");
    if (rural_grove_arena_get(e, hash, 1, 0, 0, &buf))
        return fail("re_arena_get");
    if (buf.len != sizeof(data) || memcmp(buf.ptr, data, buf.len) != 0)
        return fail("re_arena_get_bytes");
    rural_grove_buf_free(buf);
    if (rural_grove_log_head(e, (const uint8_t *)node, strlen(node), &head))
        return fail("re_log_head");
    if (head != 3)
        return fail("re_log_head_value");
    if (rural_grove_get_key(e, (const uint8_t *)key, strlen(key), &found, val))
        return fail("re_get_key");
    if (found != 1 || memcmp(val, hash, sizeof(hash)) != 0)
        return fail("re_get_key_value");
    rural_grove_close(e);

    printf("grove_c_smoke: PASS\n");
    return 0;
}
