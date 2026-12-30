/* Private process-cut fixture for the embedded Format-2 C ABI. */
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "rural.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LITERAL(text) (const uint8_t *)(text), (sizeof(text) - 1)

static void fail(rural_engine *engine, const char *what, int code) {
    uint8_t message[128] = {0};
    if (engine != NULL) (void)rural_last_error(engine, message, sizeof(message) - 1);
    fprintf(stderr, "embedded_ack: %s (%d) %s\n", what, code, (const char *)message);
    exit(EXIT_FAILURE);
}

static void check(rural_engine *engine, int rc, const char *what) {
    if (rc != RURAL_OK) fail(engine, what, rc);
}

static void private_dir(const char *path) {
    struct stat info;
    if (lstat(path, &info) != 0 || !S_ISDIR(info.st_mode) || info.st_uid != geteuid() ||
        (info.st_mode & 0777) != 0700)
        fail(NULL, "expected private owned directory", 0);
}

static void admit(void) {
    static const char expected[] = "RURAL-EMBEDDED-ACK-1";
    private_dir(".");
    int fd = open("embedded-ack-test-only", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat info;
    char marker[sizeof(expected)];
    if (fd < 0 || fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() ||
        info.st_nlink != 1 || (info.st_mode & 0777) != 0600 || info.st_size != sizeof(expected) - 1 ||
        read(fd, marker, sizeof(marker)) != sizeof(expected) - 1 ||
        memcmp(marker, expected, sizeof(expected) - 1) != 0)
        fail(NULL, "invalid embedded acknowledgment fixture marker", 0);
    if (close(fd) != 0) fail(NULL, "close fixture marker", errno);
    if (rural_abi_version() != RURAL_ABI_VERSION_FULL) fail(NULL, "unexpected ABI version", 0);
}

static rural_engine *open_writer(void) {
    rural_engine *writer = NULL;
    check(NULL, rural_open_v1(LITERAL("store"), LITERAL("local"), &writer), "open Format-2 writer");
    if (writer == NULL) fail(NULL, "writer open returned no handle", 0);
    return writer;
}

static uint64_t mark(rural_engine *engine) {
    uint64_t result = UINT64_MAX;
    check(engine, rural_log_durable(engine, LITERAL("local"), &result), "read durable mark");
    return result;
}

static uint64_t drain(rural_engine *reader) {
    uint64_t generation = 0;
    check(reader, rural_notify_drain(reader, &generation), "drain change notification");
    return generation;
}

static void counter(const char *name, uint64_t value) {
    if (printf("%s %" PRIu64 "\n", name, value) < 0 || fflush(stdout) != 0)
        fail(NULL, "write cut evidence", errno);
}

static void receipt(const char *name, rural_buf raw) {
    if (raw.len > 4096 || printf("%s %zu\n", name, raw.len) < 0 ||
        (raw.len != 0 && fwrite(raw.ptr, 1, raw.len, stdout) != raw.len) || fflush(stdout) != 0)
        fail(NULL, "write receipt evidence", errno);
}

static int reopen(void) {
    private_dir("store");
    rural_engine *writer = open_writer();
    uint64_t head = mark(writer);
    rural_buf raw = {0};
    if (head > 16) fail(writer, "unexpected reopened mark", 0);
    check(writer, rural_log_read(writer, LITERAL("local"), 1, 16, &raw), "read reopened durable rows");
    counter("HEAD", head);
    receipt("ROWS", raw);
    rural_buf_free(raw);
    rural_close(writer);
    return EXIT_SUCCESS;
}

static void cut(const char *mode) {
    if (mkdir("store", 0700) != 0) fail(NULL, "create fresh fixture store", errno);
    private_dir("store");
    rural_engine *writer = open_writer();
    rural_engine *reader = NULL;
    check(NULL, rural_open_read(LITERAL("store"), &reader), "open independent read view");
    int32_t notify = -1;
    check(reader, rural_notify_fd(reader, &notify), "subscribe to change notification");
    if (notify < 0 || mark(reader) != 0) fail(reader, "initial notification or mark", 0);
    uint64_t before = drain(reader);
    counter("BASE", before);

    rural_buf raw = {0};
    uint64_t seq = 0;
    check(writer, rural_log_append_soft(writer, LITERAL("local"), LITERAL("note"),
                                        LITERAL("2026-12-26T00:00:00Z"), LITERAL("{\"id\":314159}"),
                                        &raw, &seq), "append soft");
    if (seq != 1 || raw.len == 0 || mark(writer) != 0) fail(writer, "soft assignment advanced the mark", 0);
    uint64_t after_soft = drain(reader);
    if (after_soft != before) fail(reader, "soft assignment announced a generation", 0);
    counter("SOFT", after_soft);

    if (strcmp(mode, "early") == 0) {
        /* Deliberately misreport the actual soft receipt as durable. */
        receipt("ACK", raw);
    } else if (strcmp(mode, "before") != 0) {
        check(writer, rural_log_wait(writer, LITERAL("local"), seq), "wait for durable prefix");
        struct pollfd ready = {.fd = notify, .events = POLLIN};
        if (poll(&ready, 1, 5000) != 1 || !(ready.revents & POLLIN) ||
            (ready.revents & (POLLERR | POLLHUP | POLLNVAL)))
            fail(reader, "no readable change notification after durable wait", 0);
        uint64_t published = drain(reader);
        uint64_t refreshed = 0;
        if (published <= before) fail(reader, "no new notification generation", 0);
        check(reader, rural_refresh(reader, &refreshed), "refresh notified view");
        if (refreshed < published || mark(reader) != seq) fail(reader, "notification preceded the durable view", 0);
        rural_buf visible = {0};
        check(reader, rural_log_read(reader, LITERAL("local"), seq, 1, &visible), "read notified receipt");
        if (visible.len != raw.len || memcmp(visible.ptr, raw.ptr, raw.len) != 0)
            fail(reader, "notification exposed a different receipt", 0);
        rural_buf_free(visible);
        counter("SIGNAL", published);
        if (strcmp(mode, "real") == 0) receipt("ACK", raw);
    }

    /* Closing a writer settles soft rows. Wait for the parent to kill us
       at this visible cut with the writer handle still open. */
    for (;;) pause();
}

int main(int argc, char **argv) {
    if (argc != 2) fail(NULL, "usage: embedded_ack before|early|lost|real|reopen", 0);
    const char *mode = argv[1];
    if (strcmp(mode, "reopen") != 0 && strcmp(mode, "before") != 0 && strcmp(mode, "early") != 0 &&
        strcmp(mode, "lost") != 0 && strcmp(mode, "real") != 0)
        fail(NULL, "unknown fixture mode", 0);
    alarm(45);
    admit();
    if (strcmp(mode, "reopen") == 0) return reopen();
    cut(mode);
    return EXIT_FAILURE;
}
