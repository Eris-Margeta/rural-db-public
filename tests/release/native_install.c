/* Compile against the installed 1.9 header and library. Pass an existing,
 * empty scratch directory which this probe may populate. */
#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#include <rural.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__APPLE__)
#include <sys/event.h>
#endif
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define REQUIRE(test) do {                                                      \
    if (!(test)) {                                                              \
        fprintf(stderr, "native_install: FAIL line %d: %s (errno=%d)\n",         \
                __LINE__, #test, errno);                                         \
        exit(EXIT_FAILURE);                                                     \
    }                                                                           \
} while (0)

static const uint8_t node[] = "install";
static const uint8_t kind[] = "native_probe";
static const uint8_t timestamp[] = "2026-01-01T00:00:00Z";
static const uint8_t key[] = "installed";
static const uint8_t value[] = "installed ABI 1.9 durability probe";
static const uint8_t body1[] = "{\"step\":1}";
static const uint8_t body2[] = "{\"step\":2}";
static const uint8_t body3[] = "{\"step\":3}";
static const uint8_t body4[] = "{\"step\":4}";
static const uint8_t lost_body[] = "{\"lost\":true}";

static void architecture(void) {
    struct utsname host;
    REQUIRE(uname(&host) == 0);
    REQUIRE(sizeof(void *) == 8);
#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    const char *target = "aarch64-macos";
    REQUIRE(strcmp(host.sysname, "Darwin") == 0 && strcmp(host.machine, "arm64") == 0);
#elif defined(__linux__) && defined(__aarch64__)
    const char *target = "aarch64-linux";
    REQUIRE(strcmp(host.sysname, "Linux") == 0 && strcmp(host.machine, "aarch64") == 0);
#elif defined(__linux__) && defined(__x86_64__)
    const char *target = "x86_64-linux";
    REQUIRE(strcmp(host.sysname, "Linux") == 0 && strcmp(host.machine, "x86_64") == 0);
#else
    const char *target = "unsupported";
    REQUIRE(0);
#endif
    const uint32_t version = rural_abi_version();
    REQUIRE(version == UINT32_C(0x00010009));
    printf("target=%s uname=%s/%s abi=0x%08" PRIx32 "\n", target, host.sysname, host.machine, version);
}

static int empty_directory(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    REQUIRE(fd >= 0);
    int listing = dup(fd);
    REQUIRE(listing >= 0);
    DIR *dir = fdopendir(listing);
    REQUIRE(dir != NULL);
    errno = 0;
    for (struct dirent *entry; (entry = readdir(dir)) != NULL;) {
        REQUIRE(strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0);
    }
    REQUIRE(errno == 0 && closedir(dir) == 0);
    return fd;
}

static void case_behavior(int dir) {
    const char *first = "Rural-Case-A";
    const char *other = "rural-case-a";
    int a = openat(dir, first, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    REQUIRE(a >= 0 && write(a, "A", 1) == 1);
    struct stat one, two;
    REQUIRE(fstat(a, &one) == 0 && S_ISREG(one.st_mode));
    int b = openat(dir, other, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (b < 0) {
        REQUIRE(errno == EEXIST);
        b = openat(dir, other, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        REQUIRE(b >= 0 && fstat(b, &two) == 0 && S_ISREG(two.st_mode));
        REQUIRE(one.st_dev == two.st_dev && one.st_ino == two.st_ino);
        char observed = 0;
        REQUIRE(read(b, &observed, 1) == 1 && observed == 'A');
        puts("filesystem_case=insensitive");
    } else {
        REQUIRE(write(b, "B", 1) == 1 && fstat(b, &two) == 0 && S_ISREG(two.st_mode));
        REQUIRE(one.st_dev == two.st_dev && one.st_ino != two.st_ino);
        char observed_a = 0, observed_b = 0;
        REQUIRE(pread(a, &observed_a, 1, 0) == 1 && observed_a == 'A');
        REQUIRE(pread(b, &observed_b, 1, 0) == 1 && observed_b == 'B');
        REQUIRE(unlinkat(dir, other, 0) == 0);
        puts("filesystem_case=sensitive");
    }
    REQUIRE(close(b) == 0 && close(a) == 0 && unlinkat(dir, first, 0) == 0);
}

static int32_t open_writer(const char *path, rural_engine **out) {
    return rural_open_v1((const uint8_t *)path, strlen(path), node, sizeof(node) - 1, out);
}

static uint64_t durable(rural_engine *engine) {
    uint64_t seq = UINT64_MAX;
    REQUIRE(rural_log_durable(engine, node, sizeof(node) - 1, &seq) == RURAL_OK);
    return seq;
}

static void append_hard(rural_engine *engine, const uint8_t *body, size_t length) {
    rural_buf receipt = {0};
    REQUIRE(rural_log_append(engine, node, sizeof(node) - 1, kind, sizeof(kind) - 1,
                             timestamp, sizeof(timestamp) - 1, body, length, &receipt) == RURAL_OK);
    REQUIRE(receipt.ptr != NULL && receipt.len != 0);
    rural_buf_free(receipt);
}

static void exec_writer(const char *path, const char *mode, const char *closed_text) {
    alarm(10);
    char *end = NULL;
    errno = 0;
    const long closed = strtol(closed_text, &end, 10);
    REQUIRE(errno == 0 && end != closed_text && *end == '\0' && closed >= -1 && closed <= INT_MAX);
    if (closed >= 0)
        REQUIRE(fcntl((int)closed, F_GETFD) == -1 && errno == EBADF);
    REQUIRE(rural_abi_version() == UINT32_C(0x00010009));

    rural_engine *engine = NULL;
    int32_t rc = open_writer(path, &engine);
    if (strcmp(mode, "busy") == 0) {
        /* No write call is made even if a broken lock erroneously opens. */
        const int opened = engine != NULL;
        if (opened)
            rural_close(engine);
        REQUIRE(rc == RURAL_ADAPTER && !opened);
    } else {
        REQUIRE(rc == RURAL_OK && engine != NULL);
        if (strcmp(mode, "lose-soft") == 0) {
            rural_buf receipt = {0};
            uint64_t seq = 0;
            REQUIRE(durable(engine) == 2);
            REQUIRE(rural_log_append_soft(engine, node, sizeof(node) - 1, kind, sizeof(kind) - 1,
                                          timestamp, sizeof(timestamp) - 1, lost_body,
                                          sizeof(lost_body) - 1, &receipt, &seq) == RURAL_OK);
            REQUIRE(seq == 3 && receipt.ptr != NULL && receipt.len != 0);
            REQUIRE(durable(engine) == 2);
            rural_buf_free(receipt);
            /* Abrupt loss of this writer. Closing would make the soft row durable. */
            _exit(EXIT_SUCCESS);
        }
        if (strcmp(mode, "commit-pair") == 0) {
            REQUIRE(durable(engine) == 2);
            append_hard(engine, body3, sizeof(body3) - 1);
            REQUIRE(durable(engine) == 3);
            append_hard(engine, body4, sizeof(body4) - 1);
            REQUIRE(durable(engine) == 4);
        } else {
            REQUIRE(strcmp(mode, "available") == 0);
            REQUIRE(durable(engine) == 4);
        }
        rural_close(engine);
    }
    alarm(0);
}

static void run_writer(const char *binary, const char *path, const char *mode, int closed) {
    char closed_text[32];
    const int size = snprintf(closed_text, sizeof(closed_text), "%d", closed);
    REQUIRE(size > 0 && (size_t)size < sizeof(closed_text));
    char *args[] = { (char *)binary, (char *)path, "--exec-writer", (char *)mode, closed_text, NULL };
    pid_t pid;
    REQUIRE(posix_spawnp(&pid, binary, NULL, NULL, args, environ) == 0);
    int status;
    pid_t finished;
    do {
        finished = waitpid(pid, &status, 0);
    } while (finished < 0 && errno == EINTR);
    REQUIRE(finished == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void check_record(rural_engine *engine, uint64_t seq, rural_buf expected) {
    rural_buf got = {0};
    REQUIRE(rural_log_read(engine, node, sizeof(node) - 1, seq, 1, &got) == RURAL_OK);
    REQUIRE(got.ptr != NULL && expected.ptr != NULL && got.len == expected.len &&
            memcmp(got.ptr, expected.ptr, got.len) == 0);
    rural_buf_free(got);
}

static void check_body(rural_engine *engine, uint64_t seq, const uint8_t *body, size_t length) {
    rural_buf got = {0};
    REQUIRE(rural_log_read(engine, node, sizeof(node) - 1, seq, 1, &got) == RURAL_OK);
    REQUIRE(got.ptr != NULL && got.len > length);
    /* The canonical receipt's body is its final byte string. */
    REQUIRE(memcmp(got.ptr + got.len - length, body, length) == 0);
    rural_buf_free(got);
}

static void check_data(rural_engine *engine, const uint8_t address[34], uint64_t head) {
    rural_buf blob = {0};
    uint8_t current[34];
    int32_t found = 0;
    REQUIRE(durable(engine) == head);
    REQUIRE(rural_get_key(engine, key, sizeof(key) - 1, &found, current) == RURAL_OK && found == 1);
    REQUIRE(memcmp(current, address, sizeof(current)) == 0);
    REQUIRE(rural_arena_get(engine, address, 1, 0, 0, &blob) == RURAL_OK);
    REQUIRE(blob.ptr != NULL && blob.len == sizeof(value) - 1 &&
            memcmp(blob.ptr, value, blob.len) == 0);
    rural_buf_free(blob);
}

static uint64_t drain(rural_engine *reader) {
    uint64_t generation = UINT64_MAX;
    REQUIRE(rural_notify_drain(reader, &generation) == RURAL_OK);
    REQUIRE(generation != UINT64_MAX);
    return generation;
}

static void check_poll(int fd, int milliseconds, int ready) {
    struct pollfd direction = { .fd = fd, .events = POLLIN };
    int events;
    do {
        events = poll(&direction, 1, milliseconds);
    } while (events < 0 && errno == EINTR);
    REQUIRE(events == ready);
    REQUIRE((direction.revents & (POLLERR | POLLHUP | POLLNVAL)) == 0);
    REQUIRE(((direction.revents & POLLIN) != 0) == ready);
}

#if defined(__APPLE__)
static int nest_notification(int fd) {
    const int outer = kqueue();
    REQUIRE(outer >= 0);
    REQUIRE(fcntl(outer, F_SETFD, FD_CLOEXEC) == 0);
    struct kevent registration;
    EV_SET(&registration, fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    REQUIRE(kevent(outer, &registration, 1, NULL, 0, NULL) == 0);
    return outer;
}

static void check_nested(int outer, int fd) {
    struct kevent event;
    const struct timespec deadline = { .tv_sec = 5, .tv_nsec = 0 };
    REQUIRE(kevent(outer, NULL, 0, &event, 1, &deadline) == 1);
    REQUIRE(event.ident == (uintptr_t)fd && event.filter == EVFILT_READ && !(event.flags & EV_ERROR));
}
#endif

static int notify_duplicate(rural_engine *reader) {
    int32_t fd = -1;
    REQUIRE(rural_notify_fd(reader, &fd) == RURAL_OK && fd >= 0);
    const int flags = fcntl(fd, F_GETFD);
    REQUIRE(flags >= 0 && (flags & FD_CLOEXEC) != 0);
    return fd;
}

static rural_buf notification(const char *binary, const char *path, rural_engine *writer) {
    rural_engine *reader = NULL;
    REQUIRE(rural_open_read((const uint8_t *)path, strlen(path), &reader) == RURAL_OK && reader != NULL);
    int32_t read_only = 0;
    REQUIRE(rural_is_read_only(reader, &read_only) == RURAL_OK && read_only == 1);
    REQUIRE(durable(reader) == 1);

    const int first = notify_duplicate(reader);
    const int fd = notify_duplicate(reader);
    REQUIRE(first != fd && close(first) == 0);
    const uint64_t before = drain(reader);
    uint64_t refreshed = UINT64_MAX;
    REQUIRE(rural_refresh(reader, &refreshed) == RURAL_OK && refreshed == before);
#if defined(__APPLE__)
    int outer = nest_notification(fd);
#endif

    rural_buf receipt = {0};
    uint64_t seq = 0;
    REQUIRE(rural_log_append_soft(writer, node, sizeof(node) - 1, kind, sizeof(kind) - 1,
                                 timestamp, sizeof(timestamp) - 1, body2, sizeof(body2) - 1,
                                 &receipt, &seq) == RURAL_OK);
    REQUIRE(receipt.ptr != NULL && receipt.len != 0 && seq == 2);
    REQUIRE(durable(writer) == 1 && durable(reader) == 1);
    check_poll(fd, 0, 0);
    REQUIRE(drain(reader) == before);
    REQUIRE(rural_log_wait(writer, node, sizeof(node) - 1, seq) == RURAL_OK);
    REQUIRE(durable(writer) == 2);
    check_poll(fd, 5000, 1);
#if defined(__APPLE__)
    check_nested(outer, fd);
#endif
    const uint64_t marked = drain(reader);
    REQUIRE(marked == before + 1);
    REQUIRE(rural_refresh(reader, &refreshed) == RURAL_OK && refreshed == marked);
    REQUIRE(durable(reader) == 2);
    check_record(reader, 2, receipt);
    REQUIRE(rural_log_wait(writer, node, sizeof(node) - 1, seq) == RURAL_OK);
    check_poll(fd, 0, 0);
    REQUIRE(drain(reader) == marked);
    rural_close(writer);

    // Keep the original reader and notification queue alive across both
    // exec'ed writers. A writer open may itself advance the generation.
    run_writer(binary, path, "lose-soft", fd);
    const uint64_t lost = drain(reader);
    REQUIRE(lost >= marked);
    REQUIRE(rural_refresh(reader, &refreshed) == RURAL_OK && refreshed == lost);
    REQUIRE(durable(reader) == 2);
    check_poll(fd, 0, 0);
#if defined(__APPLE__)
    // Discard any advisory outer event from the previous writer's open.
    REQUIRE(close(outer) == 0);
    outer = nest_notification(fd);
#endif

    // Wait for two acknowledged writes before consuming any wake-up.
    run_writer(binary, path, "commit-pair", fd);
    check_poll(fd, 5000, 1);
#if defined(__APPLE__)
    check_nested(outer, fd);
#endif
    const uint64_t latest = drain(reader);
    REQUIRE(latest >= lost + 2);
    check_poll(fd, 0, 0);
    REQUIRE(rural_refresh(reader, &refreshed) == RURAL_OK && refreshed == latest);
    REQUIRE(durable(reader) == 4);
    check_body(reader, 3, body3, sizeof(body3) - 1);
    check_body(reader, 4, body4, sizeof(body4) - 1);
#if defined(__APPLE__)
    REQUIRE(close(outer) == 0);
    puts("notify_kqueue=nested-ready");
    // The subscribed vnode must never silently become a stale watch.
    int store_dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    REQUIRE(store_dir >= 0);
    REQUIRE(renameat(store_dir, "NOTIFY", store_dir, "retired-notify") == 0);
    check_poll(fd, 5000, 1);
    uint64_t stale = UINT64_MAX;
    REQUIRE(rural_notify_drain(reader, &stale) == RURAL_ADAPTER && stale == 0);
    int unavailable = 0;
    REQUIRE(rural_notify_fd(reader, &unavailable) == RURAL_ADAPTER && unavailable == -1);
    REQUIRE(renameat(store_dir, "retired-notify", store_dir, "NOTIFY") == 0);
    REQUIRE(close(store_dir) == 0);
    puts("notify_replaced=reopen-required");
#endif
    rural_close(reader);
    REQUIRE(fcntl(fd, F_GETFD) != -1 && close(fd) == 0);
    puts("notify_fd=poll-drain-close cloexec=verified independent_close=verified");
    printf("notify_generation=%" PRIu64 "->%" PRIu64
           " soft=quiet repeat=quiet writer_loss=head2 coalesced_refresh=head4\n",
           before, latest);
    return receipt;
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[2], "--exec-writer") == 0) {
        exec_writer(argv[1], argv[3], argv[4]);
        return EXIT_SUCCESS;
    }
    if (argc != 2) {
        fprintf(stderr, "usage: %s EMPTY_SCRATCH_DIRECTORY\n", argv[0]);
        return EXIT_FAILURE;
    }
    // Bound a stuck wait, spawn or native ABI call even if no event arrives.
    REQUIRE(signal(SIGALRM, SIG_DFL) != SIG_ERR);
    alarm(40);
    architecture();
    int scratch = empty_directory(argv[1]);
    case_behavior(scratch);
    REQUIRE(mkdirat(scratch, "store", 0700) == 0);
    REQUIRE(close(scratch) == 0);
    char path[PATH_MAX];
    const int path_size = snprintf(path, sizeof(path), "%s/store", argv[1]);
    REQUIRE(path_size > 0 && (size_t)path_size < sizeof(path));

    rural_engine *writer = NULL;
    REQUIRE(open_writer(path, &writer) == RURAL_OK && writer != NULL);
    uint8_t address[34], current[34];
    int32_t found = -1;
    REQUIRE(rural_arena_put(writer, value, sizeof(value) - 1, address) == RURAL_OK);
    REQUIRE(rural_cas(writer, key, sizeof(key) - 1, NULL, address, &found, current) == RURAL_OK);
    rural_buf first = {0};
    REQUIRE(rural_log_append(writer, node, sizeof(node) - 1, kind, sizeof(kind) - 1,
                            timestamp, sizeof(timestamp) - 1, body1, sizeof(body1) - 1,
                            &first) == RURAL_OK);
    REQUIRE(first.ptr != NULL && first.len != 0);
    check_data(writer, address, 1);
    check_record(writer, 1, first);
    run_writer(argv[0], path, "busy", -1);
    check_data(writer, address, 1);
    check_record(writer, 1, first);
    puts("exec_writer=busy data=unchanged");
    rural_buf second = notification(argv[0], path, writer);

    run_writer(argv[0], path, "available", -1);
    writer = NULL;
    REQUIRE(open_writer(path, &writer) == RURAL_OK && writer != NULL);
    check_data(writer, address, 4);
    check_record(writer, 1, first);
    check_record(writer, 2, second);
    check_body(writer, 3, body3, sizeof(body3) - 1);
    check_body(writer, 4, body4, sizeof(body4) - 1);
    rural_buf_free(second);
    rural_buf_free(first);
    rural_close(writer);
    puts("reopen=verified head=4 receipts=verified key=exact blob=exact");
    puts("native_install=PASS");
    alarm(0);
    return EXIT_SUCCESS;
}
