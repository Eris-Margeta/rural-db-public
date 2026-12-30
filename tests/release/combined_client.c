/* One installed consumer-kit archive, neutral 1.9, old aliases, RUR1 and RTX1.
 * Usage: combined_client EMPTY_SCRATCH_DIRECTORY ABSOLUTE_RURAL_SERVER */
#define _XOPEN_SOURCE 700
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#ifndef RURAL_ENABLE_TRANSACTIONS
#define RURAL_ENABLE_TRANSACTIONS 1
#endif
#ifndef RURAL_ENABLE_STORE_CLIENT
#define RURAL_ENABLE_STORE_CLIENT 1
#endif
#include <rural_grove.h>
#include <rural.h>
#include <rural_transactions.h>
#include <rural_store_client.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define BYTES(s) ((const uint8_t *)(s)), (sizeof(s) - 1)
#define REQUIRE(condition) do {                                                 \
    if (!(condition)) {                                                         \
        fprintf(stderr, "combined_client: line %d: %s (errno=%d)\n",              \
                __LINE__, #condition, errno);                                    \
        exit(EXIT_FAILURE);                                                     \
    }                                                                           \
} while (0)
#define CHECK(call, expected) do {                                              \
    const int32_t result_ = (call);                                               \
    if (result_ != (expected)) {                                                \
        fprintf(stderr, "combined_client: line %d: %s returned %d, wanted %d\n", \
                __LINE__, #call, (int)result_, (int)(expected));                  \
        exit(EXIT_FAILURE);                                                     \
    }                                                                           \
} while (0)

#if defined(__APPLE__)
static char runtime[] = "/private/tmp/rural-combined.XXXXXX";
#else
static char runtime[] = "/tmp/rural-combined.XXXXXX";
#endif
static char socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static char runtime_folder[sizeof(runtime) + sizeof("/rural")];
static volatile sig_atomic_t server_pid = -1;
static int runtime_created;
static sigset_t stop_signals;

static void tick(void) {
    const struct timespec short_pause = { .tv_sec = 0, .tv_nsec = 10000000 };
    (void)nanosleep(&short_pause, NULL);
}

/* Also used by the watchdog. Its calls are async-signal-safe. */
static int stop_server(void) {
    const pid_t pid = (pid_t)server_pid;
    if (pid <= 0) return 0;
    (void)kill(pid, SIGTERM);
    int status;
    for (unsigned attempt = 0; attempt < 500; ++attempt) {
        const pid_t observed = waitpid(pid, &status, WNOHANG);
        if (observed == pid) {
            server_pid = -1;
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        if (observed < 0 && errno != EINTR) {
            server_pid = -1;
            return 0;
        }
        tick();
    }
    (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    server_pid = -1;
    return 0;
}

static void watchdog(int signal_number) {
    static const char message[] = "combined_client: interrupted or timed out\n";
    (void)stop_server();
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    _exit(128 + signal_number);
}

static void cleanup(void) {
    (void)sigprocmask(SIG_BLOCK, &stop_signals, NULL);
    alarm(0);
    (void)stop_server();
    if (socket_path[0] != '\0') (void)unlink(socket_path);
    if (runtime_folder[0] != '\0') (void)rmdir(runtime_folder);
    if (runtime_created) (void)rmdir(runtime);
}

static void start_server(const char *binary, const char *path) {
    sigset_t original;
    REQUIRE(sigprocmask(SIG_BLOCK, &stop_signals, &original) == 0);
    char *args[] = { (char *)binary, "--store", (char *)path, "--node", "atlas", NULL };
    posix_spawnattr_t options;
    REQUIRE(posix_spawnattr_init(&options) == 0);
    REQUIRE(posix_spawnattr_setsigmask(&options, &original) == 0);
    REQUIRE(posix_spawnattr_setflags(&options, POSIX_SPAWN_SETSIGMASK) == 0);
    pid_t pid;
    const int result = posix_spawn(&pid, binary, NULL, &options, args, environ);
    if (result == 0) server_pid = (sig_atomic_t)pid;
    REQUIRE(posix_spawnattr_destroy(&options) == 0);
    REQUIRE(sigprocmask(SIG_SETMASK, &original, NULL) == 0);
    REQUIRE(result == 0);
}

static void require_running(void) {
    sigset_t original;
    REQUIRE(sigprocmask(SIG_BLOCK, &stop_signals, &original) == 0);
    int status;
    const pid_t pid = (pid_t)server_pid;
    REQUIRE(pid > 0);
    const pid_t done = waitpid(pid, &status, WNOHANG);
    if (done == pid) server_pid = -1;
    REQUIRE(sigprocmask(SIG_SETMASK, &original, NULL) == 0);
    REQUIRE(done == 0);
}

static void wait_for_address(const char *publication) {
    const size_t base = strlen(runtime_folder);
    for (unsigned attempt = 0; attempt < 1000; ++attempt) {
        require_running();
        const int file = open(publication, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (file < 0) {
            REQUIRE(errno == ENOENT || errno == EINTR);
            tick();
            continue;
        }
        struct stat info;
        REQUIRE(fstat(file, &info) == 0 && S_ISREG(info.st_mode) && info.st_nlink == 1);
        char candidate[sizeof(socket_path)];
        const ssize_t len = read(file, candidate, sizeof(candidate));
        REQUIRE(close(file) == 0);
        REQUIRE(len > 0 && (size_t)len < sizeof(socket_path) && (size_t)len == base + 1 + 16 + 5);
        REQUIRE(memcmp(candidate, runtime_folder, base) == 0 && candidate[base] == '/');
        for (size_t i = base + 1; i < base + 1 + 16; ++i)
            REQUIRE((candidate[i] >= '0' && candidate[i] <= '9') ||
                    (candidate[i] >= 'a' && candidate[i] <= 'f'));
        REQUIRE(memcmp(candidate + base + 1 + 16, ".sock", 5) == 0);
        candidate[len] = '\0';
        REQUIRE(lstat(candidate, &info) == 0 && S_ISSOCK(info.st_mode));
        memcpy(socket_path, candidate, (size_t)len + 1);
        return;
    }
    REQUIRE(0);
}

static void require_empty(const char *path) {
    DIR *dir = opendir(path);
    REQUIRE(dir != NULL);
    errno = 0;
    for (struct dirent *entry; (entry = readdir(dir)) != NULL;)
        REQUIRE(strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0);
    REQUIRE(errno == 0 && closedir(dir) == 0);
}

static void join_path(char *out, size_t cap, const char *base, const char *leaf) {
    const int len = snprintf(out, cap, "%s/%s", base, leaf);
    REQUIRE(len > 0 && (size_t)len < cap);
}

static void same_buffer(rural_buf found, const void *expected, size_t size) {
    REQUIRE(found.ptr != NULL && found.len == size && memcmp(found.ptr, expected, size) == 0);
}

typedef struct {
    uint8_t data[1024];
    size_t len;
} request;

static void put(request *r, const void *raw, size_t size) {
    REQUIRE(size <= sizeof(r->data) - r->len);
    memcpy(r->data + r->len, raw, size);
    r->len += size;
}

static void put_uint(request *r, uint64_t value, size_t width) {
    uint8_t raw[8];
    REQUIRE(width <= sizeof(raw));
    for (size_t i = 0; i < width; ++i) raw[i] = (uint8_t)(value >> (8 * i));
    put(r, raw, width);
}

static void put_string(request *r, const char *text) {
    const size_t len = strlen(text);
    put_uint(r, len, 4);
    put(r, text, len);
}

static request tx_request(const rural_tx_config *cfg, uint16_t op) {
    request r = {0};
    put(&r, "RTX1", 4);
    put_uint(&r, RURAL_TX_VERSION, 2);
    put_uint(&r, op, 2);
    put(&r, cfg->store, sizeof(cfg->store));
    put(&r, cfg->tenant, sizeof(cfg->tenant));
    put(&r, cfg->domain, sizeof(cfg->domain));
    return r;
}

typedef struct {
    const uint8_t *raw;
    size_t len;
} reader;

static const uint8_t *take(reader *r, size_t len) {
    REQUIRE(len <= r->len);
    const uint8_t *result = r->raw;
    r->raw += len;
    r->len -= len;
    return result;
}

static uint64_t get_uint(reader *r, size_t width) {
    REQUIRE(width <= 8);
    const uint8_t *raw = take(r, width);
    uint64_t result = 0;
    for (size_t i = 0; i < width; ++i) result |= (uint64_t)raw[i] << (8 * i);
    return result;
}

static void scope_matches(reader *r, const rural_tx_config *cfg) {
    REQUIRE(memcmp(take(r, sizeof(cfg->store)), cfg->store, sizeof(cfg->store)) == 0);
    REQUIRE(memcmp(take(r, sizeof(cfg->tenant)), cfg->tenant, sizeof(cfg->tenant)) == 0);
    REQUIRE(memcmp(take(r, sizeof(cfg->domain)), cfg->domain, sizeof(cfg->domain)) == 0);
}

static void describe(rural_tx *tx, const rural_tx_config *cfg, uint64_t generation, uint64_t live) {
    const char *const required[] = { "atomic-commit", "external-intents", "read-at", "rlo1" };
    const char *const features[] = {
        "atomic-commit", "checkpoint", "external-intents", "grants", "pins",
        "read-at", "resolve", "retire", "rlo1", "watch"
    };
    request req = tx_request(cfg, 0x0100);
    put_uint(&req, sizeof(required) / sizeof(required[0]), 4);
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i)
        put_string(&req, required[i]);
    put_uint(&req, 1, 2);
    put_uint(&req, 1, 2);

    rural_buf answer = {0};
    CHECK(rural_tx_dispatch(tx, req.data, req.len, &answer), RURAL_OK);
    REQUIRE(answer.ptr != NULL);
    reader r = { answer.ptr, answer.len };
    REQUIRE(memcmp(take(&r, 4), "RTP1", 4) == 0);
    REQUIRE(get_uint(&r, 2) == 1 && get_uint(&r, 2) == 0x0100);
    scope_matches(&r, cfg);
    const uint8_t zero[16] = {0};
    REQUIRE(memcmp(take(&r, sizeof(zero)), zero, sizeof(zero)) != 0);
    REQUIRE(get_uint(&r, 8) == cfg->epoch);
    REQUIRE(get_uint(&r, 8) == generation);
    REQUIRE(get_uint(&r, 8) == cfg->max_replies);
    REQUIRE(get_uint(&r, 8) == live);
    REQUIRE(get_uint(&r, 2) == 1);
    REQUIRE(get_uint(&r, 4) == 1048576 && get_uint(&r, 4) == 1048576);
    REQUIRE(get_uint(&r, 2) == 16 && get_uint(&r, 2) == 256);
    REQUIRE(get_uint(&r, 2) == 256 && get_uint(&r, 2) == 256);
    REQUIRE(get_uint(&r, 1) == 1);
    REQUIRE(get_uint(&r, 4) == sizeof(features) / sizeof(features[0]));
    for (size_t i = 0; i < sizeof(features) / sizeof(features[0]); ++i) {
        const size_t len = strlen(features[i]);
        REQUIRE(get_uint(&r, 4) == len && memcmp(take(&r, len), features[i], len) == 0);
    }
    REQUIRE(r.len == 0);
    rural_buf_free(answer);

    req = tx_request(cfg, 0x0100);
    put_uint(&req, 1, 4);
    put_string(&req, "coded-custody");
    put_uint(&req, 1, 2);
    put_uint(&req, 1, 2);
    uint8_t sentinel = 0;
    answer = (rural_buf){ .ptr = &sentinel, .len = 1 };
    CHECK(rural_tx_dispatch(tx, req.data, req.len, &answer), RURAL_TX_UNSUPPORTED);
    REQUIRE(answer.ptr == NULL && answer.len == 0);
}

static void commit_and_replay(rural_tx *tx, const rural_tx_config *cfg) {
    uint8_t address[RURAL_HASH_LEN];
    CHECK(rural_tx_stage(tx, BYTES("embedded transaction payload"), address), RURAL_OK);
    REQUIRE(address[0] == 0x1e && address[1] == 0x20);
    request r = tx_request(cfg, 0x0101);
    put(&r, cfg->client, sizeof(cfg->client));
    put_uint(&r, 1, 8);
    put_uint(&r, cfg->epoch, 8);
    put_uint(&r, 1, 4);
    put_string(&r, "head");
    put_uint(&r, 0, 8);
    put_uint(&r, 0, 1);
    put_uint(&r, 1, 4);
    put_string(&r, "head");
    put_uint(&r, 1, 1);
    put(&r, address, sizeof(address));
    put_uint(&r, 0, 4);
    put_uint(&r, 0, 4);
    put_uint(&r, 0, 4);
    put(&r, address, sizeof(address));

    rural_buf first = {0}, replay = {0};
    CHECK(rural_tx_dispatch(tx, r.data, r.len, &first), RURAL_OK);
    REQUIRE(first.ptr != NULL);
    reader proof = { first.ptr, first.len };
    REQUIRE(memcmp(take(&proof, 4), "RTO1", 4) == 0);
    scope_matches(&proof, cfg);
    REQUIRE(memcmp(take(&proof, sizeof(cfg->client)), cfg->client, sizeof(cfg->client)) == 0);
    REQUIRE(get_uint(&proof, 8) == 1);
    (void)take(&proof, 32);
    REQUIRE(get_uint(&proof, 8) == 1 && get_uint(&proof, 4) == 0);
    REQUIRE(memcmp(take(&proof, sizeof(address)), address, sizeof(address)) == 0 && proof.len == 0);
    CHECK(rural_tx_dispatch(tx, r.data, r.len, &replay), RURAL_OK);
    same_buffer(replay, first.ptr, first.len);
    rural_buf_free(replay);
    rural_buf_free(first);
}

int main(int argc, char **argv) {
    if (argc != 3 || argv[2][0] != '/') {
        fprintf(stderr, "usage: %s EMPTY_SCRATCH_DIRECTORY ABSOLUTE_RURAL_SERVER\n", argv[0]);
        return EXIT_FAILURE;
    }
    char scratch[PATH_MAX], legacy_path[PATH_MAX], tx_path[PATH_MAX], publication[PATH_MAX];
    REQUIRE(realpath(argv[1], scratch) != NULL);
    require_empty(scratch);
    REQUIRE(rural_abi_version() == RURAL_ABI_VERSION_FULL);
    REQUIRE(rural_grove_abi_version() == RURAL_GROVE_ABI_VERSION_FULL);
    REQUIRE(rural_tx_version() == RURAL_TX_VERSION);

    REQUIRE(sigemptyset(&stop_signals) == 0);
    REQUIRE(sigaddset(&stop_signals, SIGALRM) == 0);
    REQUIRE(sigaddset(&stop_signals, SIGINT) == 0);
    REQUIRE(sigaddset(&stop_signals, SIGTERM) == 0);
    const struct sigaction handler = { .sa_handler = watchdog, .sa_mask = stop_signals };
    REQUIRE(sigaction(SIGALRM, &handler, NULL) == 0);
    REQUIRE(sigaction(SIGINT, &handler, NULL) == 0);
    REQUIRE(sigaction(SIGTERM, &handler, NULL) == 0);
    REQUIRE(atexit(cleanup) == 0);
    alarm(45);

    join_path(legacy_path, sizeof(legacy_path), scratch, "legacy");
    join_path(tx_path, sizeof(tx_path), scratch, "tx");
    REQUIRE(mkdir(legacy_path, 0700) == 0);
    join_path(publication, sizeof(publication), legacy_path, ".embedder/rural-server/private-address");
    REQUIRE(mkdtemp(runtime) != NULL);
    runtime_created = 1;
    join_path(runtime_folder, sizeof(runtime_folder), runtime, "rural");
    REQUIRE(setenv("XDG_RUNTIME_DIR", runtime, 1) == 0);
    REQUIRE(unsetenv("NOTIFY_SOCKET") == 0);

    rural_engine *initial = NULL;
    CHECK(rural_open_v1((const uint8_t *)legacy_path, strlen(legacy_path), BYTES("atlas"), &initial), RURAL_OK);
    REQUIRE(initial != NULL);
    uint8_t hash[RURAL_HASH_LEN];
    CHECK(rural_arena_put(initial, BYTES("legacy arena payload"), hash), RURAL_OK);
    rural_grove_buf first = {0};
    CHECK(rural_grove_log_append(initial, BYTES("atlas"), BYTES("probe"), BYTES("2026-01-01T00:00:00Z"),
                                  BYTES("{\"step\":1}"), &first), RURAL_GROVE_OK);
    REQUIRE(first.ptr != NULL && first.len > 0);
    rural_grove_close(initial);

    start_server(argv[2], legacy_path);
    wait_for_address(publication);
    rural_engine *remote = NULL;
    CHECK(rural_connect((const uint8_t *)legacy_path, strlen(legacy_path), NULL, 0, &remote), RURAL_OK);
    REQUIRE(remote != NULL);
    rural_grove_buf observed = {0};
    CHECK(rural_grove_arena_get(remote, hash, 1, 0, 0, &observed), RURAL_GROVE_OK);
    same_buffer(observed, BYTES("legacy arena payload"));
    rural_grove_buf_free(observed);
    observed = (rural_grove_buf){0};
    CHECK(rural_grove_log_read(remote, BYTES("atlas"), 1, 1, &observed), RURAL_GROVE_OK);
    same_buffer(observed, first.ptr, first.len);
    rural_grove_buf_free(observed);
    rural_grove_buf_free(first);

    rural_tx_config cfg = { .epoch = 7, .max_replies = 16,
        .rights = RURAL_TX_READ | RURAL_TX_WRITE | RURAL_TX_MAINTAIN };
    memset(cfg.store, 0x31, sizeof(cfg.store));
    memset(cfg.tenant, 0x32, sizeof(cfg.tenant));
    memset(cfg.domain, 0x33, sizeof(cfg.domain));
    memset(cfg.authority, 0x34, sizeof(cfg.authority));
    memset(cfg.client, 0x35, sizeof(cfg.client));
    rural_tx *tx = NULL;
    CHECK(rural_tx_open((const uint8_t *)tx_path, strlen(tx_path), &cfg, NULL, 0, RURAL_TX_CREATE, &tx), RURAL_OK);
    REQUIRE(tx != NULL);
    describe(tx, &cfg, 0, 0);
    commit_and_replay(tx, &cfg);

    rural_buf second = {0};
    uint64_t seq = 0, durable = 0;
    CHECK(rural_log_append_soft(remote, BYTES("atlas"), BYTES("probe"), BYTES("2026-01-01T00:00:00Z"),
                                BYTES("{\"step\":2}"), &second, &seq), RURAL_OK);
    REQUIRE(seq == 2 && second.len > 0);
    CHECK(rural_log_durable(remote, BYTES("atlas"), &durable), RURAL_OK);
    /* RUR1 replies after the hard group commits, including soft appends. */
    REQUIRE(durable == seq);
    CHECK(rural_log_wait(remote, BYTES("atlas"), seq), RURAL_OK);
    CHECK(rural_log_wait(remote, BYTES("atlas"), seq), RURAL_OK);
    CHECK(rural_grove_log_head(remote, BYTES("atlas"), &durable), RURAL_GROVE_OK);
    REQUIRE(durable == 2);
    observed = (rural_grove_buf){0};
    CHECK(rural_grove_log_read(remote, BYTES("atlas"), seq, 1, &observed), RURAL_GROVE_OK);
    same_buffer(observed, second.ptr, second.len);
    rural_grove_buf_free(observed);
    rural_buf_free(second);
    observed = (rural_grove_buf){0};
    CHECK(rural_grove_log_read(remote, BYTES("atlas"), seq + 1, 1, &observed), RURAL_GROVE_OK);
    REQUIRE(observed.len == 0);
    rural_grove_buf_free(observed);
    describe(tx, &cfg, 1, 1);
    rural_tx_close(tx);
    rural_close(remote);

    sigset_t original;
    REQUIRE(sigprocmask(SIG_BLOCK, &stop_signals, &original) == 0);
    REQUIRE(stop_server());
    REQUIRE(sigprocmask(SIG_SETMASK, &original, NULL) == 0);
    REQUIRE(access(publication, F_OK) == -1 && errno == ENOENT);
    REQUIRE(access(socket_path, F_OK) == -1 && errno == ENOENT);
    puts("combined_client abi=1.9 tx=1 features=exact unsupported=typed rur1_head=2 tx_generation=1 shutdown=clean");
    return EXIT_SUCCESS;
}
