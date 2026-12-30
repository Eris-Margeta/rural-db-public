#define _GNU_SOURCE
#include "rural_grove.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do {                                                        \
    if (!(expr)) {                                                              \
        fprintf(stderr, "open_unwind line %d: %s (errno %d)\n",                 \
                __LINE__, #expr, errno);                                        \
        _exit(1);                                                               \
    }                                                                           \
} while (0)

static int open_store(rural_grove_engine **engine) {
    return rural_grove_open((const uint8_t *)".", 1, engine);
}

static void open_and_close(void) {
    rural_grove_engine *engine = NULL;
    CHECK(open_store(&engine) == RURAL_GROVE_OK && engine != NULL);
    rural_grove_close(engine);
}

static void expect_refusal(int expected) {
    rural_grove_engine *engine = (rural_grove_engine *)(uintptr_t)1;
    int rc = open_store(&engine);
    if (rc != expected || engine != NULL) {
        fprintf(stderr, "expected %d/null, got %d/%s\n", expected, rc,
                engine == NULL ? "null" : "non-null");
        _exit(1);
    }
}

/* Each probe uses an independent open description of the original inode.
 * Never ask the journal helper to validate or lock the file as a probe. */
static int open_probe(const char *name) {
    int fd = open(name, O_RDWR);
    CHECK(fd >= 0);
    return fd;
}

static int busy(int fd) {
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        CHECK(flock(fd, LOCK_UN) == 0);
        return 0;
    }
    CHECK(errno == EWOULDBLOCK);
    return 1;
}

static void linked_primary(void) {
    CHECK(link("LOCK", "../primary-alias") == 0);
    expect_refusal(RURAL_GROVE_CORRUPT);
    int primary = open_probe("../primary-alias");
    CHECK(!busy(primary));
    CHECK(close(primary) == 0);
    CHECK(unlink("../primary-alias") == 0);
    open_and_close();
}

static void held_secondary(void) {
    int primary = open_probe("LOCK");
    int secondary = open_probe("owner.lock");
    int holder = open_probe("owner.lock");
    CHECK(flock(holder, LOCK_EX | LOCK_NB) == 0);
    CHECK(!busy(primary));
    expect_refusal(RURAL_GROVE_ADAPTER);
    CHECK(!busy(primary));
    CHECK(busy(secondary));
    CHECK(close(holder) == 0);
    CHECK(!busy(secondary));
    open_and_close();
    CHECK(close(primary) == 0 && close(secondary) == 0);
}

static void *open_corrupt_heads(void *unused) {
    (void)unused;
    expect_refusal(RURAL_GROVE_CORRUPT);
    return NULL;
}

static int receive_byte(int fd, char expected) {
    struct pollfd event = {.fd = fd, .events = POLLIN};
    char byte;
    return poll(&event, 1, 10000) == 1 && (event.revents & POLLIN) &&
           read(fd, &byte, 1) == 1 && byte == expected;
}

static void inherited_unwind(void) {
    int primary = open_probe("LOCK");
    int secondary = open_probe("owner.lock");
    int heads = open("log/heads.bin", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(heads >= 0);
    CHECK(write(heads, "bad", 3) == 3);

    /* Linux sends SIGIO when Grove tries to open this particular inode for
     * reading. Its open blocks in the kernel until we release the write lease. */
    sigset_t signals;
    CHECK(sigemptyset(&signals) == 0 && sigaddset(&signals, SIGIO) == 0);
    CHECK(pthread_sigmask(SIG_BLOCK, &signals, NULL) == 0);
    CHECK(fcntl(heads, F_SETOWN, getpid()) == 0);
    CHECK(fcntl(heads, F_SETLEASE, F_WRLCK) == 0);
    pthread_t opener;
    CHECK(pthread_create(&opener, NULL, open_corrupt_heads, NULL) == 0);
    struct timespec timeout = {.tv_sec = 10};
    CHECK(sigtimedwait(&signals, NULL, &timeout) == SIGIO);
    CHECK(busy(primary));
    CHECK(busy(secondary));

    int ready[2], release[2];
    CHECK(pipe(ready) == 0 && pipe(release) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(ready[0]);
        close(release[1]);
        if (write(ready[1], "r", 1) != 1) _exit(2);
        _exit(receive_byte(release[0], 'x') ? 0 : 3);
    }
    CHECK(close(ready[1]) == 0 && close(release[0]) == 0);
    CHECK(receive_byte(ready[0], 'r'));
    CHECK(close(ready[0]) == 0);
    /* Both original inodes must still be locked on the far side of fork. */
    CHECK(busy(primary));
    CHECK(busy(secondary));
    CHECK(fcntl(heads, F_SETLEASE, F_UNLCK) == 0);
    CHECK(pthread_join(opener, NULL) == 0);

    CHECK(!busy(primary));
    CHECK(!busy(secondary));
    /* Restore the seeded empty legacy log by removing only the injected file. */
    CHECK(close(heads) == 0 && unlink("log/heads.bin") == 0);
    open_and_close();

    int status;
    CHECK(waitpid(child, &status, WNOHANG) == 0);
    CHECK(write(release[1], "x", 1) == 1);
    CHECK(close(release[1]) == 0);
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(close(primary) == 0 && close(secondary) == 0);
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    /* Also bound join and waitpid if the archive or the child stops responding. */
    alarm(20);
    CHECK(mkdir("store", 0700) == 0 && chdir("store") == 0);
    open_and_close();
    if (strcmp(argv[1], "primary") == 0) linked_primary();
    else if (strcmp(argv[1], "secondary") == 0) held_secondary();
    else if (strcmp(argv[1], "late") == 0) inherited_unwind();
    else return 2;
    return 0;
}
