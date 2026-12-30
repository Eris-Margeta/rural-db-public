/* R-12 candidate preflight and parent-owned child-status evidence.
 * Native Zig children qualify the source-level process-failure class, even
 * when the candidate probe reports a missing ABI prerequisite. Their I/O
 * never counts as candidate-linked production qualification. */
#define _POSIX_C_SOURCE 200809L
#include "rural_grove.h"
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int probe(void) {
    const uint32_t expected = RURAL_GROVE_ABI_VERSION_FULL;
    uint32_t actual = rural_grove_abi_version();
    int match = actual == expected;
    printf("{\"phase\":\"candidate-abi\",\"expected\":%" PRIu32
           ",\"actual\":%" PRIu32 ",\"status\":\"%s\"}\n",
           expected, actual, match ? "pass" : "missing-prerequisite");
    return match ? 0 : 3;
}

/* The parent receives child acknowledgements through the captured transcript
 * and accepts them only after this supervisor reports exit=0. SIGKILL is
 * observed with waitpid; no timing delay is treated as a successful crash. */
static int supervise(const char *executable, const char *expected) {
    int killed = strcmp(expected, "sigkill") == 0;
    if (!killed && strcmp(expected, "success") != 0) return 2;
    fflush(NULL);
    pid_t child = fork();
    if (child < 0) { perror("fork"); return 2; }
    if (child == 0) {
        execl(executable, executable, (char *)NULL);
        perror("exec");
        _exit(127);
    }
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) continue;
        perror("waitpid");
        return 2;
    }
    int sig = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    int pass = killed ? sig == SIGKILL : code == 0 && sig == 0;
    printf("{\"phase\":\"child-status\",\"exit\":%d,\"signal\":%d,\"status\":\"%s\"}\n",
           code, sig, pass ? "pass" : "fail");
    return pass ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--probe") == 0) return probe();
    if (argc == 4 && strcmp(argv[1], "--supervise") == 0)
        return supervise(argv[2], argv[3]);
    fprintf(stderr, "usage: recovery_crash --probe | --supervise <test-child> <success|sigkill>\n");
    return 2;
}
