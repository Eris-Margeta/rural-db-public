/* group_append_kill.c: 16 writers share syncs (ABI 1.9) under seeded SIGKILL. No row called durable may be lost.
 *
 * usage: group_append_kill <empty-store-dir> <kills> <seed>
 *   1. 16 threads append without a sync and wait: prints syncs per row and the delay of append + wait.
 *   2. <kills> times: a child opens the store, its 16 threads go on writing and report a row only after its wait
 *      returned; it is killed a seeded moment after a seeded number of reports. The store is opened again and every
 *      reported row must be there, byte for byte of its body.
 *   3. At the end every row ever reported is read once more.
 * A process kill cannot show what a power cut does (scripts/grove_powerloss.zsh models that). */
#define _POSIX_C_SOURCE 200809L
#include "rural.h"
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define U(s) ((const uint8_t *)(s))
#define NODE U("n19"), 3

enum { WRITERS = 16, ROUNDS = 60, MOST_REPORTS = 48, MOST_DELAY_US = 4000 };

typedef struct { uint64_t seq; uint32_t life, writer, round; } ack;
typedef struct { rural_engine *e; uint32_t life, writer; int pipe; double *delay; } writer;

static void die(rural_engine *e, const char *step, long long got) {
  uint8_t name[128] = {0};
  if (e != NULL) (void)rural_last_error(e, name, sizeof name - 1);
  fprintf(stderr, "group_append_kill: FAIL %s got=%lld last_error=%s\n", step, got, (const char *)name);
  _exit(1);
}
static rural_engine *open_store(const char *dir) {
  rural_engine *e = NULL;
  int32_t rc = rural_open_v1(U(dir), strlen(dir), NODE, &e);
  if (rc != RURAL_OK || e == NULL) die(NULL, "open_v1", rc);
  return e;
}
static uint64_t head_of(rural_engine *e) {
  uint64_t head = 0;
  int32_t rc = rural_log_head(e, NODE, &head);
  if (rc != RURAL_OK) die(e, "log_head", rc);
  return head;
}
static void body_of(char out[96], uint32_t life, uint32_t w, uint32_t round) {
  snprintf(out, 96, "{\"life\":%u,\"round\":%u,\"w\":%u}", (unsigned)life, (unsigned)round, (unsigned)w); /* sorted keys */
}
static void row_is_there(rural_engine *e, const ack *a) {
  char body[96];
  body_of(body, a->life, a->writer, a->round);
  size_t n = strlen(body);
  rural_buf record = {0};
  int32_t rc = rural_log_read(e, NODE, a->seq, 1, &record);
  if (rc != RURAL_OK) die(e, "log_read", rc);
  if (record.len == 0) die(e, "lost: a row called durable is not in the store, row", (long long)a->seq);
  size_t i = 0;
  while (i + n <= record.len && memcmp(record.ptr + i, body, n) != 0) i++;
  if (i + n > record.len) die(e, "lost: a row called durable holds another body, row", (long long)a->seq);
  rural_buf_free(record);
}
static double now_ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}
static uint64_t append_soft(rural_engine *e, const char *body) {
  uint64_t seq = 0;
  rural_buf receipt = {0};
  int32_t rc = rural_log_append_soft(e, NODE, U("note"), 4, U("2026-12-26T00:00:00Z"), 20, U(body), strlen(body),
                                     &receipt, &seq);
  if (rc != RURAL_OK || seq == 0) die(e, "log_append_soft", rc);
  rural_buf_free(receipt);
  return seq;
}
static void wait_durable(rural_engine *e, uint64_t seq) {
  uint64_t mark = 0;
  int32_t rc = rural_log_wait(e, NODE, seq);
  if (rc != RURAL_OK) die(e, "log_wait", rc);
  if ((rc = rural_log_durable(e, NODE, &mark)) != RURAL_OK || mark < seq)
    die(e, "the durable mark is below a row waited for, mark", (long long)mark);
}
/* Calls a row durable: to the parent through the pipe, or only checked here when there is none. */
static void report(const writer *w, uint64_t seq, uint32_t round) {
  ack a = {seq, w->life, w->writer, round};
  if (w->pipe >= 0 && write(w->pipe, &a, sizeof a) != (ssize_t)sizeof a) _exit(1); /* below PIPE_BUF: whole */
}
static void *write_rows(void *arg) {
  writer *w = arg;
  for (uint32_t round = 0; w->pipe >= 0 || round < ROUNDS; round++) {
    char body[96];
    body_of(body, w->life, w->writer, round);
    double from = now_ms();
    uint64_t seq = append_soft(w->e, body);
    wait_durable(w->e, seq);
    report(w, seq, round); /* never before the wait returned */
    if (w->pipe < 0) {
      w->delay[round] = now_ms() - from;
      ack a = {seq, w->life, w->writer, round};
      row_is_there(w->e, &a);
    }
  }
  return NULL;
}
static void run_writers(rural_engine *e, uint32_t life, int pipe_fd, double *delay) {
  pthread_t thread[WRITERS];
  writer w[WRITERS];
  for (uint32_t i = 0; i < WRITERS; i++) {
    w[i] = (writer){e, life, i, pipe_fd, delay == NULL ? NULL : delay + i * ROUNDS};
    if (pthread_create(&thread[i], NULL, write_rows, &w[i]) != 0) die(e, "pthread_create", i);
  }
  for (uint32_t i = 0; i < WRITERS; i++) pthread_join(thread[i], NULL);
}
static unsigned long long syncs_of(rural_engine *e) {
  rural_buf json = {0};
  char text[4096] = {0};
  int32_t rc = rural_stats(e, 0, &json);
  if (rc != RURAL_OK || json.len >= sizeof text) die(e, "stats", rc);
  memcpy(text, json.ptr, json.len);
  rural_buf_free(json);
  const char *syncs = strstr(text, "\"syncs\":{");
  unsigned long long directory = 0, file = 0;
  if (syncs == NULL || sscanf(syncs, "\"syncs\":{\"directory\":%llu,\"file\":%llu}", &directory, &file) != 2)
    die(e, "stats has no syncs", 0);
  return directory + file;
}
static int by_size(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}
/* Every report of all lives, for the last reading. */
static ack *all = NULL;
static size_t told = 0, room = 0;
static void keep(const ack *a) {
  if (told == room) {
    room = room == 0 ? 65536 : 2 * room;
    all = realloc(all, room * sizeof *all);
    if (all == NULL) die(NULL, "out of memory", (long long)room);
  }
  all[told++] = *a;
}
static void kill_once(const char *dir, uint32_t life, uint64_t reports, long delay_us) {
  int fd[2];
  if (pipe(fd) != 0) die(NULL, "pipe", errno);
  pid_t child = fork();
  if (child < 0) die(NULL, "fork", errno);
  if (child == 0) {
    close(fd[0]);
    run_writers(open_store(dir), life, fd[1], NULL);
    _exit(1);
  }
  close(fd[1]);
  size_t first = told, n = 0;
  ack a;
  /* After the kill the pipe still holds what was reported before it: read to the end. */
  while (read(fd[0], &a, sizeof a) == (ssize_t)sizeof a) {
    keep(&a);
    if (++n == reports) {
      struct timespec t = {0, delay_us * 1000};
      (void)nanosleep(&t, NULL);
      if (kill(child, SIGKILL) != 0) die(NULL, "kill", errno);
    }
  }
  close(fd[0]);
  int status = 0;
  if (waitpid(child, &status, 0) != child) die(NULL, "waitpid", errno);
  if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) die(NULL, "the child ended by itself, status", status);
  rural_engine *e = open_store(dir);
  for (size_t i = first; i < told; i++) row_is_there(e, &all[i]);
  rural_close(e);
}

int main(int argc, char **argv) {
  if (argc != 4) {
    fprintf(stderr, "usage: group_append_kill <empty-store-dir> <kills> <seed>\n");
    return 2;
  }
  const char *dir = argv[1];
  uint32_t kills = (uint32_t)strtoul(argv[2], NULL, 10);
  uint64_t seed = strtoull(argv[3], NULL, 10) | 1;
  static double delay[WRITERS * ROUNDS];
  const unsigned rows = WRITERS * ROUNDS;

  rural_engine *e = open_store(dir);
  unsigned long long before = syncs_of(e);
  run_writers(e, 0, -1, delay);
  unsigned long long syncs = syncs_of(e) - before;
  if (head_of(e) != rows) die(e, "log_head after the writers", (long long)head_of(e));
  rural_close(e);
  qsort(delay, rows, sizeof delay[0], by_size);
  printf("group_append_kill: writers=%d rows=%u syncs=%llu syncs_per_row=%.3f p50_ms=%.2f p99_ms=%.2f\n", WRITERS, rows,
         syncs, (double)syncs / rows, delay[rows / 2], delay[rows * 99 / 100]);
  fflush(stdout); /* before the forks */

  for (uint32_t i = 1; i <= kills; i++) {
    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
    kill_once(dir, i, 1 + seed % MOST_REPORTS, (long)((seed >> 32) % MOST_DELAY_US));
  }
  e = open_store(dir);
  for (size_t i = 0; i < told; i++) row_is_there(e, &all[i]);
  uint64_t head = head_of(e);
  rural_close(e);
  free(all);
  printf("group_append_kill: OK kills=%u told=%zu lost=0 rows=%llu\n", (unsigned)kills, told, (unsigned long long)head);
  return 0;
}
