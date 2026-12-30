/* group_append_client.c: many writers share one sync (ABI 1.9, docs/rural/ABI-1.9.md). It includes ONLY rural.h and
 * links against librural.a. Exits non-zero on the first broken promise.
 *
 * group <empty-store-dir> <kills> <seed>
 *   1. 16 threads append without waiting, then wait. After each wait: the durable mark covers the number, and the row
 *      is read back byte for byte. Prints syncs per row and the delay of append + wait.
 *   2. Numbers never given out are refused by name; nothing above the mark can be read.
 *   3. Rows nobody waited for are there after close and open.
 *   4. A body the checker would call corrupt is refused by both appends, and takes no number (ABI-1.9.md, "The body of
 *      a row").
 *   5. <kills> times: a child does the same as in 1 and reports a row only after its wait returned; it is killed at a
 *      seeded moment; every reported row must be in the store.
 *   6. rural_fsck calls the store clean. The last line names the number of rows in the store.
 * read <store-dir> <rows>
 *   Opens the store, reads <rows> rows, appends one the old way and reads it back. Uses no call newer than ABI 1.8:
 *   compiled against the 1.8 header and archive it shows that the old library opens a store written with groups. */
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
#define KIND U("note"), 4
#define AT U("2026-12-26T00:00:00Z"), 20

static void die(rural_engine *e, const char *step, long long got) {
  uint8_t name[128] = {0};
  if (e != NULL) (void)rural_last_error(e, name, sizeof name - 1);
  fprintf(stderr, "group_append_client: FAIL %s got=%lld last_error=%s\n", step, got, (const char *)name);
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
static int holds(rural_buf record, const char *text) {
  size_t n = strlen(text);
  for (size_t i = 0; i + n <= record.len; i++)
    if (memcmp(record.ptr + i, text, n) == 0) return 1;
  return 0;
}
static void row_is_there(rural_engine *e, uint64_t seq, const char *body, const rural_buf *receipt) {
  rural_buf record = {0};
  int32_t rc = rural_log_read(e, NODE, seq, 1, &record);
  if (rc != RURAL_OK) die(e, "log_read", rc);
  if (record.len == 0) die(e, "a row called durable is not in the store, row", (long long)seq);
  if (!holds(record, body)) die(e, "a row called durable holds another body, row", (long long)seq);
  if (receipt != NULL && (receipt->len != record.len || memcmp(receipt->ptr, record.ptr, record.len) != 0))
    die(e, "the row differs from its receipt, row", (long long)seq);
  rural_buf_free(record);
}

static int read_mode(const char *dir, uint64_t rows) {
  rural_engine *e = open_store(dir);
  if (head_of(e) != rows) die(e, "log_head differs from the rows expected", (long long)head_of(e));
  uint64_t audits = 0;
  for (uint64_t seq = 1; seq <= rows; seq++) {
    /* Opening after a kill that tore the log's end appends one audit row, which names the bytes it dropped. */
    rural_buf record = {0};
    int32_t got = rural_log_read(e, NODE, seq, 1, &record);
    if (got != RURAL_OK || record.len == 0) die(e, "log_read, row", (long long)seq);
    if (holds(record, "\"bytes_dropped\"")) audits++;
    else if (!holds(record, "\"w\":")) die(e, "a row nobody wrote, row", (long long)seq);
    rural_buf_free(record);
  }
  rural_buf receipt = {0};
  const char *body = "{\"w\":\"one row the old way\"}";
  int32_t rc = rural_log_append(e, NODE, KIND, AT, U(body), strlen(body), &receipt);
  if (rc != RURAL_OK) die(e, "log_append", rc);
  row_is_there(e, rows + 1, body, &receipt);
  rural_buf_free(receipt);
  rural_close(e);
  printf("group_append_client: OK read abi=0x%08x audits=%llu rows=%llu\n", (unsigned)rural_abi_version(),
         (unsigned long long)audits, (unsigned long long)rows + 1);
  return 0;
}

#if RURAL_ABI_MINOR >= 9
enum { WRITERS = 16, ROUNDS = 60 };
typedef struct { uint64_t seq; uint32_t life, writer, round; } ack;
typedef struct { rural_engine *e; uint32_t life, writer; int pipe; double *delay; } writer;

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}
static void body_of(char out[96], uint32_t life, uint32_t w, uint32_t round) {
  snprintf(out, 96, "{\"life\":%u,\"round\":%u,\"w\":%u}", (unsigned)life, (unsigned)round, (unsigned)w);
}
/* The one place that decides when a row may be reported. */
static uint64_t append_and_wait(rural_engine *e, const char *body, rural_buf *receipt) {
  uint64_t seq = 0, mark = 0;
  int32_t rc = rural_log_append_soft(e, NODE, KIND, AT, U(body), strlen(body), receipt, &seq);
  if (rc != RURAL_OK || seq == 0 || receipt->len == 0) die(e, "log_append_soft", rc);
  if ((rc = rural_log_wait(e, NODE, seq)) != RURAL_OK) die(e, "log_wait", rc);
  if ((rc = rural_log_durable(e, NODE, &mark)) != RURAL_OK) die(e, "log_durable", rc);
  if (mark < seq) die(e, "wait returned but the durable mark is below the row, mark", (long long)mark);
  return seq;
}
static void *write_rows(void *arg) {
  writer *w = arg;
  for (uint32_t round = 0; w->pipe >= 0 || round < ROUNDS; round++) {
    char body[96];
    rural_buf receipt = {0};
    body_of(body, w->life, w->writer, round);
    double from = now();
    uint64_t seq = append_and_wait(w->e, body, &receipt);
    if (w->pipe < 0) {
      w->delay[round] = now() - from;
      row_is_there(w->e, seq, body, &receipt);
    } else {
      ack a = {seq, w->life, w->writer, round};
      if (write(w->pipe, &a, sizeof a) != (ssize_t)sizeof a) _exit(1); /* one write, below PIPE_BUF: whole */
    }
    rural_buf_free(receipt);
  }
  return NULL;
}
static void run_writers(rural_engine *e, uint32_t life, int pipe, double *delay) {
  pthread_t thread[WRITERS];
  writer w[WRITERS];
  for (uint32_t i = 0; i < WRITERS; i++) {
    w[i] = (writer){e, life, i, pipe, delay == NULL ? NULL : delay + i * ROUNDS};
    if (pthread_create(&thread[i], NULL, write_rows, &w[i]) != 0) die(e, "pthread_create", i);
  }
  for (uint32_t i = 0; i < WRITERS; i++) pthread_join(thread[i], NULL);
}
static unsigned long long file_syncs(rural_engine *e, unsigned long long *directory) {
  rural_buf json = {0};
  char text[4096] = {0};
  int32_t rc = rural_stats(e, 0, &json);
  if (rc != RURAL_OK || json.len >= sizeof text) die(e, "stats", rc);
  memcpy(text, json.ptr, json.len);
  rural_buf_free(json);
  const char *syncs = strstr(text, "\"syncs\":{");
  unsigned long long file = 0;
  if (syncs == NULL || sscanf(syncs, "\"syncs\":{\"directory\":%llu,\"file\":%llu}", directory, &file) != 2)
    die(e, "stats has no syncs", 0);
  return file;
}
static int by_size(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}
static void refused(rural_engine *e, uint64_t seq) {
  uint8_t name[64] = {0};
  int32_t rc = rural_log_wait(e, NODE, seq);
  (void)rural_last_error(e, name, sizeof name - 1);
  if (rc != RURAL_INVALID_PATH || strcmp((const char *)name, "InvalidRecord") != 0)
    die(e, "a wait for a number never given out must be refused as InvalidRecord, rc", rc);
}
static void bodies_refused(rural_engine *e) {
  static char deep[5 + 64 + 64 + 2]; /* 65 levels: the object and 64 arrays */
  memcpy(deep, "{\"a\":", 5);
  memset(deep + 5, '[', 64);
  memset(deep + 69, ']', 64);
  deep[133] = '}';
  const char *const wrong[] = {"{\"w\":1,\"life\":2}", "{\"w\":1,\"w\":2}", "{\"w\": 1}", "{\"w\":\"\\x\"}", deep};
  uint64_t before = head_of(e);
  for (size_t i = 0; i < 2 * (sizeof wrong / sizeof wrong[0]); i++) {
    const char *body = wrong[i / 2];
    uint8_t name[64] = {0};
    rural_buf receipt = {0};
    uint64_t seq = 0;
    int32_t rc = i % 2 == 0 ? rural_log_append(e, NODE, KIND, AT, U(body), strlen(body), &receipt)
                            : rural_log_append_soft(e, NODE, KIND, AT, U(body), strlen(body), &receipt, &seq);
    (void)rural_last_error(e, name, sizeof name - 1);
    if (rc != RURAL_INVALID_PATH || strcmp((const char *)name, "InvalidRecord") != 0 || receipt.len != 0 || seq != 0) {
      fprintf(stderr, "group_append_client: body %s\n", body);
      die(e, "a body the checker calls corrupt must be refused as InvalidRecord, rc", rc);
    }
  }
  if (head_of(e) != before) die(e, "a refused body took a number, head", (long long)head_of(e));
}
static void checker_is_clean(const char *dir) {
  rural_buf report = {0};
  int32_t rc = rural_fsck(U(dir), strlen(dir), 0, &report);
  if (rc != RURAL_OK) {
    fprintf(stderr, "%.*s\n", (int)report.len, (const char *)report.ptr);
    die(NULL, "rural_fsck does not call the store clean, rc", rc);
  }
  rural_buf_free(report);
}
static void kill_once(const char *dir, uint32_t life, uint64_t reports, unsigned long long *told) {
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
  enum { MOST = 65536 };
  static ack seen[MOST];
  size_t n = 0;
  ssize_t got;
  /* After the kill the pipe still holds what was reported before it: read to the end. */
  while (n < MOST && (got = read(fd[0], &seen[n], sizeof(ack))) == (ssize_t)sizeof(ack))
    if (++n == reports && kill(child, SIGKILL) != 0) die(NULL, "kill", errno);
  close(fd[0]);
  int status = 0;
  if (waitpid(child, &status, 0) != child) die(NULL, "waitpid", errno);
  if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) die(NULL, "the child ended by itself, status", status);
  rural_engine *e = open_store(dir);
  for (size_t i = 0; i < n; i++) {
    char body[96];
    body_of(body, seen[i].life, seen[i].writer, seen[i].round);
    row_is_there(e, seen[i].seq, body, NULL);
  }
  *told += n;
  rural_close(e);
}

static int group_mode(const char *dir, uint32_t kills, uint64_t seed) {
  static double delay[WRITERS * ROUNDS];
  const unsigned rows = WRITERS * ROUNDS;
  if (rural_abi_version() != RURAL_ABI_VERSION_FULL) die(NULL, "rural_abi_version", rural_abi_version());

  rural_engine *e = open_store(dir);
  unsigned long long dir0 = 0, dir1 = 0;
  unsigned long long file0 = file_syncs(e, &dir0);
  run_writers(e, 0, -1, delay);
  unsigned long long syncs = file_syncs(e, &dir1) - file0;
  syncs += dir1 - dir0;
  if (head_of(e) != rows) die(e, "log_head after the writers", (long long)head_of(e));
  qsort(delay, rows, sizeof delay[0], by_size);
  printf("group_append_client: writers=%d rows=%u syncs=%llu syncs_per_row=%.3f p50_ms=%.2f p99_ms=%.2f\n", WRITERS, rows,
         syncs, (double)syncs / rows, delay[rows / 2], delay[rows * 99 / 100]);

  refused(e, 0);
  refused(e, (uint64_t)rows + 1);
  uint64_t seq = 0, mark = 0;
  for (unsigned i = 1; i <= 5; i++) {
    rural_buf receipt = {0};
    int32_t rc = rural_log_append_soft(e, NODE, KIND, AT, U("{\"w\":\"nobody waits\"}"), 20, &receipt, &seq);
    if (rc != RURAL_OK || seq != rows + i) die(e, "log_append_soft without a wait", rc);
    rural_buf_free(receipt);
  }
  int32_t rc = rural_log_durable(e, NODE, &mark);
  rural_buf above = {0};
  if (rc != RURAL_OK || mark != rows || head_of(e) != rows) die(e, "the mark moved without a sync", (long long)mark);
  if ((rc = rural_log_read(e, NODE, rows + 1, 5, &above)) != RURAL_OK || above.len != 0)
    die(e, "a row above the mark was read", (long long)above.len);
  rural_buf_free(above);
  refused(e, seq + 1);
  rural_close(e);
  e = open_store(dir);
  if (head_of(e) != seq) die(e, "close lost rows nobody waited for, head", (long long)head_of(e));
  row_is_there(e, seq, "nobody waits", NULL);
  bodies_refused(e);
  rural_close(e);

  unsigned long long told = 0;
  for (uint32_t i = 1; i <= kills; i++) {
    seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
    kill_once(dir, i, 1 + seed % 48, &told);
  }
  e = open_store(dir);
  uint64_t head = head_of(e);
  rural_close(e);
  checker_is_clean(dir);
  printf("group_append_client: OK kills=%u told=%llu lost=0 rows=%llu\n", (unsigned)kills, told, (unsigned long long)head);
  return 0;
}
#endif

int main(int argc, char **argv) {
  if (argc == 4 && strcmp(argv[1], "read") == 0) return read_mode(argv[2], strtoull(argv[3], NULL, 10));
#if RURAL_ABI_MINOR >= 9
  if (argc == 5 && strcmp(argv[1], "group") == 0)
    return group_mode(argv[2], (uint32_t)strtoul(argv[3], NULL, 10), strtoull(argv[4], NULL, 10) | 1);
#endif
  fprintf(stderr, "usage: group_append_client group <empty-store-dir> <kills> <seed> | read <store-dir> <rows>\n");
  return 2;
}
