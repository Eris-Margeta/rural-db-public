#define _POSIX_C_SOURCE 200809L
#include "compat.h"
#define rural_open_v1 compat_open_v1
#define main group_append_fixture_main
#include "../abi19/group_append_client.c"
#undef main
#undef rural_open_v1

enum { UNWAITED = 5, RECEIPT_LIMIT = 512 };

typedef struct {
  writer work;
  pthread_mutex_t *start;
} served_writer;

static void *write_served(void *arg) {
  served_writer *w = arg;
  if (pthread_mutex_lock(w->start) != 0 || pthread_mutex_unlock(w->start) != 0)
    die(w->work.e, "served group start gate", 0);
  return write_rows(&w->work);
}

static uint64_t durable_of(rural_engine *e) {
  uint64_t mark = 0;
  int32_t rc = rural_log_durable(e, NODE, &mark);
  if (rc != RURAL_OK) die(e, "served durable mark", rc);
  return mark;
}

static void record_row(FILE *evidence, rural_buf raw) {
  if (raw.len == 0 || raw.len > RECEIPT_LIMIT) die(NULL, "evidence receipt size", (long long)raw.len);
  uint32_t length = (uint32_t)raw.len;
  if (fwrite(&length, sizeof(length), 1, evidence) != 1 || fwrite(raw.ptr, 1, raw.len, evidence) != raw.len)
    die(NULL, "write receipt evidence", errno);
}

static int served_group(const char *dir, const char *path) {
  const uint64_t rows = WRITERS * ROUNDS;
  static double delays[WRITERS][ROUNDS];
  served_writer writers[WRITERS];
  pthread_t threads[WRITERS];
  pthread_mutex_t start = PTHREAD_MUTEX_INITIALIZER;
  rural_engine *observer = open_store(dir);
  if (head_of(observer) != 0 || rural_abi_version() != RURAL_ABI_VERSION_FULL)
    die(observer, "initial head or ABI", 0);
  if (pthread_mutex_lock(&start) != 0) die(observer, "lock group start", 0);
  for (uint32_t i = 0; i < WRITERS; i++) {
    writers[i] = (served_writer){.work = {open_store(dir), 0, i, -1, delays[i]}, .start = &start};
    if (pthread_create(&threads[i], NULL, write_served, &writers[i]) != 0)
      die(observer, "pthread_create", i);
  }
  if (pthread_mutex_unlock(&start) != 0) die(observer, "release group start", 0);
  for (uint32_t i = 0; i < WRITERS; i++) {
    if (pthread_join(threads[i], NULL) != 0) die(observer, "pthread_join", i);
    rural_close(writers[i].work.e);
  }
  if (pthread_mutex_destroy(&start) != 0) die(observer, "destroy group start", 0);
  if (head_of(observer) != rows || durable_of(observer) != rows)
    die(observer, "waited group head and mark", (long long)rows);
  refused(observer, 0);
  refused(observer, rows + 1);
  bodies_refused(observer);

  FILE *evidence = fopen(path, "wbx");
  if (evidence == NULL) die(NULL, "create independent receipt evidence", errno);
  for (uint64_t row = 1; row <= rows; row++) {
    rural_buf raw = {0};
    int32_t rc = rural_log_read(observer, NODE, row, 1, &raw);
    if (rc != RURAL_OK) die(observer, "capture waited receipt", rc);
    record_row(evidence, raw);
    rural_buf_free(raw);
  }

  rural_engine *soft = open_store(dir);
  for (uint64_t i = 1; i <= UNWAITED; i++) {
    uint64_t seq = 0;
    rural_buf raw = {0};
    const char *body = "{\"w\":\"nobody waits\"}";
    int32_t rc = rural_log_append_soft(soft, NODE, KIND, AT, U(body), strlen(body), &raw, &seq);
    if (rc != RURAL_OK || seq != rows + i || !holds(raw, body))
      die(soft, "served soft assignment", rc);
    record_row(evidence, raw);

    /* A daemon may commit a soft row before or during this observation.
       The sampled marks bound the read, regardless of group timing. */
    const uint64_t before = durable_of(observer);
    rural_buf readback = {0};
    rc = rural_log_read(observer, NODE, seq, 1, &readback);
    const uint64_t after = durable_of(observer);
    if (rc != RURAL_OK || before < rows || after < before || after > seq)
      die(observer, "served soft mark bounds", rc);
    if (readback.len == 0) {
      if (seq <= before) die(observer, "covered soft row was not readable", (long long)seq);
    } else if (seq > after || readback.len != raw.len || memcmp(readback.ptr, raw.ptr, raw.len) != 0) {
      die(observer, "soft read exceeded the mark or changed bytes", (long long)seq);
    }
    rural_buf_free(readback);
    rural_buf_free(raw);
  }
  rural_close(soft);
  if (fflush(evidence) != 0 || fsync(fileno(evidence)) != 0 || fclose(evidence) != 0)
    die(NULL, "flush receipt evidence", errno);
  rural_close(observer);
  printf("RU-05 C served group PASS writers=%d waited=%llu unwaited=%d\n",
         WRITERS, (unsigned long long)rows, UNWAITED);
  return 0;
}

static int served_reopen(const char *dir, const char *path) {
  const uint64_t rows = WRITERS * ROUNDS + UNWAITED;
  rural_engine *e = open_store(dir);
  if (head_of(e) != rows || durable_of(e) != rows) die(e, "reopened served group lost rows", (long long)rows);
  FILE *evidence = fopen(path, "rb");
  if (evidence == NULL) die(NULL, "open receipt evidence", errno);
  for (uint64_t row = 1; row <= rows; row++) {
    uint8_t bytes[RECEIPT_LIMIT];
    uint32_t length = 0;
    if (fread(&length, sizeof(length), 1, evidence) != 1 || length == 0 || length > sizeof(bytes) ||
        fread(bytes, 1, length, evidence) != length)
      die(NULL, "truncated receipt evidence", (long long)row);
    rural_buf raw = {0};
    int32_t rc = rural_log_read(e, NODE, row, 1, &raw);
    if (rc != RURAL_OK || raw.len != length || memcmp(raw.ptr, bytes, length) != 0)
      die(e, "reopened served receipt differs", (long long)row);
    rural_buf_free(raw);
  }
  if (fgetc(evidence) != EOF || ferror(evidence) != 0 || fclose(evidence) != 0)
    die(NULL, "extra bytes in receipt evidence", 0);
  rural_close(e);
  printf("RU-05 C served restart PASS exact_receipts=%llu\n", (unsigned long long)rows);
  return 0;
}

static void status_is(rural_engine *e, int32_t rc, int32_t expected, const char *reason) {
  if (rc != expected) die(e, reason, rc);
  if (e != NULL && expected != RURAL_OK) {
    uint8_t detail[64] = {0};
    size_t count = rural_last_error(e, detail, sizeof(detail));
    if (count != strlen(reason) || count > sizeof(detail) || memcmp(detail, reason, count) != 0)
      die(e, reason, rc);
  }
}

static int wrong_store(const char *dir, const char *path) {
  rural_engine *e = open_store(dir);
  const uint64_t before = head_of(e);
  uint8_t body[] = "{\"w\":\"wrong-store pending\",\"z\":1}";
  rural_buf returned = {0};
  status_is(e, rural_log_append(e, NODE, KIND, AT, body, sizeof(body) - 1, &returned),
            RURAL_OUTCOME_UNKNOWN, "ServerGone");
  if (returned.ptr != NULL || returned.len != 0) die(e, "lost reply returned outputs", 0);
  body[sizeof(body) - 3] = '2'; /* Resume must use the original bytes. */

  rural_engine *rejected = e;
  status_is(NULL, rural_connect(U(dir), strlen(dir), NULL, 0, &rejected),
            RURAL_WRONG_NODE, "wrong-store connect code");
  if (rejected != NULL) die(NULL, "wrong-store connect exposed a handle", 0);
  status_is(e, rural_resume(e), RURAL_WRONG_NODE, "WrongStore");
  status_is(e, rural_resume(e), RURAL_OK, "same-store resume");
  status_is(e, rural_log_append(e, NODE, KIND, AT, body, sizeof(body) - 1, &returned),
            RURAL_ADAPTER, "RequestPending");
  if (returned.ptr != NULL || returned.len != 0) die(e, "pending mismatch returned outputs", 0);
  body[sizeof(body) - 3] = '1';
  status_is(e, rural_log_append(e, NODE, KIND, AT, body, sizeof(body) - 1, &returned),
            RURAL_OK, "collect original append");
  if (!holds(returned, (const char *)body) || head_of(e) != before + 1)
    die(e, "same-store resume changed receipt or head", 0);
  FILE *evidence = fopen(path, "rb");
  if (evidence == NULL) die(NULL, "open dropped receipt evidence", errno);
  for (size_t i = 0; i < returned.len; i++)
    if (fgetc(evidence) != returned.ptr[i]) die(e, "collected bytes differ from dropped receipt", (long long)i);
  if (fgetc(evidence) != EOF || ferror(evidence) != 0 || fclose(evidence) != 0)
    die(NULL, "extra bytes in dropped receipt evidence", 0);
  row_is_there(e, before + 1, (const char *)body, &returned);
  rural_buf_free(returned);
  rural_close(e);
  puts("RU-05 C wrong store PASS typed refusal, exact pending append");
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 4 && strcmp(argv[1], "served-group") == 0) return served_group(argv[2], argv[3]);
  if (argc == 4 && strcmp(argv[1], "served-reopen") == 0) return served_reopen(argv[2], argv[3]);
  if (argc == 4 && strcmp(argv[1], "wrong-store") == 0) return wrong_store(argv[2], argv[3]);
  if (argc == 3 && strcmp(argv[1], "offline-check") == 0) {
    checker_is_clean(argv[2]);
    return 0;
  }
  return group_append_fixture_main(argc, argv);
}
