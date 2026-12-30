/* fsize.c: a write failure (RLIMIT_FSIZE) returns an error, the engine then fails stop
   (OUTCOME_UNKNOWN until reopened), and a reopen keeps every acked receipt and appends again (RP-30, gap #33). */
#define _POSIX_C_SOURCE 200809L
#include "rural_grove.h"
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static const uint8_t NODE[] = "n";
static const uint8_t KIND[] = "k";
static const uint8_t AT[] = "2026-10-30T00:00:00Z";
#define NODE_LEN (sizeof(NODE) - 1)
#define KIND_LEN (sizeof(KIND) - 1)
#define AT_LEN (sizeof(AT) - 1)

static volatile sig_atomic_t hit_size_limit;

static void record_size_limit(int signo) {
  hit_size_limit = signo;
}

/* Recursively scan a directory; set *largest to the size of the largest regular file. */
static int scan_dir(const char *path, off_t *largest) {
  DIR *d = opendir(path);
  if (!d) return -1;
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    if (ent->d_name[0] == '.') continue;
    char fpath[4096];
    int n = snprintf(fpath, sizeof fpath, "%s/%s", path, ent->d_name);
    if (n < 0 || (size_t)n >= sizeof fpath) continue;
    struct stat st;
    if (stat(fpath, &st) != 0) continue;
    if (S_ISDIR(st.st_mode)) {
      if (scan_dir(fpath, largest) != 0) {
        closedir(d);
        return -1;
      }
    } else if (S_ISREG(st.st_mode) && st.st_size > *largest) {
      *largest = st.st_size;
    }
  }
  closedir(d);
  return 0;
}

static int limit_log_size(const char *dir, struct rlimit *old) {
  if (getrlimit(RLIMIT_FSIZE, old) != 0) {
    fprintf(stderr, "getrlimit errno=%d\n", errno);
    return 2;
  }

  /* Find largest file under <dir>/log/ */
  char logdir[4096];
  int nd = snprintf(logdir, sizeof logdir, "%s/log", dir);
  if (nd < 0 || (size_t)nd >= sizeof logdir) {
    fprintf(stderr, "logdir too long\n");
    return 2;
  }

  off_t largest = 0;
  if (scan_dir(logdir, &largest) != 0) {
    fprintf(stderr, "cannot scan %s errno=%d\n", logdir, errno);
    return 2;
  }

  struct rlimit new_rlim;
  new_rlim.rlim_cur = (rlim_t)(largest + 4096);
  new_rlim.rlim_max = old->rlim_max;
  if (setrlimit(RLIMIT_FSIZE, &new_rlim) != 0) {
    fprintf(stderr, "setrlimit errno=%d\n", errno);
    return 2;
  }

  return 0;
}

static int check_prefix(rural_grove_engine *e, const rural_grove_buf *receipts, size_t acked) {
  for (size_t i = 0; i < acked; i++) {
    rural_grove_buf out = {0};
    int32_t rc = rural_grove_log_read(e, NODE, NODE_LEN, i + 1, 1, &out);
    if (rc != 0) {
      fprintf(stderr, "fsize: FAIL read seq=%zu rc=%d\n", i + 1, (int)rc);
      return 1;
    }
    int equal = out.ptr && out.len == receipts[i].len &&
                memcmp(out.ptr, receipts[i].ptr, out.len) == 0;
    rural_grove_buf_free(out);
    if (!equal) {
      fprintf(stderr, "fsize: FAIL receipt mismatch seq=%zu acked=%zu\n", i + 1, acked);
      return 1;
    }
  }
  return 0;
}

static int do_fsize(const char *dir, int change_middle) {
  enum { warmup = 50, max_limited = 100000 };
  static rural_grove_buf receipts[warmup + max_limited];
  size_t acked = 0;
  struct sigaction action = {0};
  action.sa_handler = record_size_limit;
  sigemptyset(&action.sa_mask);
  if (sigaction(SIGXFSZ, &action, NULL) != 0) {
    perror("sigaction SIGXFSZ");
    return 2;
  }

  rural_grove_engine *e = NULL;
  int32_t rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &e);
  if (rc != 0) {
    fprintf(stderr, "open rc=%d\n", (int)rc);
    return 2;
  }

  int result = 1;
  struct rlimit old;
  int32_t fail_rc = 0;
  while (acked < warmup + max_limited) {
    if (acked == warmup && limit_log_size(dir, &old) != 0) {
      result = 2;
      goto done;
    }

    char body[64];
    int n = snprintf(body, sizeof body, "{\"b\":%zu}", acked);
    if (n < 0 || (size_t)n >= sizeof body) {
      fprintf(stderr, "body format\n");
      result = 2;
      goto done;
    }
    rural_grove_buf rec = {0};
    rc = rural_grove_log_append(e, NODE, NODE_LEN, KIND, KIND_LEN, AT, AT_LEN,
                                (const uint8_t *)body, (size_t)n, &rec);
    if (rc != 0) {
      if (acked < warmup) {
        fprintf(stderr, "initial append[%zu] rc=%d\n", acked, (int)rc);
        result = 3;
        goto done;
      }
      fail_rc = rc;
      break;
    }
    receipts[acked++] = rec;
    if (!rec.ptr || !rec.len) {
      fprintf(stderr, "fsize: FAIL empty acknowledgement seq=%zu\n", acked);
      goto done;
    }
  }
  if (!fail_rc) {
    fprintf(stderr, "fsize: FAIL no write error\n");
    goto done;
  }
  if (!hit_size_limit) {
    fprintf(stderr, "fsize: FAIL append rc=%d without SIGXFSZ\n", (int)fail_rc);
    goto done;
  }

  /* Lift the limit before testing the fence on the same handle. */
  if (setrlimit(RLIMIT_FSIZE, &old) != 0) {
    fprintf(stderr, "restore setrlimit errno=%d\n", errno);
    result = 2;
    goto done;
  }
  rural_grove_buf retry = {0};
  rc = rural_grove_log_append(e, NODE, NODE_LEN, KIND, KIND_LEN, AT, AT_LEN,
                              (const uint8_t *)"{\"c\":0}", 7, &retry);
  if (rc != RURAL_GROVE_OUTCOME_UNKNOWN) {
    fprintf(stderr, "fsize: FAIL fenced retry rc=%d (want %d)\n", (int)rc,
            RURAL_GROVE_OUTCOME_UNKNOWN);
    if (rc == 0) rural_grove_buf_free(retry);
    goto done;
  }

  rural_grove_close(e);
  e = NULL;
  rc = rural_grove_open((const uint8_t *)dir, strlen(dir), &e);
  if (rc != 0) {
    fprintf(stderr, "reopen rc=%d\n", (int)rc);
    result = 2;
    goto done;
  }

  uint64_t head = 0;
  rc = rural_grove_log_head(e, NODE, NODE_LEN, &head);
  if (rc != 0) {
    fprintf(stderr, "head rc=%d\n", (int)rc);
    result = 2;
    goto done;
  }
  if (head < acked || head > acked + 1) {
    fprintf(stderr, "fsize: FAIL head=%ju acked=%zu\n", (uintmax_t)head, acked);
    goto done;
  }
  /* Negative control changes only the in-memory expectation. */
  if (change_middle) {
    rural_grove_buf middle = receipts[acked / 2];
    middle.ptr[middle.len - 1] ^= 1;
  }
  if (check_prefix(e, receipts, acked) != 0) goto done;

  /* The reopened engine appends again. */
  for (uint64_t i = 0; i < 10; i++) {
    char body[64];
    int n = snprintf(body, sizeof body, "{\"c\":%llu}", (unsigned long long)i);
    if (n < 0 || (size_t)n >= sizeof body) {
      fprintf(stderr, "body format\n");
      result = 2;
      goto done;
    }
    rural_grove_buf rec = {0};
    rc = rural_grove_log_append(e, NODE, NODE_LEN, KIND, KIND_LEN, AT, AT_LEN,
                                 (const uint8_t *)body, (size_t)n, &rec);
    if (rc != 0) {
      printf("fsize: FAIL append after reopen rc=%d\n", (int)rc);
      goto done;
    }
    if (!rec.ptr || !rec.len) {
      fprintf(stderr, "fsize: FAIL empty acknowledgement after reopen\n");
      rural_grove_buf_free(rec);
      goto done;
    }
    rural_grove_buf_free(rec);
  }
  uint64_t head2 = 0;
  rc = rural_grove_log_head(e, NODE, NODE_LEN, &head2);
  if (rc != 0 || head2 != head + 10) {
    printf("fsize: FAIL head after reopen appends rc=%d head=%llu want=%llu\n", (int)rc,
           (unsigned long long)head2, (unsigned long long)(head + 10));
    goto done;
  }

  printf("fsize: ok acked=%zu head=%ju fail_rc=%d\n", acked, (uintmax_t)head, (int)fail_rc);
  result = 0;

done:
  if (e) rural_grove_close(e);
  for (size_t i = 0; i < acked; i++) rural_grove_buf_free(receipts[i]);
  return result;
}

int main(int argc, char **argv) {
  int change_middle = argc == 3 && strcmp(argv[2], "--change-middle") == 0;
  if (argc != 2 && !change_middle) {
    fprintf(stderr, "usage: fsize <dir> [--change-middle]\n");
    return 2;
  }
  return do_fsize(argv[1], change_middle);
}
