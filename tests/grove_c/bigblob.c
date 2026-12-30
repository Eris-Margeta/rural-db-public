/* RP-33 bigblob.c: 64 MiB blob round trip through the rural_grove C ABI, range read,
   reopen, and 256 MiB capacity rejection with code 7 (gap #36). */
#define _GNU_SOURCE 1 /* O_PATH and DT_DIR under -std=c11 */
#include <rural_grove.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#define BIGLEN (64u * 1024u * 1024u) /* 64 MiB */
#define RANGE_START (32u * 1024u * 1024u) /* 32 MiB */
#define RANGE_LEN 4096u
#define OVERLEN (256u * 1024u * 1024u + 1u) /* 256 MiB + 1 */
#define HWM_LIMIT_KB 1048576u /* 1 GiB */

static uint64_t xstate;

static uint64_t xs64(void) {
  xstate ^= xstate << 13;
  xstate ^= xstate >> 7;
  xstate ^= xstate << 17;
  return xstate;
}

static void fill(uint8_t *buf, size_t n) {
  for (size_t k = 0; k + 8 <= n; k += 8) {
    uint64_t v = xs64();
    memcpy(buf + k, &v, 8);
  }
  if (n % 8 != 0) {
    uint64_t v = xs64();
    memcpy(buf + (n - n % 8), &v, n % 8);
  }
}

static int fail(const char *step) {
  printf("bigblob: FAIL %s\n", step);
  return 1;
}

enum tmp_scan_result {
  TMP_CLEAN,
  TMP_LEFTOVER,
  TMP_INCOMPLETE,
};

#define TMP_SCAN_MAX_DEPTH 4

/* Enumerate directories through depth four, with the store root at depth zero. */
static enum tmp_scan_result find_tmp_at(int parent_fd, const char *name, unsigned depth) {
  if (depth > TMP_SCAN_MAX_DEPTH) return TMP_INCOMPLETE;
  int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return TMP_INCOMPLETE;
  DIR *d = fdopendir(fd);
  if (d == NULL) {
    close(fd);
    return TMP_INCOMPLETE;
  }

  enum tmp_scan_result result = TMP_CLEAN;
  while (result == TMP_CLEAN) {
    errno = 0;
    struct dirent *ent = readdir(d);
    if (ent == NULL) {
      if (errno != 0) result = TMP_INCOMPLETE;
      break;
    }
    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
      continue;
    if (strncmp(ent->d_name, "tmp-", 4) == 0) {
      result = TMP_LEFTOVER;
      break;
    }

    int is_dir = ent->d_type == DT_DIR;
    if (ent->d_type == DT_UNKNOWN) {
      struct stat st;
      if (fstatat(fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        result = TMP_INCOMPLETE;
        break;
      }
      is_dir = S_ISDIR(st.st_mode);
    }
    if (is_dir)
      result = find_tmp_at(fd, ent->d_name, depth + 1);
  }

  if (closedir(d) < 0 && result == TMP_CLEAN) return TMP_INCOMPLETE;
  return result;
}

static enum tmp_scan_result find_tmp(const char *dir) {
  if (*dir == '\0') return TMP_INCOMPLETE;
  char *path = strdup(dir);
  if (path == NULL) return TMP_INCOMPLETE;

  /* O_NOFOLLOW checks one component per open. O_PATH lets us cross
     search-only ancestors without reading their directory entries. */
  const int flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
  int fd = open(*dir == '/' ? "/" : ".", flags);
  char *state;
  for (char *part = strtok_r(path, "/", &state); fd >= 0 && part != NULL;
       part = strtok_r(NULL, "/", &state)) {
    int next = openat(fd, part, flags);
    close(fd);
    fd = next;
  }
  free(path);
  if (fd < 0) return TMP_INCOMPLETE;
  enum tmp_scan_result result = find_tmp_at(fd, ".", 0);
  close(fd);
  return result;
}

/* Reopen and read the whole blob back; 0 on success. */
static int read_back(const char *dir, const uint8_t *hash, const uint8_t *data) {
  rural_grove_engine *e = NULL;
  if (rural_grove_open((const uint8_t *)dir, strlen(dir), &e))
    return fail("reopen_open");
  rural_grove_buf buf = {0};
  int32_t rc = rural_grove_arena_get(e, hash, 1, 0, 0, &buf);
  if (rc != 0 || buf.ptr == NULL || buf.len != BIGLEN ||
      memcmp(buf.ptr, data, BIGLEN) != 0) {
    if (rc == 0) rural_grove_buf_free(buf);
    rural_grove_close(e);
    return fail("reopen_get");
  }
  rural_grove_buf_free(buf);
  rural_grove_close(e);
  return 0;
}

int main(int argc, char *argv[]) {
  if (argc < 2) return fail("usage");
  const char *dir = argv[1];

  if (rural_grove_abi_version() != RURAL_GROVE_ABI_VERSION_FULL)
    return fail("abi_version");

  uint8_t *data = malloc(BIGLEN);
  if (data == NULL) return fail("malloc");
  xstate = 0x5250333300000001ULL;
  fill(data, BIGLEN);

  rural_grove_engine *e = NULL;
  if (rural_grove_open((const uint8_t *)dir, strlen(dir), &e)) {
    free(data);
    return fail("open");
  }

  uint8_t hash[34];
  if (rural_grove_arena_put(e, data, BIGLEN, hash)) {
    rural_grove_close(e);
    free(data);
    return fail("arena_put");
  }
  int32_t present = 0;
  if (rural_grove_arena_has(e, hash, &present)) {
    rural_grove_close(e);
    free(data);
    return fail("arena_has");
  }
  if (!present) {
    rural_grove_close(e);
    free(data);
    return fail("arena_has_present");
  }

  rural_grove_buf buf = {0};
  if (rural_grove_arena_get(e, hash, 1, 0, 0, &buf)) {
    rural_grove_close(e);
    free(data);
    return fail("arena_get");
  }
  if (buf.ptr == NULL || buf.len != BIGLEN ||
      memcmp(buf.ptr, data, BIGLEN) != 0) {
    if (buf.ptr != NULL) rural_grove_buf_free(buf);
    rural_grove_close(e);
    free(data);
    return fail("arena_get_bytes");
  }
  rural_grove_buf_free(buf);

  buf.ptr = NULL; buf.len = 0;
  if (rural_grove_arena_get(e, hash, 0, RANGE_START, RANGE_START + RANGE_LEN, &buf)) {
    rural_grove_close(e);
    free(data);
    return fail("arena_get_range");
  }
  if (buf.ptr == NULL || buf.len != RANGE_LEN ||
      memcmp(buf.ptr, data + RANGE_START, RANGE_LEN) != 0) {
    if (buf.ptr != NULL) rural_grove_buf_free(buf);
    rural_grove_close(e);
    free(data);
    return fail("arena_get_range_bytes");
  }
  rural_grove_buf_free(buf);

  rural_grove_close(e);

  if (read_back(dir, hash, data)) {
    free(data);
    return 1;
  }

  /* Over-limit blob: must be rejected with RURAL_GROVE_CAPACITY and leave no tmp-. */
  uint8_t *big = calloc(OVERLEN, 1);
  if (big == NULL) {
    free(data);
    return fail("calloc");
  }
  if (rural_grove_open((const uint8_t *)dir, strlen(dir), &e)) {
    free(big);
    free(data);
    return fail("reopen_open2");
  }
  int32_t rc = rural_grove_arena_put(e, big, OVERLEN, hash);
  if (rc != 7) {
    rural_grove_close(e);
    free(big);
    free(data);
    return fail("capacity");
  }
  rural_grove_close(e);
  free(big);

  enum tmp_scan_result tmp = find_tmp(dir);
  if (tmp != TMP_CLEAN) {
    free(data);
    return fail(tmp == TMP_INCOMPLETE ? "scan_tmp" : "tmp_left");
  }

  /* High water mark check. */
  FILE *f = fopen("/proc/self/status", "r");
  if (f == NULL) {
    free(data);
    return fail("status");
  }
  char line[256];
  uint64_t hwm_kb = 0;
  while (fgets(line, sizeof(line), f) != NULL) {
    if (strncmp(line, "VmHWM:", 6) == 0) {
      hwm_kb = strtoull(line + 6, NULL, 10);
      break;
    }
  }
  fclose(f);
  free(data);
  if (hwm_kb == 0) return fail("VmHWM");
  if (hwm_kb > HWM_LIMIT_KB) {
    printf("bigblob: FAIL hwm_kb=%llu\n", (unsigned long long)hwm_kb);
    return 1;
  }

  printf("bigblob: ok hwm_kb=%llu\n", (unsigned long long)hwm_kb);
  return 0;
}
