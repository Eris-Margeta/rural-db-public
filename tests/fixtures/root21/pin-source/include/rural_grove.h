/* rural_grove.h: C ABI of RURAL's GROVE substrate (RG-07). ABI version 1. */
#ifndef RURAL_GROVE_H
#define RURAL_GROVE_H
#include <stddef.h>
#include <stdint.h>

#define RURAL_GROVE_ABI_VERSION 1u
#define RURAL_GROVE_HASH_LEN 34u /* multihash: code, 0x20, 32-byte digest */
#define RURAL_GROVE_LEAF_LEN 48u /* Leaf::canonical_bytes */

enum {
  RURAL_GROVE_OK = 0,
  RURAL_GROVE_NOT_FOUND = 1,
  RURAL_GROVE_IMMUTABLE = 2,
  RURAL_GROVE_INVALID_PATH = 3,
  RURAL_GROVE_UNKNOWN_FORK = 4,
  RURAL_GROVE_CHAIN_BROKEN = 5,
  RURAL_GROVE_CAS_MISMATCH = 6,
  RURAL_GROVE_CAPACITY = 7,
  RURAL_GROVE_ADAPTER = 8
};

typedef struct rural_grove_engine rural_grove_engine;
typedef struct { uint8_t *ptr; size_t len; } rural_grove_buf; /* library-owned; free with rural_grove_buf_free */

uint32_t rural_grove_abi_version(void); /* (major << 16) | minor; this is 1.0 = 0x00010000 */
int32_t rural_grove_open(const uint8_t *dir, size_t dir_len, rural_grove_engine **out);
void rural_grove_close(rural_grove_engine *e);
/* Copies the last error message of this engine into buf (up to cap bytes); returns its full length. */
size_t rural_grove_last_error(rural_grove_engine *e, uint8_t *buf, size_t cap);
void rural_grove_buf_free(rural_grove_buf buf);

/* Arena. Ranges: whole != 0 ignores start/end; end past the blob clamps. */
int32_t rural_grove_arena_put(rural_grove_engine *e, const uint8_t *bytes, size_t len, uint8_t out_hash[34]);
int32_t rural_grove_arena_get(rural_grove_engine *e, const uint8_t hash[34], int32_t whole, uint64_t start, uint64_t end, rural_grove_buf *out);
int32_t rural_grove_arena_has(rural_grove_engine *e, const uint8_t hash[34], int32_t *out_present);
int32_t rural_grove_arena_put_sealed(rural_grove_engine *e, const uint8_t *ct, size_t len, const uint8_t *key_id, size_t key_id_len, uint64_t bucketed_size, uint8_t out_hash[34]);
int32_t rural_grove_arena_sealed_meta(rural_grove_engine *e, const uint8_t hash[34], int32_t *out_found, uint64_t *out_bucketed_size, rural_grove_buf *out_key_id);

/* Map. Leaves are 48 bytes; kind 2 (absent) in map_set removes the path. */
int32_t rural_grove_map_empty(rural_grove_engine *e, uint8_t out_tree[34]);
int32_t rural_grove_map_fork(rural_grove_engine *e, const uint8_t base[34], uint64_t *out_fork);
int32_t rural_grove_map_get(rural_grove_engine *e, uint64_t fork, const uint8_t *path, size_t path_len, int32_t *out_found, uint8_t out_leaf[48]);
/* Direct leaf children of dir (dir_len 0 = root), by name: repeated u32le name_len, name, leaf[48]. */
int32_t rural_grove_map_list(rural_grove_engine *e, uint64_t fork, const uint8_t *dir, size_t dir_len, rural_grove_buf *out);
int32_t rural_grove_map_set(rural_grove_engine *e, uint64_t fork, const uint8_t *path, size_t path_len, const uint8_t leaf[48]);
int32_t rural_grove_map_seal(rural_grove_engine *e, uint64_t fork, uint8_t out_tree[34]);
int32_t rural_grove_map_drop(rural_grove_engine *e, uint64_t fork);
int32_t rural_grove_map_get_sealed(rural_grove_engine *e, const uint8_t tree[34], const uint8_t *path, size_t path_len, int32_t *out_found, uint8_t out_leaf[48]);
/* Repeated: u32le path_len, path, u8 has_before, leaf[48], u8 has_after, leaf[48] (zeros when absent). */
int32_t rural_grove_map_diff(rural_grove_engine *e, const uint8_t a[34], const uint8_t b[34], rural_grove_buf *out);
int32_t rural_grove_map_len(rural_grove_engine *e, const uint8_t tree[34], uint64_t *out_len);

/* Log. Receipts cross as concatenated receipt records (SPEC §1). */
int32_t rural_grove_log_append(rural_grove_engine *e, const uint8_t *node, size_t node_len, const uint8_t *kind, size_t kind_len, const uint8_t *at, size_t at_len, const uint8_t *body, size_t body_len, rural_grove_buf *out_record);
int32_t rural_grove_log_read(rural_grove_engine *e, const uint8_t *node, size_t node_len, uint64_t from, uint64_t limit, rural_grove_buf *out_records);
int32_t rural_grove_log_head(rural_grove_engine *e, const uint8_t *node, size_t node_len, uint64_t *out_seq); /* 0 = empty */
int32_t rural_grove_log_import(rural_grove_engine *e, const uint8_t *node, size_t node_len, const uint8_t *records, size_t records_len, uint64_t *out_head);
/* expected NULL = must be unset. Returns OK when swapped. A mismatch is not a failure of the call: it returns
   RURAL_GROVE_CAS_MISMATCH and fills has_current/current; the Rust side maps it to Ok(CasOutcome::Mismatch). */
int32_t rural_grove_cas(rural_grove_engine *e, const uint8_t *key, size_t key_len, const uint8_t *expected, const uint8_t new_value[34], int32_t *out_has_current, uint8_t out_current[34]);
int32_t rural_grove_get_key(rural_grove_engine *e, const uint8_t *key, size_t key_len, int32_t *out_found, uint8_t out_value[34]);

#endif
