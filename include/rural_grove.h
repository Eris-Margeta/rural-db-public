/* rural_grove.h: the ABI 1.7 names of RURAL's C ABI (RG-07), kept as aliases on top of rural.h (see docs/c-interface.md).
 * Each rural_grove_<x> below is the same function as rural_<x> (same address in the archive), each type is a
 * typedef of its rural_ type and each RURAL_GROVE_<C> equals RURAL_<C>. A client written for the 1.7 header compiles
 * unchanged; a file may include both headers. Contracts are documented once, in rural.h. */
#ifndef RURAL_GROVE_H
#define RURAL_GROVE_H
#include "rural.h"

#define RURAL_GROVE_ABI_VERSION 1u /* legacy: ABI major only */
#define RURAL_GROVE_ABI_MAJOR RURAL_ABI_MAJOR
#define RURAL_GROVE_ABI_MINOR RURAL_ABI_MINOR
#define RURAL_GROVE_ABI_VERSION_FULL RURAL_ABI_VERSION_FULL
#define RURAL_GROVE_HASH_LEN RURAL_HASH_LEN
#define RURAL_GROVE_LEAF_LEN RURAL_LEAF_LEN
#define RURAL_GROVE_OK RURAL_OK
#define RURAL_GROVE_NOT_FOUND RURAL_NOT_FOUND
#define RURAL_GROVE_IMMUTABLE RURAL_IMMUTABLE
#define RURAL_GROVE_INVALID_PATH RURAL_INVALID_PATH
#define RURAL_GROVE_UNKNOWN_FORK RURAL_UNKNOWN_FORK
#define RURAL_GROVE_CHAIN_BROKEN RURAL_CHAIN_BROKEN
#define RURAL_GROVE_CAS_MISMATCH RURAL_CAS_MISMATCH
#define RURAL_GROVE_CAPACITY RURAL_CAPACITY
#define RURAL_GROVE_ADAPTER RURAL_ADAPTER
#define RURAL_GROVE_REDACTED RURAL_REDACTED
#define RURAL_GROVE_CORRUPT RURAL_CORRUPT
#define RURAL_GROVE_WRONG_NODE RURAL_WRONG_NODE
#define RURAL_GROVE_OUTCOME_UNKNOWN RURAL_OUTCOME_UNKNOWN
#define RURAL_GROVE_TIER_COLD RURAL_TIER_COLD
#define RURAL_GROVE_TIER_HOT RURAL_TIER_HOT
#define RURAL_GROVE_TIER_UNKNOWN RURAL_TIER_UNKNOWN
#define RURAL_GROVE_SYNC_HARD RURAL_SYNC_HARD
#define RURAL_GROVE_SYNC_SOFT RURAL_SYNC_SOFT

/* The opaque handles are macros, not typedefs: a 1.7 file may name the struct tag (struct rural_grove_engine), and C
 * has no typedef for a tag. The tagless structs are typedefs. Either way the old name is the rural_ type. */
#define rural_grove_engine rural_engine
#define rural_grove_put rural_put
typedef rural_buf rural_grove_buf; /* library-owned; free with rural_grove_buf_free */
typedef rural_cas_op rural_grove_cas_op;

/* The 53 alias prototypes, in the order of the 1.7 header. Pointer comments carry the same contract as in rural.h. */
int32_t rural_grove_arena_redact(rural_grove_engine *e, const uint8_t address[34], const uint8_t ciphertext[34]);
int32_t rural_grove_map_list_entries(rural_grove_engine *e, uint64_t fork, const uint8_t * /* nullable */ dir, size_t dir_len, rural_grove_buf *out);
int32_t rural_grove_cas_all(rural_grove_engine *e, const rural_grove_cas_op *ops, size_t n, uint64_t *mismatch_index, int32_t *has_current, uint8_t current[34]);
int32_t rural_grove_open_v1(const uint8_t * /* nullable */ dir, size_t dir_len, const uint8_t * /* nullable */ local_node, size_t local_node_len, rural_grove_engine * /* nullable */ *out);
int32_t rural_grove_checkpoint(rural_grove_engine *e);
int32_t rural_grove_fsck(const uint8_t * /* nullable */ dir, size_t dir_len, uint32_t flags, rural_grove_buf *out_report);
int32_t rural_grove_scan(rural_grove_engine *e, uint32_t kind, const uint8_t * /* nullable */ after, size_t after_len, uint32_t limit, uint64_t *inout_generation, rural_grove_buf *out_records, int32_t *out_more);
int32_t rural_grove_arena_import_redaction(rural_grove_engine *e, const uint8_t address[34], const uint8_t ciphertext[34]);
int32_t rural_grove_substrate_tier(const uint8_t * /* nullable */ dir, size_t dir_len, int32_t *out_tier);
int32_t rural_grove_barrier(rural_grove_engine *e);
int32_t rural_grove_sync_mode(rural_grove_engine *e, uint32_t mode);
int32_t rural_grove_open_read(const uint8_t * /* nullable */ dir, size_t dir_len, rural_grove_engine * /* nullable */ *out);
int32_t rural_grove_refresh(rural_grove_engine *e, uint64_t *out_generation);
int32_t rural_grove_is_read_only(rural_grove_engine *e, int32_t *out);
int32_t rural_grove_notify_fd(rural_grove_engine *e, int32_t *out_fd);
int32_t rural_grove_notify_drain(rural_grove_engine *e, uint64_t *out_generation);
int32_t rural_grove_open_report(rural_grove_engine *e, rural_grove_buf *out_json);
int32_t rural_grove_stats(rural_grove_engine *e, uint32_t flags, rural_grove_buf *out_json);
int32_t rural_grove_arena_put_begin(rural_grove_engine *e, rural_grove_put * /* nullable */ *out);
int32_t rural_grove_arena_put_chunk(rural_grove_put *p, const uint8_t * /* nullable */ bytes, size_t len);
int32_t rural_grove_arena_put_finish(rural_grove_put *p, uint8_t out_hash[34]);
void rural_grove_arena_put_abort(rural_grove_put * /* nullable */ p);
int32_t rural_grove_upgrade_copy(const uint8_t * /* nullable */ src, size_t src_len, const uint8_t * /* nullable */ dst, size_t dst_len, const uint8_t * /* nullable */ local_node, size_t local_node_len, uint32_t flags, rural_grove_buf *out_report_json);
int32_t rural_grove_snapshot(rural_grove_engine *e, const uint8_t * /* nullable */ dest_dir, size_t dest_len, const uint8_t * /* nullable */ base_dir, size_t base_len, uint32_t flags, rural_grove_buf *out_manifest_json);
int32_t rural_grove_reclaim_plan(rural_grove_engine *e, uint32_t classes, const uint8_t * /* nullable */ addresses, size_t n, rural_grove_buf *out_plan_json, uint8_t out_plan_hash[34]);
int32_t rural_grove_reclaim_apply(rural_grove_engine *e, const uint8_t plan_hash[34], rural_grove_buf *out_report_json);
int32_t rural_grove_arena_collected(rural_grove_engine *e, const uint8_t address[34], int32_t *out);
uint32_t rural_grove_abi_version(void);
int32_t rural_grove_open(const uint8_t * /* nullable */ dir, size_t dir_len, rural_grove_engine * /* nullable */ *out);
void rural_grove_close(rural_grove_engine * /* nullable */ e);
size_t rural_grove_last_error(rural_grove_engine *e, uint8_t * /* nullable */ buf, size_t cap);
void rural_grove_buf_free(rural_grove_buf buf);
int32_t rural_grove_arena_put(rural_grove_engine *e, const uint8_t * /* nullable */ bytes, size_t len, uint8_t out_hash[34]);
int32_t rural_grove_arena_get(rural_grove_engine *e, const uint8_t hash[34], int32_t whole, uint64_t start, uint64_t end, rural_grove_buf *out);
int32_t rural_grove_arena_has(rural_grove_engine *e, const uint8_t hash[34], int32_t *out_present);
int32_t rural_grove_arena_put_sealed(rural_grove_engine *e, const uint8_t * /* nullable */ ct, size_t len, const uint8_t * /* nullable */ key_id, size_t key_id_len, uint64_t bucketed_size, uint8_t out_hash[34]);
int32_t rural_grove_arena_sealed_meta(rural_grove_engine *e, const uint8_t hash[34], int32_t *out_found, uint64_t *out_bucketed_size, rural_grove_buf *out_key_id);
int32_t rural_grove_map_empty(rural_grove_engine *e, uint8_t out_tree[34]);
int32_t rural_grove_map_fork(rural_grove_engine *e, const uint8_t base[34], uint64_t *out_fork);
int32_t rural_grove_map_get(rural_grove_engine *e, uint64_t fork, const uint8_t * /* nullable */ path, size_t path_len, int32_t *out_found, uint8_t out_leaf[48]);
int32_t rural_grove_map_list(rural_grove_engine *e, uint64_t fork, const uint8_t * /* nullable */ dir, size_t dir_len, rural_grove_buf *out);
int32_t rural_grove_map_set(rural_grove_engine *e, uint64_t fork, const uint8_t * /* nullable */ path, size_t path_len, const uint8_t leaf[48]);
int32_t rural_grove_map_seal(rural_grove_engine *e, uint64_t fork, uint8_t out_tree[34]);
int32_t rural_grove_map_drop(rural_grove_engine *e, uint64_t fork);
int32_t rural_grove_map_get_sealed(rural_grove_engine *e, const uint8_t tree[34], const uint8_t * /* nullable */ path, size_t path_len, int32_t *out_found, uint8_t out_leaf[48]);
int32_t rural_grove_map_diff(rural_grove_engine *e, const uint8_t a[34], const uint8_t b[34], rural_grove_buf *out);
int32_t rural_grove_map_len(rural_grove_engine *e, const uint8_t tree[34], uint64_t *out_len);
int32_t rural_grove_log_append(rural_grove_engine *e, const uint8_t * /* nullable */ node, size_t node_len, const uint8_t * /* nullable */ kind, size_t kind_len, const uint8_t * /* nullable */ at, size_t at_len, const uint8_t * /* nullable */ body, size_t body_len, rural_grove_buf *out_record);
int32_t rural_grove_log_read(rural_grove_engine *e, const uint8_t * /* nullable */ node, size_t node_len, uint64_t from, uint64_t limit, rural_grove_buf *out_records);
int32_t rural_grove_log_head(rural_grove_engine *e, const uint8_t * /* nullable */ node, size_t node_len, uint64_t *out_seq);
int32_t rural_grove_log_import(rural_grove_engine *e, const uint8_t * /* nullable */ node, size_t node_len, const uint8_t * /* nullable */ records, size_t records_len, uint64_t *out_head);
int32_t rural_grove_cas(rural_grove_engine *e, const uint8_t * /* nullable */ key, size_t key_len, const uint8_t * /* nullable, array 34 */ expected, const uint8_t new_value[34], int32_t *out_has_current, uint8_t out_current[34]);
int32_t rural_grove_get_key(rural_grove_engine *e, const uint8_t * /* nullable */ key, size_t key_len, int32_t *out_found, uint8_t out_value[34]);

#endif
