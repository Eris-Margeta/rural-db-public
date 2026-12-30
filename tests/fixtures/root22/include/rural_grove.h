/* rural_grove.h: C ABI of RURAL's GROVE substrate (RG-07). ABI major 1; minor 0 (phase 1 build) or 5 (-Dgrove-v1 build). */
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
  RURAL_GROVE_ADAPTER = 8,
  RURAL_GROVE_REDACTED = 9,
  RURAL_GROVE_CORRUPT = 10,
  RURAL_GROVE_WRONG_NODE = 11
};

typedef struct rural_grove_engine rural_grove_engine;
typedef struct { uint8_t * /* nullable */ ptr; size_t len; } rural_grove_buf; /* library-owned; free with rural_grove_buf_free */

/* Pointer comments mark nullable levels and fixed extents for ABI checking.
 * Unannotated pointer levels and array parameters are non-null.
 * Pointers must cover their declared lengths; null byte pointers require length 0.
 * Output objects must be valid, aligned and mutually disjoint. Inputs may alias
 * outputs: inputs are consumed before outputs are stored. No output borrows an
 * engine. Free each returned buffer once, even after failure (notably fsck).
 * New APIs clear buffer/handle/more outputs on failure; scan preserves generation
 * on failure. Unknown flags/invalid scan arguments return INVALID_PATH.
 * Calls are serialized per engine. Hold a caller mutex across call+last_error
 * (and across complete paginated scans); close requires exclusive caller access.
 * Return codes: ADAPTER (8) includes retryable busy (store LOCK held), I/O and
 * uncertain outcomes; WRONG_NODE (11) refuses a local identity mismatch and
 * must not be retried with the same identity (malformed node input remains
 * INVALID_PATH = 3); CORRUPT (10) means stored damage. Code 11 is additive
 * because no existing refusal describes a valid but mismatched local identity.
 * Lock semantics: one lock per store root, held per handle until close/unwind;
 * both same-process and cross-process competing opens return busy (8). Closing
 * explicitly unlocks before closing the descriptor, including on open failure,
 * so forked descriptor copies do not extend the owning handle lifetime. Rural
 * LOCK owns store exclusion; an embedder CLI lock only serializes its own CLI.
 * open is explicit legacy compatibility on an unmarked store; on FORMAT it uses
 * recovery admission. open_v1 creates only in a root empty except for LOCK
 * and the opaque .embedder/ directory, or validates the marked local identity.
 * The kernel never opens, reads, writes, trusts or checks .embedder/ contents.
 * Fsck reports "embedder namespace: present, opaque" and may return complete/clean.
 * Storage/lock/uncertain failures return ADAPTER.
 * The frozen open signature selects explicit durable storage configuration.
 * Verified probe/law receipt lookup and signed destroyed-slot rebuild approval
 * have no C input seam here; absent rebuild confirmation refuses ADAPTER.
 */
typedef struct {
  const uint8_t * /* nullable */ key; size_t key_len;
  int32_t has_expected; uint8_t expected[34];
  int32_t has_new; uint8_t new_value[34];
} rural_grove_cas_op;

/* v1 only: these eight symbols are absent from a phase-1 archive. */
int32_t rural_grove_arena_redact(rural_grove_engine *e, const uint8_t address[34], const uint8_t ciphertext[34]);
int32_t rural_grove_map_list_entries(rural_grove_engine *e, uint64_t fork, const uint8_t * /* nullable */ dir, size_t dir_len, rural_grove_buf *out);
int32_t rural_grove_cas_all(rural_grove_engine *e, const rural_grove_cas_op *ops, size_t n, uint64_t *mismatch_index, int32_t *has_current, uint8_t current[34]);
int32_t rural_grove_open_v1(const uint8_t * /* nullable */ dir, size_t dir_len, const uint8_t * /* nullable */ local_node, size_t local_node_len, rural_grove_engine * /* nullable */ *out);
/* Storage index checkpoint; never a signed GROVE receipt. */
int32_t rural_grove_checkpoint(rural_grove_engine *e);
/* Embedder hook. Operators use rural-grove-fsck.
 * Read-only; flags must be zero. An owned JSON report is returned on corruption. */
int32_t rural_grove_fsck(const uint8_t * /* nullable */ dir, size_t dir_len, uint32_t flags, rural_grove_buf *out_report);
/* Kinds 1 CAS, 2 nodes, 3 blobs/redaction links, 4 receipt-anchored recovery proofs.
 * Rows: u32le key_len, key, u32le value_len, value; unsigned-byte order, exclusive
 * after; limit 1..1024. Generation tokens belong to one handle and do not
 * survive close/reopen. Generation 0 starts; mutation returns ADAPTER/ScanChanged
 * before rows. Restart with generation 0. Checkpoint and attempted mutations
 * conservatively invalidate cursors, including calls with uncertain outcomes.
 * scan/checkpoint require a format-2 handle; legacy compatibility returns ADAPTER.
 */
int32_t rural_grove_scan(rural_grove_engine *e, uint32_t kind, const uint8_t * /* nullable */ after, size_t after_len, uint32_t limit, uint64_t *inout_generation, rural_grove_buf *out_records, int32_t *out_more);
/* Absent or identical stub only; readable distinct sealed ciphertext required. */
int32_t rural_grove_arena_import_redaction(rural_grove_engine *e, const uint8_t address[34], const uint8_t ciphertext[34]);

/* ABI 1.5 (v1 only, additive; absent from a 1.4 archive). */
enum { RURAL_GROVE_TIER_COLD = 0, RURAL_GROVE_TIER_HOT = 1, RURAL_GROVE_TIER_UNKNOWN = 2 };
enum { RURAL_GROVE_SYNC_HARD = 0, RURAL_GROVE_SYNC_SOFT = 1 };
/* Tier of the filesystem holding an existing directory: HOT keeps data only in
 * memory (tmpfs, ramfs), COLD is persistent media, UNKNOWN where the platform
 * has no probe. Read-only; opens no store, takes no lock. out_tier is UNKNOWN on
 * every non-OK return; a missing directory returns NOT_FOUND. */
int32_t rural_grove_substrate_tier(const uint8_t * /* nullable */ dir, size_t dir_len, int32_t *out_tier);
/* Durability barrier: OK means every write this handle acknowledged before the
 * call is on stable storage (a HARD point). */
int32_t rural_grove_barrier(rural_grove_engine *e);
/* HARD (default) makes each write durable before it returns. SOFT is reserved
 * for barrier mode and is refused with INVALID_PATH (3) by this build; a
 * refused or unknown mode leaves the handle unchanged. */
int32_t rural_grove_sync_mode(rural_grove_engine *e, uint32_t mode);

uint32_t rural_grove_abi_version(void); /* (major << 16) | minor; 0x00010000 (phase 1) or 0x00010005 (-Dgrove-v1) */
int32_t rural_grove_open(const uint8_t * /* nullable */ dir, size_t dir_len, rural_grove_engine * /* nullable */ *out);
void rural_grove_close(rural_grove_engine * /* nullable */ e);
/* Copies the last error message of this engine into buf (up to cap bytes); returns its full length. */
size_t rural_grove_last_error(rural_grove_engine *e, uint8_t * /* nullable */ buf, size_t cap);
void rural_grove_buf_free(rural_grove_buf buf);

/* Arena. Ranges: whole != 0 ignores start/end; end past the blob clamps. */
int32_t rural_grove_arena_put(rural_grove_engine *e, const uint8_t * /* nullable */ bytes, size_t len, uint8_t out_hash[34]);
int32_t rural_grove_arena_get(rural_grove_engine *e, const uint8_t hash[34], int32_t whole, uint64_t start, uint64_t end, rural_grove_buf *out);
int32_t rural_grove_arena_has(rural_grove_engine *e, const uint8_t hash[34], int32_t *out_present);
int32_t rural_grove_arena_put_sealed(rural_grove_engine *e, const uint8_t * /* nullable */ ct, size_t len, const uint8_t * /* nullable */ key_id, size_t key_id_len, uint64_t bucketed_size, uint8_t out_hash[34]);
int32_t rural_grove_arena_sealed_meta(rural_grove_engine *e, const uint8_t hash[34], int32_t *out_found, uint64_t *out_bucketed_size, rural_grove_buf *out_key_id);

/* Map. Leaves are 48 bytes; kind 2 (absent) in map_set removes the path. */
int32_t rural_grove_map_empty(rural_grove_engine *e, uint8_t out_tree[34]);
int32_t rural_grove_map_fork(rural_grove_engine *e, const uint8_t base[34], uint64_t *out_fork);
int32_t rural_grove_map_get(rural_grove_engine *e, uint64_t fork, const uint8_t * /* nullable */ path, size_t path_len, int32_t *out_found, uint8_t out_leaf[48]);
/* Direct leaf children of dir (dir_len 0 = root), by name: repeated u32le name_len, name, leaf[48]. */
int32_t rural_grove_map_list(rural_grove_engine *e, uint64_t fork, const uint8_t * /* nullable */ dir, size_t dir_len, rural_grove_buf *out);
int32_t rural_grove_map_set(rural_grove_engine *e, uint64_t fork, const uint8_t * /* nullable */ path, size_t path_len, const uint8_t leaf[48]);
int32_t rural_grove_map_seal(rural_grove_engine *e, uint64_t fork, uint8_t out_tree[34]);
int32_t rural_grove_map_drop(rural_grove_engine *e, uint64_t fork);
int32_t rural_grove_map_get_sealed(rural_grove_engine *e, const uint8_t tree[34], const uint8_t * /* nullable */ path, size_t path_len, int32_t *out_found, uint8_t out_leaf[48]);
/* Repeated: u32le path_len, path, u8 has_before, leaf[48], u8 has_after, leaf[48] (zeros when absent). */
int32_t rural_grove_map_diff(rural_grove_engine *e, const uint8_t a[34], const uint8_t b[34], rural_grove_buf *out);
int32_t rural_grove_map_len(rural_grove_engine *e, const uint8_t tree[34], uint64_t *out_len);

/* Log. Receipts cross as concatenated receipt records (SPEC §1). */
int32_t rural_grove_log_append(rural_grove_engine *e, const uint8_t * /* nullable */ node, size_t node_len, const uint8_t * /* nullable */ kind, size_t kind_len, const uint8_t * /* nullable */ at, size_t at_len, const uint8_t * /* nullable */ body, size_t body_len, rural_grove_buf *out_record);
int32_t rural_grove_log_read(rural_grove_engine *e, const uint8_t * /* nullable */ node, size_t node_len, uint64_t from, uint64_t limit, rural_grove_buf *out_records);
int32_t rural_grove_log_head(rural_grove_engine *e, const uint8_t * /* nullable */ node, size_t node_len, uint64_t *out_seq); /* 0 = empty */
int32_t rural_grove_log_import(rural_grove_engine *e, const uint8_t * /* nullable */ node, size_t node_len, const uint8_t * /* nullable */ records, size_t records_len, uint64_t *out_head);
/* expected NULL = must be unset. Returns OK when swapped. A mismatch is not a failure of the call: it returns
   RURAL_GROVE_CAS_MISMATCH and fills has_current/current; the Rust side maps it to Ok(CasOutcome::Mismatch).
   Inputs may alias outputs under the general contract above; expected, new_value and key are consumed
   before out_has_current and out_current are stored. */
int32_t rural_grove_cas(rural_grove_engine *e, const uint8_t * /* nullable */ key, size_t key_len, const uint8_t * /* nullable, array 34 */ expected, const uint8_t new_value[34], int32_t *out_has_current, uint8_t out_current[34]);
int32_t rural_grove_get_key(rural_grove_engine *e, const uint8_t * /* nullable */ key, size_t key_len, int32_t *out_found, uint8_t out_value[34]);

#endif
