/* rural.h: C ABI of RURAL, neutral names (see docs/c-interface.md). ABI major 1. Self-contained: it does not
 * include rural_grove.h. rural_grove.h keeps the 1.7 names (rural_grove_<x>, RURAL_GROVE_<C>) as aliases on top of
 * this header: same functions, same types, same constant values, same layouts. */
#ifndef RURAL_H
#define RURAL_H
#include <stddef.h>
#include <stdint.h>

/* Version of the -Dgrove-v1 library (ABI 1.9); other builds report a lower minor. */
#define RURAL_ABI_MAJOR 1u
#define RURAL_ABI_MINOR 9u
#define RURAL_ABI_VERSION_FULL 0x00010009u /* == rural_abi_version() of the -Dgrove-v1 library */
#define RURAL_HASH_LEN 34u /* multihash: code, 0x20, 32-byte digest */
#define RURAL_LEAF_LEN 48u /* Leaf::canonical_bytes */

enum {
  RURAL_OK = 0,
  RURAL_NOT_FOUND = 1,
  RURAL_IMMUTABLE = 2,
  RURAL_INVALID_PATH = 3,
  RURAL_UNKNOWN_FORK = 4,
  RURAL_CHAIN_BROKEN = 5,
  RURAL_CAS_MISMATCH = 6,
  RURAL_CAPACITY = 7,
  RURAL_ADAPTER = 8,
  RURAL_REDACTED = 9,
  RURAL_CORRUPT = 10,
  RURAL_WRONG_NODE = 11,
  RURAL_OUTCOME_UNKNOWN = 12
};

typedef struct rural_engine rural_engine;
typedef struct { uint8_t * /* nullable */ ptr; size_t len; } rural_buf; /* library-owned; free with rural_buf_free */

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
 * ADAPTER (8) includes retryable busy (store LOCK held) and other
 * adapter failures. OUTCOME_UNKNOWN (12) means a mutation's durable outcome
 * could not be confirmed and the handle is fenced. Close and reopen, then
 * reconcile using the exact receipt or inspect the CAS value. Repeating an
 * unkeyed append can create another receipt. WRONG_NODE (11) refuses a local
 * identity mismatch. Malformed node input returns INVALID_PATH (3).
 * CORRUPT (10) means stored damage.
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
 * The frozen open signature selects explicit durable storage configuration.
 * Verified probe/law receipt lookup and signed destroyed-slot rebuild approval
 * have no C input seam here; absent rebuild confirmation refuses ADAPTER.
 */
typedef struct {
  const uint8_t * /* nullable */ key; size_t key_len;
  int32_t has_expected; uint8_t expected[34];
  int32_t has_new; uint8_t new_value[34];
} rural_cas_op;

/* v1 only: these eight symbols are absent from a phase-1 archive. */
int32_t rural_arena_redact(rural_engine *e, const uint8_t address[34], const uint8_t ciphertext[34]);
int32_t rural_map_list_entries(rural_engine *e, uint64_t fork, const uint8_t * /* nullable */ dir, size_t dir_len, rural_buf *out);
int32_t rural_cas_all(rural_engine *e, const rural_cas_op *ops, size_t n, uint64_t *mismatch_index, int32_t *has_current, uint8_t current[34]);
int32_t rural_open_v1(const uint8_t * /* nullable */ dir, size_t dir_len, const uint8_t * /* nullable */ local_node, size_t local_node_len, rural_engine * /* nullable */ *out);
/* Storage index checkpoint; never a signed GROVE receipt. */
int32_t rural_checkpoint(rural_engine *e);
/* Embedder hook. Operators use rural-grove-fsck.
 * Read-only; flags must be zero. An owned JSON report is returned on corruption. */
int32_t rural_fsck(const uint8_t * /* nullable */ dir, size_t dir_len, uint32_t flags, rural_buf *out_report);
/* Kinds 1 CAS, 2 nodes, 3 blobs/redaction links, 4 receipt-anchored recovery proofs.
 * Each row is u32le key_len, key, u32le value_len, value. Rows follow the
 * exclusive after key (0..512 bytes) in unsigned-byte order. Limit is 1..1024.
 *
 * Same handle and kind: set generation to 0 and scan with (after, after_len)
 * = (NULL, 0). Consume every row. If out_more is 1, copy the last key before
 * freeing the page, then scan with that key, its length and the returned
 * generation. Repeat until out_more is 0, consuming the final page too.
 * An empty success has out_records.len == 0 and out_more == 0.
 *
 * After close/reopen: discard the old generation. For a complete restart,
 * discard prior rows, set generation to 0 and scan from (NULL, 0) as above.
 * For a suffix only, reopen the same root and scan the same kind with
 * generation 0 and the saved key and length. This skips any intervening
 * inserts at or below that key. Equal generations on different handles
 * establish no provenance.
 *
 * Checkpoint and attempted mutations can invalidate a generation even on
 * uncertain outcomes. A stale generation returns ADAPTER/ScanChanged before
 * any rows. On error, scan clears out_records and out_more and preserves the
 * input generation. Discard partial results, clear the saved key and reset
 * generation to 0 before restarting. Scan and checkpoint require a format-2
 * handle. Legacy compatibility returns ADAPTER.
 */
int32_t rural_scan(rural_engine *e, uint32_t kind, const uint8_t * /* nullable */ after, size_t after_len, uint32_t limit, uint64_t *inout_generation, rural_buf *out_records, int32_t *out_more);
/* Absent or identical stub only; readable distinct sealed ciphertext required. */
int32_t rural_arena_import_redaction(rural_engine *e, const uint8_t address[34], const uint8_t ciphertext[34]);

/* ABI 1.5 (v1 only, additive; absent from a 1.4 archive). */
enum { RURAL_TIER_COLD = 0, RURAL_TIER_HOT = 1, RURAL_TIER_UNKNOWN = 2 };
enum { RURAL_SYNC_HARD = 0, RURAL_SYNC_SOFT = 1 };
/* Tier of the filesystem holding an existing directory: HOT keeps data only in
 * memory (tmpfs, ramfs), COLD is persistent media, UNKNOWN where the platform
 * has no probe. Read-only; opens no store, takes no lock. out_tier is UNKNOWN on
 * every non-OK return; a missing directory returns NOT_FOUND. */
int32_t rural_substrate_tier(const uint8_t * /* nullable */ dir, size_t dir_len, int32_t *out_tier);
/* Durability barrier: OK means every write this handle acknowledged before the
 * call is on stable storage (a HARD point). */
int32_t rural_barrier(rural_engine *e);
/* HARD (default) makes each write durable before it returns. SOFT is reserved
 * for barrier mode and is refused with INVALID_PATH (3) by this build; a
 * refused or unknown mode leaves the handle unchanged. */
int32_t rural_sync_mode(rural_engine *e, uint32_t mode);

/* ABI 1.6 (v1 only, additive; absent from a 1.5 archive). RS-03 shared
 * read-only open: takes no LOCK, only a shared lock on READERS (created by any
 * 1.6 writer open; a store without it, or without FORMAT, returns ADAPTER).
 * Never writes, repairs, truncates, sweeps or creates any file in the store.
 * Read symbols work on the handle's published view; every mutating symbol
 * (arena_put*, map_fork/set/seal/drop, log_append/import, cas*, checkpoint,
 * redact/import_redaction, barrier, sync_mode) returns IMMUTABLE (2). A store
 * that needs recovery is readable up to its last published boundary. */
int32_t rural_open_read(const uint8_t * /* nullable */ dir, size_t dir_len, rural_engine * /* nullable */ *out);
/* Move a read handle's view to the newest published state; a writer handle is
 * always current. out_generation: change generation the view includes. */
int32_t rural_refresh(rural_engine *e, uint64_t *out_generation);
int32_t rural_is_read_only(rural_engine *e, int32_t *out);
/* RS-04: descriptor that becomes readable after any acknowledged write by the
 * store's writer (Linux inotify or macOS kqueue on NOTIFY). The caller owns
 * and closes this close-on-exec duplicate. Wait using poll, epoll or an outer
 * kqueue, then use rural_notify_drain rather than consuming events directly.
 * On macOS, if the watched inode is replaced, drain returns ADAPTER. Reopen
 * and subscribe again. Other operating systems return ADAPTER for notify_fd.
 * ABI 1.9: rural_log_append_soft announces nothing; the commit that makes its
 * row durable does. Spurious wake-ups are allowed. out_fd is -1 on every non-OK return. */
int32_t rural_notify_fd(rural_engine *e, int32_t *out_fd);
/* Clear readiness, then return the advisory change generation. */
int32_t rural_notify_drain(rural_engine *e, uint64_t *out_generation);
/* RS-08: facts about how this handle's open went. Owned canonical JSON (keys sorted; keys may be
 * added, never removed): abi, format, read_only, needs_recovery, repaired_tails[{node, segment,
 * valid_bytes, dropped_bytes, last_seq}], recovered_publications, heads_journal_truncated_bytes,
 * swept_temporary_files, deferred_maintenance. Describes this handle only; two calls return
 * identical bytes while no further tail is repaired. On allocation failure returns CAPACITY and the
 * handle stays usable. */
int32_t rural_open_report(rural_engine *e, rural_buf *out_json);
/* RS-11: per-handle statistics, owned canonical JSON. flags 0 = counters (constant time); 1 = also
 * "space" (walks the store root; classes sum to its files minus LOCK, READERS, .embedder). since_open has calls, bytes_read,
 * bytes_written, syncs, max_bytes_written_one_cas, outcome_unknown (per ABI call; open-time I/O is
 * in open_report); any other flag returns
 * INVALID_PATH (3). Reads only; counts nothing, so it never changes a counter. */
int32_t rural_stats(rural_engine *e, uint32_t flags, rural_buf *out_json);

/* ABI 1.7 RS-07 (v1 only, additive; absent from a 1.5/1.6 archive). */
/* Streaming blob put: begin, chunk..., finish gives the address, bytes and
 * idempotence of rural_arena_put of the concatenation, without holding the
 * whole blob in memory. Nothing is visible before finish returns OK. The engine
 * is held only during each call; other calls may interleave. A fixed number of
 * streams (8) may be open per engine; one more returns CAPACITY (7). */
typedef struct rural_put rural_put;
/* *out is NULL on every non-OK return. Mutating: fences handles like arena_put. */
int32_t rural_arena_put_begin(rural_engine *e, rural_put * /* nullable */ *out);
/* Appends len bytes (len 0 is allowed; bytes may be NULL then). A chunk that
 * would take the blob past the blob limit returns CAPACITY (7) and removes the
 * temporary file; the stream is then dead (later chunk and finish return 7) and
 * the caller must still call finish or abort to free it. Other errors leave the
 * stream open. */
int32_t rural_arena_put_chunk(rural_put *p, const uint8_t * /* nullable */ bytes, size_t len);
/* Publishes (temporary file, sync, rename, directory sync) and writes the
 * 34-byte address; always frees p, also on error. An uncertain outcome fences
 * the handle as arena_put does. out_hash is zeroed on every non-OK return. */
int32_t rural_arena_put_finish(rural_put *p, uint8_t out_hash[34]);
/* Discards the stream and its temporary file, and frees p. NULL is allowed. A
 * crash or rural_close leaves at most a tmp-<16 hex> file. All open
 * streams are aborted by rural_close and their handles become invalid. */
void rural_arena_put_abort(rural_put * /* nullable */ p);

/* ABI 1.7 RS-09 (v1 only, additive). Upgrade-copy: converts the closed store at
 * src into a new store at dst in this archive's current format. dst must be
 * absent or an empty directory; it is created only after src checks clean. src
 * is opened read-only under its exclusive LOCK and never written. Receipt bytes,
 * chain hashes, arena addresses, CAS values and .embedder/ are copied unchanged;
 * FORMAT is published last, so a killed copy never opens. local_node (nullable)
 * must equal the source's node when given. flags: 1 = plan only (nothing
 * written). out_report_json lists per class items read/written and bytes, and
 * the source and destination format. Codes: NOT_FOUND (1) missing src,
 * INVALID_PATH (3) bad path/flags/node, CORRUPT (10) source not clean or
 * unsupported, WRONG_LOCAL_NODE (11), ADAPTER (8) live owner holds src or dst
 * not empty. */
int32_t rural_upgrade_copy(const uint8_t * /* nullable */ src, size_t src_len, const uint8_t * /* nullable */ dst, size_t dst_len, const uint8_t * /* nullable */ local_node, size_t local_node_len, uint32_t flags, rural_buf *out_report_json);

/* ABI 1.8 R-5 (v1 only, additive; no rural_grove_ alias). Offline: gives a
 * closed copy of a store (snapshot, upgrade copy, directory copy) its own
 * writer identity. Takes LOCK itself. Changes only the node of FORMAT and keeps
 * store_id (the dataset lineage); no log, index, arena or heads file is
 * rewritten. Every node that has a log in the copy, except new_local_node, is
 * marked as a follower log first (rural_log_append on it then returns
 * WRONG_LOCAL_NODE; rural_log_import still extends it). FORMAT is switched last
 * by one rename: a killed call leaves the old or the new identity whole, and a
 * rerun completes. Afterwards rural_open_v1 succeeds only with new_local_node.
 * flags: RURAL_REBIND_PLAN = check and report, write nothing; any other bit is
 * refused. out_report_json (filled only on OK):
 * {"old_node","new_node","store_id","marked_nodes":[...],"plan":bool}. Codes:
 * NOT_FOUND (1) dir is not a store; IMMUTABLE (2) the store holds recovery
 * history or still needs recovery; INVALID_PATH (3) bad flags, path or node;
 * WRONG_LOCAL_NODE (11) new_local_node is the current node, is a follower log,
 * or already holds a log; CORRUPT (10) FORMAT, heads or a log is corrupt;
 * ADAPTER (8) LOCK held or I/O failure. */
#define RURAL_REBIND_PLAN 1u
int32_t rural_rebind(const uint8_t * /* nullable */ dir, size_t dir_len, const uint8_t * /* nullable */ new_local_node, size_t new_local_node_len, uint32_t flags, rural_buf *out_report_json);

/* ABI 1.9 (v1 only, additive; no rural_grove_ alias). Append without waiting,
 * wait until durable: many writers share one sync (docs/rural/ABI-1.9.md).
 * rural_log_append still is durable when it returns.
 *
 * append_soft gives the row its number and its receipt and returns; there is no
 * sync and the row is in memory only. NOTHING may be told to anyone on the
 * strength of out_seq alone: a crash may drop the row and give its number to
 * another. When 4096 rows or 4 MiB of a node wait, the call first commits them
 * itself. out_record is owned by the caller; on an error it is empty and
 * *out_seq is 0. The body must follow the rule at rural_log_append. Codes as
 * there; also ADAPTER (8) on a store that is
 * not format 2. */
int32_t rural_log_append_soft(rural_engine *e, const uint8_t * /* nullable */ node, size_t node_len, const uint8_t * /* nullable */ kind, size_t kind_len, const uint8_t * /* nullable */ at, size_t at_len, const uint8_t * /* nullable */ body, size_t body_len, rural_buf *out_record, uint64_t *out_seq);
/* OK (0) only when row seq of node and every row before it are on stable
 * storage. The first waiter syncs for all who are there; the engine is not held
 * meanwhile, so other calls go on. A sync that fails gives every waiter
 * OUTCOME_UNKNOWN (12), and the handle serves no more until it is opened again.
 * A number never given out, 0 too, is refused with INVALID_PATH (3) and
 * last_error InvalidRecord. A read handle returns IMMUTABLE (2). node must stay
 * unchanged during the call, and rural_close must not run beside it. */
int32_t rural_log_wait(rural_engine *e, const uint8_t * /* nullable */ node, size_t node_len, uint64_t seq);
/* The durable mark of node: the newest number that is on stable storage with
 * every row before it; 0 = none. It only grows. rural_log_read, rural_log_head
 * and read handles see rows up to the mark and none above it. On a read handle:
 * the mark of its view. */
int32_t rural_log_durable(rural_engine *e, const uint8_t * /* nullable */ node, size_t node_len, uint64_t *out_seq);
/* rural_barrier, rural_cas, rural_cas_all, rural_checkpoint, rural_snapshot,
 * rural_scan, rural_reclaim_plan and rural_reclaim_apply first make every soft
 * row of the handle durable. rural_close does too, but cannot report a failure:
 * wait or call rural_barrier before it when that matters. */

/* ABI 1.7 RS-06 (v1 only, additive). Online consistent snapshot into an absent
 * or empty directory. Writers are excluded only while the point is taken
 * (barrier + metadata copy); the arena and .embedder/ are copied afterwards.
 * The manifest file SNAPSHOT (point generation, files with size and SHA-256,
 * ABI, format, store identity) is written last; a directory without it is not
 * a snapshot. flags: 0 = full (base_dir NULL/0); 1 = incremental against the
 * SNAPSHOT manifest in base_dir (listed arena objects are not copied and are
 * marked "base":true). The destination opens with rural_open_v1 as the
 * same store identity once base + increments are assembled. Codes:
 * INVALID_PATH (3) bad flags, dest not empty, base without manifest; CORRUPT
 * (10) base of another store; ADAPTER (8) I/O. */
int32_t rural_snapshot(rural_engine *e, const uint8_t * /* nullable */ dest_dir, size_t dest_len, const uint8_t * /* nullable */ base_dir, size_t base_len, uint32_t flags, rural_buf *out_manifest_json);

/* ABI 1.7 RS-05 (v1 only, additive). Space reclamation; nothing runs by itself.
 * classes bit set: 1 arena objects in addresses (n packed 34-byte addresses),
 * 2 retired segments (none in this format: always 0), 4 orphan temporary files
 * tmp-<16 hex> not owned by an open stream. The kernel refuses per address what
 * it sees live (CAS values, sealed roots of this handle and the map nodes and
 * leaf blobs reachable from them, chunked objects, redaction stubs); refused
 * addresses are listed and do not fail the call. plan writes nothing and
 * returns the plan JSON and its 34-byte hash; the handle keeps the latest plan.
 * apply removes exactly that plan, recomputed: a changed store or an unknown
 * hash returns CAS_MISMATCH (6); a snapshot in progress returns ADAPTER (8).
 * Each removal appends a collection record (COLLECTED) before the unlink. */
int32_t rural_reclaim_plan(rural_engine *e, uint32_t classes, const uint8_t * /* nullable */ addresses, size_t n, rural_buf *out_plan_json, uint8_t out_plan_hash[34]);
int32_t rural_reclaim_apply(rural_engine *e, const uint8_t plan_hash[34], rural_buf *out_report_json);
/* *out = 1 when address is absent and was removed on purpose by apply (then
 * arena_get returns NOT_FOUND); 0 when present, never stored or lost. A later
 * arena_put of the same bytes stores them again. */
int32_t rural_arena_collected(rural_engine *e, const uint8_t address[34], int32_t *out);

uint32_t rural_abi_version(void); /* (major << 16) | minor; 0x00010000 (phase 1) or 0x00010009 (-Dgrove-v1) */
int32_t rural_open(const uint8_t * /* nullable */ dir, size_t dir_len, rural_engine * /* nullable */ *out);
void rural_close(rural_engine * /* nullable */ e);
/* Copies the last error message of this engine into buf (up to cap bytes); returns its full length. */
size_t rural_last_error(rural_engine *e, uint8_t * /* nullable */ buf, size_t cap);
void rural_buf_free(rural_buf buf);

/* Arena. Ranges: whole != 0 ignores start/end; end past the blob clamps. */
int32_t rural_arena_put(rural_engine *e, const uint8_t * /* nullable */ bytes, size_t len, uint8_t out_hash[34]);
int32_t rural_arena_get(rural_engine *e, const uint8_t hash[34], int32_t whole, uint64_t start, uint64_t end, rural_buf *out);
int32_t rural_arena_has(rural_engine *e, const uint8_t hash[34], int32_t *out_present);
int32_t rural_arena_put_sealed(rural_engine *e, const uint8_t * /* nullable */ ct, size_t len, const uint8_t * /* nullable */ key_id, size_t key_id_len, uint64_t bucketed_size, uint8_t out_hash[34]);
int32_t rural_arena_sealed_meta(rural_engine *e, const uint8_t hash[34], int32_t *out_found, uint64_t *out_bucketed_size, rural_buf *out_key_id);

/* Map. Leaves are 48 bytes; kind 2 (absent) in map_set removes the path. */
int32_t rural_map_empty(rural_engine *e, uint8_t out_tree[34]);
int32_t rural_map_fork(rural_engine *e, const uint8_t base[34], uint64_t *out_fork);
int32_t rural_map_get(rural_engine *e, uint64_t fork, const uint8_t * /* nullable */ path, size_t path_len, int32_t *out_found, uint8_t out_leaf[48]);
/* Direct leaf children of dir (dir_len 0 = root), by name: repeated u32le name_len, name, leaf[48]. */
int32_t rural_map_list(rural_engine *e, uint64_t fork, const uint8_t * /* nullable */ dir, size_t dir_len, rural_buf *out);
int32_t rural_map_set(rural_engine *e, uint64_t fork, const uint8_t * /* nullable */ path, size_t path_len, const uint8_t leaf[48]);
int32_t rural_map_seal(rural_engine *e, uint64_t fork, uint8_t out_tree[34]);
int32_t rural_map_drop(rural_engine *e, uint64_t fork);
int32_t rural_map_get_sealed(rural_engine *e, const uint8_t tree[34], const uint8_t * /* nullable */ path, size_t path_len, int32_t *out_found, uint8_t out_leaf[48]);
/* Repeated: u32le path_len, path, u8 has_before, leaf[48], u8 has_after, leaf[48] (zeros when absent). */
int32_t rural_map_diff(rural_engine *e, const uint8_t a[34], const uint8_t b[34], rural_buf *out);
int32_t rural_map_len(rural_engine *e, const uint8_t tree[34], uint64_t *out_len);

/* Log. Receipts cross as concatenated receipt records (SPEC §1).
 *
 * The body of an append (rural_log_append, rural_log_append_soft) is one JSON
 * object in canonical form, by the rule rural_fsck checks: the keys of every
 * object in byte order and each once, a key is a-z then a-z 0-9 _; no white
 * space outside strings; whole numbers within +-9007199254740991; no escape
 * that is not needed; at most 64 levels, 16384 bytes.
 *   right:  {"life":2,"w":1}
 *   wrong:  {"w":1,"life":2}    keys not in order
 *   wrong:  {"life": 2,"w":1}   white space
 * A wrong body returns INVALID_PATH (3), last_error InvalidRecord, and writes
 * nothing. rural_log_import does not ask this: an existing history stays
 * readable. The phase-1 build takes any bytes. More: docs/rural/ABI-1.9.md. */
int32_t rural_log_append(rural_engine *e, const uint8_t * /* nullable */ node, size_t node_len, const uint8_t * /* nullable */ kind, size_t kind_len, const uint8_t * /* nullable */ at, size_t at_len, const uint8_t * /* nullable */ body, size_t body_len, rural_buf *out_record);
int32_t rural_log_read(rural_engine *e, const uint8_t * /* nullable */ node, size_t node_len, uint64_t from, uint64_t limit, rural_buf *out_records);
int32_t rural_log_head(rural_engine *e, const uint8_t * /* nullable */ node, size_t node_len, uint64_t *out_seq); /* 0 = empty */
int32_t rural_log_import(rural_engine *e, const uint8_t * /* nullable */ node, size_t node_len, const uint8_t * /* nullable */ records, size_t records_len, uint64_t *out_head);
/* expected NULL = must be unset. Returns OK when swapped. A mismatch is not a failure of the call: it returns
   RURAL_CAS_MISMATCH and fills has_current/current; the Rust side maps it to Ok(CasOutcome::Mismatch).
   Inputs may alias outputs under the general contract above; expected, new_value and key are consumed
   before out_has_current and out_current are stored. */
int32_t rural_cas(rural_engine *e, const uint8_t * /* nullable */ key, size_t key_len, const uint8_t * /* nullable, array 34 */ expected, const uint8_t new_value[34], int32_t *out_has_current, uint8_t out_current[34]);
int32_t rural_get_key(rural_engine *e, const uint8_t * /* nullable */ key, size_t key_len, int32_t *out_found, uint8_t out_value[34]);

#ifdef RURAL_ENABLE_TRANSACTIONS
#include "rural_transactions.h"
#endif

#endif
