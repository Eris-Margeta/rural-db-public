# C interface

Run `zig build` to install the public headers and static libraries under
`zig-out/`. Start with [the greeting example](../examples/hello.c).

The ordinary library reports ABI **1.9** (`0x00010009`). The
[public header](../include/rural.h) defines the byte layouts, nullable
parameters and error codes. Use [the deferred append guide](rural/ABI-1.9.md)
for the three operations added in this revision.

## Compatibility

Use `rural.h` for new code. The library exports 57 functions with neutral
names and 53 aliases for earlier clients using
[`rural_grove.h`](../include/rural_grove.h). Both static archive names
refer to the same implementation. Link just one of them.

## Rules for every call

- **One store, one writer.** `rural_open_v1` takes the lock of the directory. A second
  writer gets code 8. Any number of read-only handles may be open (`rural_open_read`).
- **One call at a time for each handle.** Hold your own mutex around a call and the
  `rural_last_error` that follows it.
- **Memory.** A `rural_buf` that Rural returns belongs to Rural. Free it once with
  `rural_buf_free`, also after a failed call.
- **Addresses** are 34 bytes. Two bytes encode the code and length, followed by a 32-byte digest.
- **Time.** Rural does not read a clock for you. A receipt carries the text you pass as `at`.

## Return codes

| Code | Name | Meaning |
|---:|---|---|
| 0 | `RURAL_OK` | Success under the contract of the specific call. Deferred appends still need a wait |
| 1 | `RURAL_NOT_FOUND` | No such content, key or directory |
| 2 | `RURAL_IMMUTABLE` | The object cannot change, or the handle is read-only |
| 3 | `RURAL_INVALID_PATH` | Invalid path, node name, key or flags |
| 4 | `RURAL_UNKNOWN_FORK` | The map fork does not exist or is already sealed |
| 5 | `RURAL_CHAIN_BROKEN` | An imported log does not join its chain |
| 6 | `RURAL_CAS_MISMATCH` | The key has another value. The current value is returned |
| 7 | `RURAL_CAPACITY` | A size or resource limit |
| 8 | `RURAL_ADAPTER` | The store is locked, or the system refused an operation |
| 9 | `RURAL_REDACTED` | The content was removed on purpose |
| 10 | `RURAL_CORRUPT` | Stored bytes are damaged |
| 11 | `RURAL_WRONG_NODE` | The store belongs to another writer name, or the log is a copy |
| 12 | `RURAL_OUTCOME_UNKNOWN` | The write may or may not be permanent. See below |

**Code 12 needs care.** Close the handle, open the store again and read the receipt
or the key. Do not repeat an append blindly, because it can create a second receipt.

## The groups

| Group | Functions | What it is |
|---|---|---|
| Life cycle | `open_v1`, `open_read`, `refresh`, `close`, `last_error`, `buf_free` | Open, reload a read view, close |
| Blobs | `arena_put`, `arena_get`, `arena_has`, `arena_put_begin` / `_chunk` / `_finish` / `_abort` | Bytes stored under the address of their content |
| Sealed blobs | `arena_put_sealed`, `arena_sealed_meta`, `arena_redact` | Bytes you encrypted yourself, and their removal |
| Maps | `map_empty`, `map_fork`, `map_set`, `map_seal`, `map_get`, `map_list`, `map_diff` | Trees that share their unchanged parts |
| Receipts | `log_append`, `log_append_soft`, `log_wait`, `log_durable`, `log_read`, `log_head`, `log_import` | One append-only, hash-chained log for each node name |
| Keys | `cas`, `cas_all`, `get_key` | Named keys that hold an address. `cas_all` changes up to 16 at once |
| Watching | `notify_fd`, `notify_drain` | A file descriptor that wakes after a write. Linux only |
| Care | `fsck`, `checkpoint`, `snapshot`, `reclaim_plan`, `reclaim_apply`, `upgrade_copy`, `stats`, `open_report` | Check, copy, free space, measure |

`rural_open` is the older way to open a store without a format mark. New programs use
`rural_open_v1`.

## New in 1.8

- **Names without `grove`.** Every older function also has a short name.
- **Copied logs stay copies.** After `rural_log_import` adds records to a node,
  `rural_log_append` on that node returns 11. See [abi18_follower_guard_test.zig](../src/storage/abi18_follower_guard_test.zig).
- **`rural_rebind`** gives a copied store its own writer name, offline. See
  [abi18_rebind_test.zig](../src/storage/abi18_rebind_test.zig).

## Slot-write sector atomicity

The two-slot commit rule requires each slot write (at most 247 bytes at offset 0) to
be atomic at device-sector granularity so power loss leaves either the old bytes or
the new bytes, never a mix. `rural_open_v1` checks the filesystem's reported logical
block size at open and refuses a non-zero block size smaller than 247 bytes. See
[grove_commit.zig](../src/storage/grove_commit.zig) and
[SlotRule.lean](../spec/lean/RuralSlots/SlotRule.lean).
