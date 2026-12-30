# Deferred append and durability in C ABI 1.9

When a caller needs immediate confirmation, use `rural_log_append`. For a group
of writers that can share a synchronization, use the three functions below.
The [header](../../include/rural.h) is the authoritative declaration.

| Operation | What the caller learns |
| --- | --- |
| `rural_log_append_soft` | Rural has assigned a sequence number and a receipt. The row can still be lost on a crash. |
| `rural_log_wait` | On success, the requested row and all earlier rows for that node have reached the durable position. |
| `rural_log_durable` | The highest durable sequence number in this view. Zero means no durable rows. |

## A safe sequence

1. Submit a canonical JSON object with `rural_log_append_soft`. Retain the receipt,
   the node and the returned sequence number.
2. Keep the handle and node valid and wait for that sequence with `rural_log_wait`.
   Check the returned status before acknowledging success to a caller.
3. On `RURAL_OUTCOME_UNKNOWN`, close the fenced handle, reopen and reconcile
   using the exact receipt. A sequence number alone can be reused after a crash.
   Repeating an unkeyed append can create a second receipt.

Only a writable format-2 store can perform a deferred append. A row imported from
another node cannot be extended locally under that node's identity. Read handles
see only the durable position of their own view. Close requires exclusive use.

## Record bodies

The outer value must be one UTF-8 JSON object. Use sorted unique keys beginning
with a lowercase ASCII letter and continuing with lowercase letters, digits or
underscores. Omit whitespace outside strings. Integer magnitudes must fit within
9,007,199,254,740,991. Keep the body within 16,384 bytes and nesting within
64 levels. See the [complete encoding rules](../../include/rural.h) before
implementing a client.

Compare [the concurrent writer example](../../tests/abi19/group_append_client.c)
with [the process interruption test](../../tests/abi19/group_append_kill.c).
