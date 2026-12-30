# Reading and writing a version

The [small C program](../examples/hello.c) stores a greeting. You can use
the same pattern to keep a named version of a file or document.

| Step | Call | Result |
| --- | --- | --- |
| Open a writable store | `rural_open_v1` | A handle to a directory owned by the application. |
| Write the bytes | `rural_arena_put` | An address computed from the bytes. |
| Publish the address | `rural_cas` | An update to the key if its previous value matches the expected one. |
| Close and reopen | `rural_close`, `rural_open_read` | A fresh reader that has no access to the writer's memory. |
| Resolve the key | `rural_get_key` | The current address, if the key exists. |
| Read and release | `rural_arena_get`, `rural_buf_free` | A buffer containing the bytes, then a release of its allocation. |

## Two writers choose the same name

Suppose two clients both read version A. One tries to publish B and one tries
to publish C. Each supplies A as the previous address it expects. After B wins,
the other update must contend with the new value. The application can read B
and decide whether to retry, combine the changes or ask the user.

Use a separate retained reference for any old version that must survive
collection. A content address identifies bytes. Retention determines whether
those bytes remain available.

## Knowing when an append is durable

ABI 1.9 adds `rural_log_append_soft`, `rural_log_wait` and
`rural_log_durable`. A successful deferred append alone is insufficient
evidence that the entry reached durable storage. Wait for the required
position and check the returned status before reporting durable success.
See the exact [argument and return contracts](../include/rural.h).

## Choosing an interface

- Embed the C library for direct storage calls inside an application. Pair
  the header and library from a single build.
- Explore the local database service when you need queries, documents or
  branching behavior. Its application protocol evolves separately.
- Use the transaction and peer experiments in controlled tests with
  disposable data. Keep production credentials and private stores separate.

Continue with the [build guide](build.md), the [streaming examples](../tools/streams/README.md)
or the [architecture overview](https://www.rural.internet.technology/architecture/).
