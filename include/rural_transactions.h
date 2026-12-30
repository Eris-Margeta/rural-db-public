/* Opt-in transaction profile, version 1. See TRANSACTION-WIRE.md.
 * Only link this extension when the library includes -Dtransactions=true.
 * An older library has no discovery symbol and cannot open these domains. */
#ifndef RURAL_TRANSACTIONS_H
#define RURAL_TRANSACTIONS_H
#include "rural.h"

typedef struct rural_tx rural_tx;
typedef struct {
    uint8_t store[16], tenant[16], domain[16], authority[32], client[16];
    uint64_t epoch, max_replies, minimum_generation;
    uint32_t rights;
} rural_tx_config;
typedef struct {
    uint8_t store[16], tenant[16], domain[16], client[16];
    uint64_t epoch, minimum_generation;
} rural_tx_peer;
typedef struct {
    uint8_t account[16], unit[16], location[16], id[16];
    uint64_t maximum;
    uint32_t location_kind; /* 0 absent (zero bytes), 1 device, 2 provider */
} rural_tx_seed;

enum {
    RURAL_TX_READ = 1u, RURAL_TX_WRITE = 2u, RURAL_TX_MAINTAIN = 4u,
    RURAL_TX_CREATE = 1u, RURAL_TX_RESUME = 1u, RURAL_TX_VERSION = 1u
};
/* Existing error codes keep their values. These additional codes apply only
 * to calls on rural_tx. An absent Resolve is a successful RTP1 message. */
enum {
    RURAL_TX_ACCESS_DENIED = 13, RURAL_TX_STALE_EPOCH = 14,
    RURAL_TX_CONFLICT = 15, RURAL_TX_RETIRED = 16, RURAL_TX_PENDING = 17,
    RURAL_TX_SERIAL_GAP = 18, RURAL_TX_FLOOR_CONFLICT = 19,
    RURAL_TX_SEQUENCE_GAP = 20, RURAL_TX_PIN_CONFLICT = 21,
    RURAL_TX_UNSUPPORTED = 22, RURAL_TX_GENERATION_UNAVAILABLE = 23,
    RURAL_TX_CLOSED = 24, RURAL_TX_BALANCE = 25,
    RURAL_TX_CREDIT_TOO_SMALL = 26, RURAL_TX_STALE_GENERATION = 27,
    RURAL_TX_REPLAY_FULL = 28, RURAL_TX_ALLOCATION = 29,
    RURAL_TX_ACCOUNT_FENCED = 30, RURAL_TX_GENERATION_EXPIRED = 31
};

/* Trusted embedding only. The host authenticates the principal, authorizes
 * the entire domain, binds this client's rights and supplies the expected
 * policy identifier and epoch. Never populate cfg or seeds from a wire
 * request. Use a private local parent and an absolute canonical path.
 * CREATE installs a fresh directory exclusively and requires all rights.
 * No flags reopens an existing directory without issuing funds. Seeds must
 * be absent on reopen. OUTCOME_UNKNOWN requires a fresh open and Resolve.
 * The handle is cleared on failure. Close requires all callers to have joined.
 * Stop rejects new requests and wakes parked Watch calls before joining. */
uint32_t rural_tx_version(void);
int32_t rural_tx_open(const uint8_t *dir, size_t len, const rural_tx_config *cfg,
                      const rural_tx_seed * /* nullable */ seeds, size_t count,
                      uint32_t flags, rural_tx **out);
/* Select an immutable public ReadAt window on CREATE or require that exact
 * window on reopen. Count the head. Zero retains unlimited public history.
 * The ordinary open creates unlimited history and honors the stored setting
 * on reopen. Expired snapshots do not affect replay, pins or physical data.
 * A Watch refresh requires a new exact read at the returned generation. */
int32_t rural_tx_open_window(const uint8_t *dir, size_t len, const rural_tx_config *cfg,
                             const rural_tx_seed * /* nullable */ seeds, size_t count,
                             uint32_t flags, uint64_t public_window, rural_tx **out);
/* Same-user local socket. The server independently supplies all permissions.
 * The optional absolute runtime path must match the server's runtime parent.
 * Pass NULL, 0 to use the standard /tmp fallback. Flags are zero for a fresh
 * identity or RURAL_TX_RESUME for an enrolled one. Close retains enrollment.
 * Reconnect with RESUME and Resolve any uncertain serial before retrying.
 * Calls on one socket are serialized. Use another client for publishing
 * while Watch is parked. Stop interrupts a parked call with OUTCOME_UNKNOWN.
 * Stage accepts up to 1 MiB minus four bytes on this transport. */
int32_t rural_tx_connect(const uint8_t *dir, size_t len,
                         const uint8_t * /* nullable */ runtime, size_t runtime_len,
                         const rural_tx_peer *peer, uint32_t flags, rural_tx **out);
void rural_tx_stop(rural_tx *tx);
void rural_tx_close(rural_tx * /* nullable */ tx);

/* All input buffers remain caller-owned. Stage computes the typed address of
 * a loose immutable blob before a Commit references it. A failed stage zeros
 * out_hash. Dispatch takes canonical RTX1, returns an owned reply on success
 * and clears out on failure. Use rural_buf_free exactly once per reply.
 * Watch can block, so run it concurrently with publication or stop. */
int32_t rural_tx_stage(rural_tx *tx, const uint8_t * /* nullable */ bytes,
                       size_t len, uint8_t out_hash[34]);
int32_t rural_tx_dispatch(rural_tx *tx, const uint8_t *request, size_t len, rural_buf *out);
#endif
