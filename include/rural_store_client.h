/* Optional local-service candidate. Build the v1 archive with
 * -Dstore-client=true. The public ABI 1.9 archive is unchanged. */
#ifndef RURAL_STORE_CLIENT_H
#define RURAL_STORE_CLIENT_H
#ifndef RURAL_ENABLE_STORE_CLIENT
#error "Define RURAL_ENABLE_STORE_CLIENT to opt into this development profile"
#endif

#include "rural.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Connect to a same-user RUR1 writer of this Format-2 directory. Pass a
 * fresh random client ID, or NULL to generate it on this device. Flags
 * must be zero. No fallback to taking the writer lock. Success returns
 * an ordinary handle for use with rural_* and rural_grove_* operations.
 * Local change notification is unavailable on the socket handle. */
int32_t rural_connect(const uint8_t *dir, size_t dir_len,
                      const uint8_t id[16], uint32_t flags, rural_engine **out);

/* After ServerGone, reconnect the same live handle. If an operation
 * was unanswered, resolve it and retain the result. Repeat the original
 * call with identical arguments to collect its outputs. Intervening
 * operations fail with RequestPending. No pointers to caller data survive.
 * If materializing a returned buffer fails with OutOfMemory, the same
 * collection rule applies. Retry the identical call with fresh outputs.
 * A scan generation belongs to exactly one handle and one connection.
 * UnknownStream, UnknownFork, ScanChanged and OtherLife are terminal
 * for that operation. ClientForgotten requires external reconciliation.
 * Closing the handle discards any pending result. */
int32_t rural_resume(rural_engine *engine);

#ifdef __cplusplus
}
#endif
#endif
