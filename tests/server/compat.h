#ifndef RURAL_TEST_COMPAT_H
#define RURAL_TEST_COMPAT_H

#define RURAL_ENABLE_STORE_CLIENT
#include "rural_store_client.h"

/* Each fixture's daemon is started with the node originally passed to open. */
static inline int32_t compat_open_v1(const uint8_t *dir, size_t dir_len,
                                     const uint8_t *node, size_t node_len,
                                     rural_engine **out) {
  (void)node;
  (void)node_len;
  return rural_connect(dir, dir_len, NULL, 0, out);
}

#endif
