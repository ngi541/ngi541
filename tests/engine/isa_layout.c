/*
 * SPDX-License-Identifier: Apache-2.0
 */

#include "core/aes/aes_cbc.h"
#include "core/aes/aes_ctr.h"
#include "core/aes/aes_gcm.h"
#include "engine/internal/execute.h"

#include <stddef.h>
#include <stdio.h>

#define CHECK_KEY(type) \
  _Static_assert (sizeof (type) <= NGI541_EXEC_KEY_DATA_CAPACITY, \
                  #type " exceeds workspace capacity"); \
  _Static_assert (_Alignof (type) <= NGI541_EXEC_KEY_DATA_ALIGNMENT, \
                  #type " exceeds workspace alignment"); \
  _Static_assert (offsetof (ngi541_keyed_workspace_t, key_data) % \
                  _Alignof (type) == 0, #type " workspace offset")

CHECK_KEY (aes_cbc_key_data_t);
CHECK_KEY (aes_ctr_key_data_t);
CHECK_KEY (aes_gcm_key_data_t);

int
main (void)
{
  printf ("lanes=%d key_gcm_size=%zu key_gcm_align=%zu ctx_gcm_size=%zu "
          "ctx_gcm_align=%zu ctr_keystream_offset=%zu ctr_ctx_align=%zu ctr_ctx_size=%zu\n",
          N_AES_LANES, sizeof (aes_gcm_key_data_t),
          _Alignof (aes_gcm_key_data_t), sizeof (aes_gcm_ctx_t),
          _Alignof (aes_gcm_ctx_t), offsetof (aes_ctr_ctx_t, keystream_bytes),
          _Alignof (aes_ctr_ctx_t), sizeof (aes_ctr_ctx_t));
  return 0;
}
