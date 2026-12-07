/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Ivan Ivanets
 */

#include "core/aes/aes.h"
#include "core/aes/aes_cbc.h"
#include "core/aes/aes_ctr.h"
#include "core/aes/aes_gcm.h"
#include "core/aes/ghash.h"
#include "core/sha/sha2.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>


#if defined(NGI541_EXPECTED_AES_LANES)

_Static_assert (sizeof (aes_data_t) == N_AES_BYTES,
                "Unexpected AES vector size");
_Static_assert (offsetof (aes_ctr_ctx_t, keystream_bytes) %
                _Alignof (aes_data_t) == 0,
                "CTR keystream member is not vector aligned");
_Static_assert (_Alignof (aes_ctr_ctx_t) >= _Alignof (aes_data_t),
                "CTR context alignment is insufficient");
_Static_assert (sizeof (aes_ctr_ctx_t) < sizeof (aes_ctr_key_data_t),
                "CTR context must not duplicate expanded key storage");

_Static_assert(
  N_AES_LANES == NGI541_EXPECTED_AES_LANES,
  "Unexpected AES execution tier");

#if NGI541_EXPECTED_AES_LANES == 1

#if defined(__AVX__) || defined(__VAES__) || \
    defined(__VPCLMULQDQ__)
#error "Unexpected extended ISA in AESNI profile"
#endif

#elif NGI541_EXPECTED_AES_LANES == 2

#if !defined(__AVX2__) || !defined(__VAES__) || \
    !defined(__VPCLMULQDQ__) || defined(__AVX512F__)
#error "Invalid VAES256 ISA configuration"
#endif

#elif NGI541_EXPECTED_AES_LANES == 4

#if !defined(__AVX512F__) || !defined(__AVX512BW__) || \
    !defined(__AVX512VL__) || !defined(__AVX512DQ__) || \
    !defined(__VAES__) || !defined(__VPCLMULQDQ__)
#error "Invalid VAES512 ISA configuration"
#endif

#if defined(__AVX512BITALG__)
#error "VAES512 regression must not depend on AVX512BITALG"
#endif

#ifndef CLIB_HAVE_VEC512
#error "Missing 512-bit vector helpers"
#endif

#endif

#endif

/* A streaming context borrows a live, immutable expanded key. Verify
 * that consuming leftovers across calls agrees with a single transform. */
static int
ctr_stream_regression (void)
{
  static const size_t splits[] = { 0, 1, 15, 16, 17, 31, 32, 33,
                                  63, 64, 65, 127, 128, 129, 1025 };
  const aes_key_size_t sizes[] = { AES_KEY_128, AES_KEY_192, AES_KEY_256 };
  u8 key[32], iv[16], plain[1025], expected[1025], actual[1025];
  aes_ctr_key_data_t kd;
  aes_ctr_ctx_t ctx;
  for (size_t i = 0; i < sizeof (key); i++) key[i] = (u8) i;
  for (size_t i = 0; i < sizeof (iv); i++) iv[i] = (u8) (i + 7);
  for (size_t i = 0; i < sizeof (plain); i++) plain[i] = (u8) (i * 13 + 1);
  for (size_t k = 0; k < ARRAY_LEN (sizes); k++)
    {
      clib_aes_ctr_key_expand (&kd, key, sizes[k]);
      clib_aes_ctr_init (&ctx, &kd, iv, sizes[k]);
      clib_aes_ctr_transform (&ctx, plain, expected, sizeof (plain), sizes[k]);
      for (size_t j = 0; j < ARRAY_LEN (splits); j++)
        {
          size_t n = splits[j];
          clib_aes_ctr_init (&ctx, &kd, iv, sizes[k]);
          clib_aes_ctr_transform (&ctx, plain, actual, n, sizes[k]);
          clib_aes_ctr_transform (&ctx, plain + n, actual + n,
                                  sizeof (plain) - n, sizes[k]);
          if (memcmp (expected, actual, sizeof (plain)) != 0)
            {
              fprintf (stderr, "CTR split mismatch: key_index=%zu split=%zu\n", k, n);
              return 1;
            }
        }
    }
  printf ("CTR split regression: %zu cases\n", ARRAY_LEN (sizes) * ARRAY_LEN (splits));
  return 0;
}

int
main (void)
{
  volatile uword zero = 0;
  volatile uword full = BITS (uword);
  if (pow2_mask (zero) != 0 ||
      pow2_mask (full - 1) != (~(uword) 0 >> 1) ||
      pow2_mask (full) != ~(uword) 0 ||
      pow2_mask (full + 1) != ~(uword) 0)
    return 1;
  return ctr_stream_regression ();
}