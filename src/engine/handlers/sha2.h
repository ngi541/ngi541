/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2025 Cisco and/or its affiliates.
 *
 * Modified for NGI541: source layout and include paths.
 */

#ifndef __sha2_h__
#define __sha2_h__

#include "support/compat/cpu.h"

#include "engine/internal/crypto_types.h"
#include "engine/internal/native.h"
#include "core/sha/sha2.h"

static_always_inline u32
ngi541_native_ops_hmac_sha2 (ngi541_crypto_op_t *ops[], u32 n_ops, ngi541_crypto_op_chunk_t *chunks,
			     clib_sha2_type_t type)
{
  ngi541_crypto_op_t *op = ops[0];
  u32 n_left = n_ops;
  clib_sha2_hmac_ctx_t ctx;
  u8 buffer[64];
  u32 sz, n_fail = 0;

  for (; n_left; n_left--, op++)
    {
      clib_sha2_hmac_init (&ctx, type, (clib_sha2_hmac_key_data_t *) op->key_data);
      if (op->flags & NGI541_CRYPTO_OP_FLAG_CHAINED_BUFFERS)
	{
	  ngi541_crypto_op_chunk_t *chp = chunks + op->integ_chunk_index;
	  for (int j = 0; j < op->integ_n_chunks; j++, chp++)
	    clib_sha2_hmac_update (&ctx, chp->src, chp->len);
	}
      else
	clib_sha2_hmac_update (&ctx, op->integ_src, op->integ_len);

      clib_sha2_hmac_final (&ctx, buffer);

      if (op->digest_len)
	{
	  sz = op->digest_len;
	  if (op->flags & NGI541_CRYPTO_OP_FLAG_HMAC_CHECK)
	    {
	      if ((memcmp (op->digest, buffer, sz)))
		{
		  n_fail++;
		  op->status = NGI541_CRYPTO_OP_STATUS_FAIL_BAD_HMAC;
		  continue;
		}
	    }
	  else
	    clib_memcpy_fast (op->digest, buffer, sz);
	}
      else
	{
	  sz = clib_sha2_variants[type].digest_size;
	  if (op->flags & NGI541_CRYPTO_OP_FLAG_HMAC_CHECK)
	    {
	      if ((memcmp (op->digest, buffer, sz)))
		{
		  n_fail++;
		  op->status = NGI541_CRYPTO_OP_STATUS_FAIL_BAD_HMAC;
		  continue;
		}
	    }
	  else
	    clib_memcpy_fast (op->digest, buffer, sz);
	}

      op->status = NGI541_CRYPTO_OP_STATUS_COMPLETED;
    }

  return n_ops - n_fail;
}

static_always_inline int
sha2_probe (void)
{
#if defined(__x86_64__)
  if (!ngi541_x86_build_supported ())
    return -1;
#endif
#if defined(__x86_64__)

#if defined(__SHA__) && defined(__AVX512F__)
  if (clib_cpu_supports_sha () &&
      clib_cpu_supports_avx512f ())
    return 30;

#elif defined(__SHA__) && defined(__AVX2__)
  if (clib_cpu_supports_sha () &&
      clib_cpu_supports_avx2 ())
    return 20;

#elif defined(__SHA__)
  if (clib_cpu_supports_sha ())
    return 10;
#endif

#elif defined(__aarch64__)

#if defined(__ARM_FEATURE_SHA2)
  if (clib_cpu_supports_sha2 ())
    return 10;
#endif

#endif

  /*
   * The SHA-2 core provides a baseline implementation when dedicated
   * SHA ISA extensions are not enabled for this build.
   *
   * Priority zero keeps the baseline implementation available while
   * allowing ISA-accelerated variants to take precedence when present.
   */
  return 0;
}

#endif /* __sha2_h__ */