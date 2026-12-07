/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Ivan Ivanets
 */

#include "common/corpus.h"
#include "common/prng.h"
#include "common/test_util.h"
#include "reference/reference.h"

#include <ngi541/crypto.h>
#include <ngi541/engine.h>
#include <ngi541/prepared.h>

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


#define NGI541_DIFF_GCM_RANDOM_CASES 1024U

#define NGI541_DIFF_GCM_MAX_PAYLOAD 65536U
#define NGI541_DIFF_GCM_MAX_AAD 8192U

#define NGI541_DIFF_GCM_IV_LEN 12U
#define NGI541_DIFF_GCM_TAG_LEN 16U


typedef struct
{
  size_t payload_len;
  size_t aad_len;
} ngi541_diff_gcm_boundary_t;


static const ngi541_diff_gcm_boundary_t
ngi541_diff_gcm_boundaries[] =
{
  { 0,     0 },
  { 0,     1 },
  { 0,     7 },
  { 0,     8 },
  { 0,     9 },
  { 0,    11 },
  { 0,    12 },
  { 0,    13 },

  { 1,     0 },
  { 15,    0 },
  { 16,    0 },
  { 17,    0 },

  { 1,     8 },
  { 2,     8 },
  { 15,    8 },
  { 16,    8 },
  { 17,    8 },
  { 18,    8 },
  { 34,    8 },
  { 50,    8 },

  { 1,    12 },
  { 15,   12 },
  { 16,   12 },
  { 17,   12 },

  { 31,   13 },
  { 32,   16 },
  { 33,   17 },

  { 63,   31 },
  { 64,   32 },
  { 65,   33 },

  { 255, 255 },

  { 4096, 1024 },

  { 65536, 8192 },
  {    1,   13 },
  {    5,    0 },
  {    5,    8 },
  {    5,   12 },
  {    5,   13 },
  {   15,   13 },
  {   16,   13 },
  {   17,    7 },
  {   17,    9 },
  {   17,   11 },
  {   17,   13 },
  {   17,   15 },
  {   17,   16 },
  {   17,   17 },
  {   17,   31 },
  {   17,   32 },
  {   17,   33 },
  {   17,   63 },
  {   17,   64 },
  {   17,   65 },
  {   17,  127 },
  {   17,  128 },
  {   17,  129 },
  {   17,  255 },
  {   17,  256 },
  {   17,  257 },
  {   17,  511 },
  {   17,  512 },
  {   17,  513 },
  {   31,    0 },
  {   31,    8 },
  {   31,   12 },
  {   32,    0 },
  {   32,    8 },
  {   32,   12 },
  {   32,   13 },
  {   33,    0 },
  {   33,    8 },
  {   33,   12 },
  {   33,   13 },
  {   47,    0 },
  {   47,    8 },
  {   47,   12 },
  {   47,   13 },
  {   48,    0 },
  {   48,    8 },
  {   48,   12 },
  {   48,   13 },
  {   49,    0 },
  {   49,    8 },
  {   49,   12 },
  {   49,   13 },
  {   63,    0 },
  {   63,    8 },
  {   63,   12 },
  {   63,   13 },
  {   64,    0 },
  {   64,    8 },
  {   64,   12 },
  {   64,   13 },
  {   65,    0 },
  {   65,    8 },
  {   65,   12 },
  {   65,   13 },
  {   95,    0 },
  {   95,    8 },
  {   95,   12 },
  {   95,   13 },
  {   96,    0 },
  {   96,    8 },
  {   96,   12 },
  {   96,   13 },
  {   97,    0 },
  {   97,    8 },
  {   97,   12 },
  {   97,   13 },
  {  127,    0 },
  {  127,    8 },
  {  127,   12 },
  {  127,   13 },
  {  128,    0 },
  {  128,    8 },
  {  128,   12 },
  {  128,   13 },
  {  129,    0 },
  {  129,    8 },
  {  129,   12 },
  {  129,   13 },
  {  191,    0 },
  {  191,    8 },
  {  191,   12 },
  {  191,   13 },
  {  192,    0 },
  {  192,    8 },
  {  192,   12 },
  {  192,   13 },
  {  193,    0 },
  {  193,    8 },
  {  193,   12 },
  {  193,   13 },
  {  255,    0 },
  {  255,    8 },
  {  255,   12 },
  {  255,   13 },
  {  256,    0 },
  {  256,    8 },
  {  256,   12 },
  {  256,   13 },
  {  257,    0 },
  {  257,    8 },
  {  257,   12 },
  {  257,   13 },
  {  383,    0 },
  {  383,    8 },
  {  383,   12 },
  {  383,   13 },
  {  384,    0 },
  {  384,    8 },
  {  384,   12 },
  {  384,   13 },
  {  385,    0 },
  {  385,    8 },
  {  385,   12 },
  {  385,   13 },
  {  511,    0 },
  {  511,    8 },
  {  511,   12 },
  {  511,   13 },
  {  512,    0 },
  {  512,    8 },
  {  512,   12 },
  {  512,   13 },
  {  513,    0 },
  {  513,    7 },
  {  513,    8 },
  {  513,    9 },
  {  513,   11 },
  {  513,   12 },
  {  513,   13 },
  {  513,   15 },
  {  513,   16 },
  {  513,   17 },
  {  513,   31 },
  {  513,   32 },
  {  513,   33 },
  {  513,   63 },
  {  513,   64 },
  {  513,   65 },
  {  513,  127 },
  {  513,  128 },
  {  513,  129 },
  {  513,  255 },
  {  513,  256 },
  {  513,  257 },
  {  513,  511 },
  {  513,  512 },
  {  513,  513 },
  {  767,    0 },
  {  767,    8 },
  {  767,   12 },
  {  767,   13 },
  {  768,    0 },
  {  768,    8 },
  {  768,   12 },
  {  768,   13 },
  {  769,    0 },
  {  769,    8 },
  {  769,   12 },
  {  769,   13 },
  { 1023,    0 },
  { 1023,    8 },
  { 1023,   12 },
  { 1023,   13 },
  { 1024,    0 },
  { 1024,    8 },
  { 1024,   12 },
  { 1024,   13 },
  { 1025,    0 },
  { 1025,    8 },
  { 1025,   12 },
  { 1025,   13 },
  { 1199,    0 },
  { 1199,    8 },
  { 1199,   12 },
  { 1199,   13 },
  { 1200,    0 },
  { 1200,    8 },
  { 1200,   12 },
  { 1200,   13 },
  { 1201,    0 },
  { 1201,    8 },
  { 1201,   12 },
  { 1201,   13 },
  { 1350,    0 },
  { 1350,    8 },
  { 1350,   12 },
  { 1350,   13 },
  { 1452,    0 },
  { 1452,    8 },
  { 1452,   12 },
  { 1452,   13 },
  { 1472,    0 },
  { 1472,    8 },
  { 1472,   12 },
  { 1472,   13 },
  { 1535,    0 },
  { 1535,    8 },
  { 1535,   12 },
  { 1535,   13 },
  { 1536,    0 },
  { 1536,    8 },
  { 1536,   12 },
  { 1536,   13 },
  { 1537,    0 },
  { 1537,    8 },
  { 1537,   12 },
  { 1537,   13 },
};


static size_t
ngi541_diff_gcm_random_payload_length (
  ngi541_diff_prng_t *prng)
{
  uint64_t bucket;

  bucket =
    ngi541_diff_prng_bounded (
      prng,
      100);

  if (bucket < 70)
    {
      return (size_t)
        ngi541_diff_prng_bounded (
          prng,
          257);
    }

  if (bucket < 95)
    {
      return 257U +
        (size_t)
        ngi541_diff_prng_bounded (
          prng,
          3840);
    }

  return 4097U +
    (size_t)
    ngi541_diff_prng_bounded (
      prng,
      61440);
}


static size_t
ngi541_diff_gcm_random_aad_length (
  ngi541_diff_prng_t *prng)
{
  uint64_t bucket;

  bucket =
    ngi541_diff_prng_bounded (
      prng,
      100);

  /*
   * Explicitly stress the optimized NGI541 AAD paths.
   */
  if (bucket < 10)
    return 8;

  if (bucket < 20)
    return 12;

  if (bucket < 75)
    {
      return (size_t)
        ngi541_diff_prng_bounded (
          prng,
          65);
    }

  if (bucket < 95)
    {
      return 65U +
        (size_t)
        ngi541_diff_prng_bounded (
          prng,
          960);
    }

  return 1025U +
    (size_t)
    ngi541_diff_prng_bounded (
      prng,
      7168);
}


static int
ngi541_diff_gcm_report_mismatch (
  const char *operation,
  unsigned int key_bits,
  uint64_t case_index,
  uint64_t case_seed,
  size_t payload_len,
  size_t aad_len,
  const uint8_t *expected,
  const uint8_t *actual,
  size_t compare_len)
{
  size_t offset;

  offset =
    ngi541_diff_first_mismatch (
      expected,
      actual,
      compare_len);

  fprintf (
    stderr,
    "AES-GCM differential mismatch\n"
    "operation:    %s\n"
    "key_bits:     %u\n"
    "case_index:   %" PRIu64 "\n"
    "base_seed:    0x%016" PRIx64 "\n"
    "case_seed:    0x%016" PRIx64 "\n"
    "payload_len:  %zu\n"
    "aad_len:      %zu\n",
    operation,
    key_bits,
    case_index,
    (uint64_t) NGI541_DIFF_BASE_SEED,
    case_seed,
    payload_len,
    aad_len);

  if (offset < compare_len)
    {
      fprintf (
        stderr,
        "offset:       %zu\n"
        "expected:     %02x\n"
        "actual:       %02x\n",
        offset,
        (unsigned int) expected[offset],
        (unsigned int) actual[offset]);
    }

  return 1;
}


static int
ngi541_diff_gcm_run_case (
  unsigned int key_bits,
  uint64_t case_index,
  uint64_t case_seed,
  size_t payload_len,
  size_t aad_len,
  uint8_t *aad,
  uint8_t *plaintext,
  uint8_t *reference_ciphertext,
  uint8_t *ngi541_ciphertext,
  uint8_t *reference_plaintext,
  uint8_t *ngi541_plaintext,
  uint8_t *ngi541_bad_plaintext)
{
  ngi541_diff_prng_t prng;

  ngi541_aead_encrypt_request_t encrypt_request;
  ngi541_aead_decrypt_request_t decrypt_request;

  ngi541_diff_reference_result_t reference_result;
  ngi541_status_t status;

  uint8_t key[32];
  uint8_t iv[NGI541_DIFF_GCM_IV_LEN];

  uint8_t reference_tag[NGI541_DIFF_GCM_TAG_LEN];
  uint8_t ngi541_tag[NGI541_DIFF_GCM_TAG_LEN];
  uint8_t bad_tag[NGI541_DIFF_GCM_TAG_LEN];

  size_t key_len;
  size_t reference_ciphertext_len;
  size_t reference_plaintext_len;
  size_t reference_tag_len;

  size_t bad_tag_offset;
  unsigned int bad_tag_bit;


  key_len =
    (size_t) key_bits / 8U;


  ngi541_diff_prng_init (
    &prng,
    case_seed);

  ngi541_diff_prng_fill (
    &prng,
    key,
    key_len);

  ngi541_diff_prng_fill (
    &prng,
    iv,
    sizeof (iv));

  if (aad_len != 0)
    {
      ngi541_diff_prng_fill (
        &prng,
        aad,
        aad_len);
    }

  if (payload_len != 0)
    {
      ngi541_diff_prng_fill (
        &prng,
        plaintext,
        payload_len);
    }


  /*
   * Independent OpenSSL encryption.
   */
  reference_ciphertext_len = 0;
  reference_tag_len = 0;

  if (ngi541_diff_reference_aes_gcm_encrypt (
        key,
        key_len,
        iv,
        sizeof (iv),
        aad_len != 0 ? aad : NULL,
        aad_len,
        payload_len != 0 ? plaintext : NULL,
        payload_len,
        payload_len != 0
          ? reference_ciphertext
          : NULL,
        payload_len,
        &reference_ciphertext_len,
        reference_tag,
        sizeof (reference_tag),
        &reference_tag_len) != 0)
    {
      fprintf (
        stderr,
        "OpenSSL AES-GCM encrypt failed: "
        "key_bits=%u case=%" PRIu64
        " seed=0x%016" PRIx64
        " payload=%zu aad=%zu\n",
        key_bits,
        case_index,
        case_seed,
        payload_len,
        aad_len);

      return 1;
    }


  if (reference_ciphertext_len !=
        payload_len ||
      reference_tag_len !=
        NGI541_DIFF_GCM_TAG_LEN)
    {
      fprintf (
        stderr,
        "OpenSSL AES-GCM output length mismatch\n");

      return 1;
    }


  /*
   * NGI541 encryption through the public API.
   */
  encrypt_request =
    (ngi541_aead_encrypt_request_t) {
      .struct_size =
        sizeof (ngi541_aead_encrypt_request_t),

      .algorithm =
        NGI541_AEAD_AES_GCM,

      .key = key,
      .key_len = key_len,

      .iv = iv,
      .iv_len = sizeof (iv),

      .aad =
        aad_len != 0
          ? aad
          : NULL,

      .aad_len =
        aad_len,

      .plaintext =
        payload_len != 0
          ? plaintext
          : NULL,

      .plaintext_len =
        payload_len,

      .ciphertext =
        payload_len != 0
          ? ngi541_ciphertext
          : NULL,

      .ciphertext_capacity =
        payload_len,

      .tag =
        ngi541_tag,

      .tag_len =
        sizeof (ngi541_tag),
    };


  status =
    ngi541_crypto_aead_encrypt (
      &encrypt_request);

  if (status != NGI541_STATUS_OK)
    {
      fprintf (
        stderr,
        "NGI541 AES-GCM encrypt failed: "
        "status=%d key_bits=%u case=%" PRIu64
        " seed=0x%016" PRIx64
        " payload=%zu aad=%zu\n",
        (int) status,
        key_bits,
        case_index,
        case_seed,
        payload_len,
        aad_len);

      return 1;
    }


  if (memcmp (
        reference_ciphertext,
        ngi541_ciphertext,
        payload_len) != 0)
    {
      return ngi541_diff_gcm_report_mismatch (
        "encrypt-ciphertext",
        key_bits,
        case_index,
        case_seed,
        payload_len,
        aad_len,
        reference_ciphertext,
        ngi541_ciphertext,
        payload_len);
    }


  if (memcmp (
        reference_tag,
        ngi541_tag,
        sizeof (reference_tag)) != 0)
    {
      return ngi541_diff_gcm_report_mismatch (
        "encrypt-tag",
        key_bits,
        case_index,
        case_seed,
        payload_len,
        aad_len,
        reference_tag,
        ngi541_tag,
        sizeof (reference_tag));
    }

    /*
    * Diagnostic: zero bytes immediately following the valid
    * ciphertext. These bytes are outside ciphertext_len and
    * must have no influence on AES-GCM authentication.
    */
    if (payload_len <
        NGI541_DIFF_GCM_MAX_PAYLOAD)
    {
        size_t tail_len =
        NGI541_DIFF_GCM_MAX_PAYLOAD -
        payload_len;

        if (tail_len > 16)
        tail_len = 16;

        memset (
        reference_ciphertext +
            payload_len,
        0,
        tail_len);
    }

  /*
   * Positive reference decrypt.
   */
  reference_plaintext_len = 0;

  reference_result =
    ngi541_diff_reference_aes_gcm_decrypt (
      key,
      key_len,
      iv,
      sizeof (iv),
      aad_len != 0 ? aad : NULL,
      aad_len,
      payload_len != 0
        ? reference_ciphertext
        : NULL,
      payload_len,
      reference_tag,
      sizeof (reference_tag),
      payload_len != 0
        ? reference_plaintext
        : NULL,
      payload_len,
      &reference_plaintext_len);


  if (reference_result !=
        NGI541_DIFF_REFERENCE_RESULT_OK ||
      reference_plaintext_len !=
        payload_len)
    {
      fprintf (
        stderr,
        "OpenSSL AES-GCM valid decrypt failed\n");

      return 1;
    }


  if (memcmp (
        plaintext,
        reference_plaintext,
        payload_len) != 0)
    {
      return ngi541_diff_gcm_report_mismatch (
        "reference-decrypt",
        key_bits,
        case_index,
        case_seed,
        payload_len,
        aad_len,
        plaintext,
        reference_plaintext,
        payload_len);
    }


  /*
   * NGI541 positive decrypt consumes the independent OpenSSL
   * ciphertext and authentication tag.
   */
  decrypt_request =
    (ngi541_aead_decrypt_request_t) {
      .struct_size =
        sizeof (ngi541_aead_decrypt_request_t),

      .algorithm =
        NGI541_AEAD_AES_GCM,

      .key = key,
      .key_len = key_len,

      .iv = iv,
      .iv_len = sizeof (iv),

      .aad =
        aad_len != 0
          ? aad
          : NULL,

      .aad_len =
        aad_len,

      .ciphertext =
        payload_len != 0
          ? reference_ciphertext
          : NULL,

      .ciphertext_len =
        payload_len,

      .tag =
        reference_tag,

      .tag_len =
        sizeof (reference_tag),

      .plaintext =
        payload_len != 0
          ? ngi541_plaintext
          : NULL,

      .plaintext_capacity =
        payload_len,
    };


  status =
    ngi541_crypto_aead_decrypt (
      &decrypt_request);

  if (status != NGI541_STATUS_OK)
    {
      fprintf (
        stderr,
        "NGI541 AES-GCM valid decrypt failed: "
        "status=%d key_bits=%u case=%" PRIu64
        " seed=0x%016" PRIx64
        " payload=%zu aad=%zu\n",
        (int) status,
        key_bits,
        case_index,
        case_seed,
        payload_len,
        aad_len);

      return 1;
    }


  if (memcmp (
        plaintext,
        ngi541_plaintext,
        payload_len) != 0)
    {
      return ngi541_diff_gcm_report_mismatch (
        "decrypt",
        key_bits,
        case_index,
        case_seed,
        payload_len,
        aad_len,
        plaintext,
        ngi541_plaintext,
        payload_len);
    }


  /*
   * Deterministically corrupt exactly one tag bit.
   */
  memcpy (
    bad_tag,
    reference_tag,
    sizeof (bad_tag));

  bad_tag_offset =
    (size_t)
    (case_seed %
     NGI541_DIFF_GCM_TAG_LEN);

  bad_tag_bit =
    (unsigned int)
    ((case_seed >> 8) & 7U);

  bad_tag[bad_tag_offset] ^=
    (uint8_t)
    (1U << bad_tag_bit);


  /*
   * First establish that the independent reference rejects
   * exactly the same corrupted authentication input.
   */
  reference_plaintext_len = 0;

  reference_result =
    ngi541_diff_reference_aes_gcm_decrypt (
      key,
      key_len,
      iv,
      sizeof (iv),
      aad_len != 0 ? aad : NULL,
      aad_len,
      payload_len != 0
        ? reference_ciphertext
        : NULL,
      payload_len,
      bad_tag,
      sizeof (bad_tag),
      payload_len != 0
        ? reference_plaintext
        : NULL,
      payload_len,
      &reference_plaintext_len);


  if (reference_result !=
      NGI541_DIFF_REFERENCE_RESULT_AUTH_FAILED)
    {
      fprintf (
        stderr,
        "OpenSSL AES-GCM accepted corrupted tag: "
        "key_bits=%u case=%" PRIu64
        " seed=0x%016" PRIx64 "\n",
        key_bits,
        case_index,
        case_seed);

      return 1;
    }


  /*
   * NGI541 must reject the corrupted tag and scrub any plaintext
   * produced before authentication completed.
   */
  if (payload_len != 0)
    {
      memset (
        ngi541_bad_plaintext,
        0xa5,
        payload_len);
    }


  decrypt_request.tag =
    bad_tag;

  decrypt_request.plaintext =
    payload_len != 0
      ? ngi541_bad_plaintext
      : NULL;


  status =
    ngi541_crypto_aead_decrypt (
      &decrypt_request);

  if (status != NGI541_STATUS_AUTH_FAILED)
    {
      fprintf (
        stderr,
        "NGI541 AES-GCM corrupted-tag result mismatch: "
        "status=%d key_bits=%u case=%" PRIu64
        " seed=0x%016" PRIx64 "\n",
        (int) status,
        key_bits,
        case_index,
        case_seed);

      return 1;
    }


  if (payload_len != 0 &&
      !ngi541_diff_buffer_is_zero (
        ngi541_bad_plaintext,
        payload_len))
    {
      fprintf (
        stderr,
        "NGI541 AES-GCM authentication failure "
        "did not scrub plaintext: "
        "key_bits=%u case=%" PRIu64
        " seed=0x%016" PRIx64
        " payload=%zu aad=%zu\n",
        key_bits,
        case_index,
        case_seed,
        payload_len,
        aad_len);

      return 1;
    }


  /* Prepared execution must independently match the same OpenSSL oracle.
   * Reuse and lifecycle are separately exercised by public.prepared_runtime. */
  ngi541_aead_key_t *prepared = NULL;
  ngi541_aead_key_params_t params = {
    .struct_size = sizeof (params),
    .algorithm = NGI541_AEAD_AES_GCM,
    .key = key, .key_len = key_len,
  };
  status = ngi541_crypto_aead_key_create (&params, &prepared);
  if (status != NGI541_STATUS_OK)
    {
      fprintf (stderr, "prepared GCM key create: key_bits=%u case=%" PRIu64
               " status=%d\n", key_bits, case_index, (int) status);
      return 1;
    }

  ngi541_aead_encrypt_exec_request_t pe = {
    .struct_size = sizeof (pe),
    .iv = iv, .iv_len = sizeof (iv),
    .aad = aad_len ? aad : NULL, .aad_len = aad_len,
    .plaintext = payload_len ? plaintext : NULL,
    .plaintext_len = payload_len,
    .ciphertext = payload_len ? ngi541_ciphertext : NULL,
    .ciphertext_capacity = payload_len,
    .tag = ngi541_tag, .tag_len = sizeof (ngi541_tag),
  };
  memset (ngi541_ciphertext, 0xa5, payload_len);
  memset (ngi541_tag, 0xa5, sizeof (ngi541_tag));
  status = ngi541_crypto_aead_encrypt_prepared (prepared, &pe);
  const char *stage = "encrypt";
  if (status != NGI541_STATUS_OK ||
      memcmp (reference_ciphertext, ngi541_ciphertext, payload_len) ||
      memcmp (reference_tag, ngi541_tag, sizeof (reference_tag)))
    goto prepared_fail;

  ngi541_aead_decrypt_exec_request_t pd = {
    .struct_size = sizeof (pd),
    .iv = iv, .iv_len = sizeof (iv),
    .aad = aad_len ? aad : NULL, .aad_len = aad_len,
    .ciphertext = payload_len ? reference_ciphertext : NULL,
    .ciphertext_len = payload_len,
    .tag = reference_tag, .tag_len = sizeof (reference_tag),
    .plaintext = payload_len ? ngi541_plaintext : NULL,
    .plaintext_capacity = payload_len,
  };
  stage = "decrypt";
  memset (ngi541_plaintext, 0xa5, payload_len);
  status = ngi541_crypto_aead_decrypt_prepared (prepared, &pd);
  if (status != NGI541_STATUS_OK ||
      memcmp (plaintext, ngi541_plaintext, payload_len))
    goto prepared_fail;

  stage = "bad-tag";
  memset (ngi541_bad_plaintext, 0xa5, payload_len);
  pd.tag = bad_tag;
  pd.plaintext = payload_len ? ngi541_bad_plaintext : NULL;
  status = ngi541_crypto_aead_decrypt_prepared (prepared, &pd);
  if (status != NGI541_STATUS_AUTH_FAILED ||
      !ngi541_diff_buffer_is_zero (ngi541_bad_plaintext, payload_len))
    goto prepared_fail;

  ngi541_crypto_aead_key_destroy (prepared);
  return 0;

prepared_fail:
  fprintf (stderr, "prepared GCM %s: key_bits=%u case=%" PRIu64
           " seed=0x%016" PRIx64 " payload=%zu aad=%zu status=%d\n",
           stage, key_bits, case_index, case_seed, payload_len, aad_len,
           (int) status);
  ngi541_crypto_aead_key_destroy (prepared);
  return 1;
}


int
main (void)
{
  static const unsigned int key_bits_list[] =
  {
    128,
    192,
    256,
  };

  const size_t boundary_count =
    sizeof (ngi541_diff_gcm_boundaries) /
    sizeof (ngi541_diff_gcm_boundaries[0]);

  uint8_t *aad;
  uint8_t *plaintext;
  uint8_t *reference_ciphertext;
  uint8_t *ngi541_ciphertext;
  uint8_t *reference_plaintext;
  uint8_t *ngi541_plaintext;
  uint8_t *ngi541_bad_plaintext;

  ngi541_diff_prng_t payload_length_prng;
  ngi541_diff_prng_t aad_length_prng;

  ngi541_status_t status;

  uint64_t case_index;
  uint64_t case_seed;

  size_t key_index;
  size_t boundary_index;

  size_t payload_len;
  size_t aad_len;

  unsigned int key_bits;


  status =
    ngi541_engine_init ();

  if (status != NGI541_STATUS_OK)
    {
      fprintf (
        stderr,
        "NGI541 engine initialization failed: %d\n",
        (int) status);

      return 1;
    }


  aad =
    malloc (
      NGI541_DIFF_GCM_MAX_AAD);

  plaintext =
    malloc (
      NGI541_DIFF_GCM_MAX_PAYLOAD);

  reference_ciphertext =
    malloc (
      NGI541_DIFF_GCM_MAX_PAYLOAD);

  ngi541_ciphertext =
    malloc (
      NGI541_DIFF_GCM_MAX_PAYLOAD);

  reference_plaintext =
    malloc (
      NGI541_DIFF_GCM_MAX_PAYLOAD);

  ngi541_plaintext =
    malloc (
      NGI541_DIFF_GCM_MAX_PAYLOAD);

  ngi541_bad_plaintext =
    malloc (
      NGI541_DIFF_GCM_MAX_PAYLOAD);


  if (aad == NULL ||
      plaintext == NULL ||
      reference_ciphertext == NULL ||
      ngi541_ciphertext == NULL ||
      reference_plaintext == NULL ||
      ngi541_plaintext == NULL ||
      ngi541_bad_plaintext == NULL)
    {
      fprintf (
        stderr,
        "unable to allocate AES-GCM differential buffers\n");

      goto allocation_fail;
    }

  for (key_index = 0;
       key_index <
         sizeof (key_bits_list) /
         sizeof (key_bits_list[0]);
       key_index++)
    {
      key_bits =
        key_bits_list[key_index];


      /*
       * Permanent boundary corpus.
       */
      for (boundary_index = 0;
           boundary_index < boundary_count;
           boundary_index++)
        {
          case_index =
            UINT64_C (0x8000000000000000) +
            boundary_index;

          case_seed =
            ngi541_diff_case_seed (
              NGI541_DIFF_BASE_SEED,
              NGI541_DIFF_FAMILY_AES_GCM,
              key_bits,
              case_index);

          payload_len =
            ngi541_diff_gcm_boundaries[
              boundary_index].payload_len;

          aad_len =
            ngi541_diff_gcm_boundaries[
              boundary_index].aad_len;


          if (ngi541_diff_gcm_run_case (
                key_bits,
                case_index,
                case_seed,
                payload_len,
                aad_len,
                aad,
                plaintext,
                reference_ciphertext,
                ngi541_ciphertext,
                reference_plaintext,
                ngi541_plaintext,
                ngi541_bad_plaintext) != 0)
            goto fail;
        }


      /*
       * Randomized corpus.
       */
      for (case_index = 0;
           case_index <
             NGI541_DIFF_GCM_RANDOM_CASES;
           case_index++)
        {
          case_seed =
            ngi541_diff_case_seed (
              NGI541_DIFF_BASE_SEED,
              NGI541_DIFF_FAMILY_AES_GCM,
              key_bits,
              case_index);


          ngi541_diff_prng_init (
            &payload_length_prng,
            case_seed ^
            UINT64_C (0x5041594c4f414435));

          payload_len =
            ngi541_diff_gcm_random_payload_length (
              &payload_length_prng);


          ngi541_diff_prng_init (
            &aad_length_prng,
            case_seed ^
            UINT64_C (0x4141444c454e3531));

          aad_len =
            ngi541_diff_gcm_random_aad_length (
              &aad_length_prng);


          if (ngi541_diff_gcm_run_case (
                key_bits,
                case_index,
                case_seed,
                payload_len,
                aad_len,
                aad,
                plaintext,
                reference_ciphertext,
                ngi541_ciphertext,
                reference_plaintext,
                ngi541_plaintext,
                ngi541_bad_plaintext) != 0)
            goto fail;
        }
    }


  printf (
    "AES-GCM differential passed\n"
    "randomized_cases: %u\n"
    "boundary_cases: %zu\n"
    "total_cases: %zu\n"
    "bad_tag_cases: %zu\n"
    "base_seed: 0x%016" PRIx64 "\n",
    3U * NGI541_DIFF_GCM_RANDOM_CASES,
    3U * boundary_count,
    3U *
      ((size_t) NGI541_DIFF_GCM_RANDOM_CASES +
       boundary_count),
    3U *
      ((size_t) NGI541_DIFF_GCM_RANDOM_CASES +
       boundary_count),
    (uint64_t) NGI541_DIFF_BASE_SEED);


  free (ngi541_bad_plaintext);
  free (ngi541_plaintext);
  free (reference_plaintext);
  free (ngi541_ciphertext);
  free (reference_ciphertext);
  free (plaintext);
  free (aad);

  return 0;


fail:
  free (ngi541_bad_plaintext);
  free (ngi541_plaintext);
  free (reference_plaintext);
  free (ngi541_ciphertext);
  free (reference_ciphertext);
  free (plaintext);
  free (aad);

  return 1;


allocation_fail:
  free (ngi541_bad_plaintext);
  free (ngi541_plaintext);
  free (reference_plaintext);
  free (ngi541_ciphertext);
  free (reference_ciphertext);
  free (plaintext);
  free (aad);

  return 1;
}