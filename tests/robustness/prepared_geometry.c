/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Ivan Ivanets
 */

#include <ngi541/engine.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define MAX_PAYLOAD 1537u
#define MAX_AAD 513u
#define CANARY 0xa5u

enum { KEY, IV, AAD, INPUT, OUTPUT, PLAIN, TAG, BUFFER_COUNT };

typedef struct
{
  uint8_t *mapping;
  uint8_t *page;
  uint8_t *data;
  size_t page_size;
  size_t length;
} guarded_t;

static int
guard_init (guarded_t *g, size_t page_size)
{
  void *p = mmap (NULL, 3 * page_size, PROT_NONE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED)
    return 1;

  g->mapping = p;
  g->page = g->mapping + page_size;
  g->page_size = page_size;
  if (mprotect (g->page, page_size, PROT_READ | PROT_WRITE) != 0)
    {
      munmap (g->mapping, 3 * page_size);
      g->mapping = NULL;
      return 1;
    }
  return 0;
}

/* mode 0: guard immediately before; 1: guard immediately after;
 * mode 2: all address residues modulo 64, with writable canary padding. */
static void
place (guarded_t *g, size_t length, unsigned mode, size_t residue)
{
  g->length = length;
  memset (g->page, CANARY, g->page_size);
  if (mode == 0)
    g->data = g->page;
  else if (mode == 1)
    g->data = g->page + g->page_size - length;
  else
    g->data = g->page + 64 + residue;
}

static int
canaries_ok (const guarded_t *g)
{
  size_t offset = (size_t) (g->data - g->page);
  for (size_t i = 0; i < offset; i++)
    if (g->page[i] != CANARY)
      return 0;
  for (size_t i = offset + g->length; i < g->page_size; i++)
    if (g->page[i] != CANARY)
      return 0;
  return 1;
}

static void
fill (uint8_t *p, size_t n, unsigned seed)
{
  for (size_t i = 0; i < n; i++)
    p[i] = (uint8_t) (seed + 29u * i + 17u * (i >> 1));
}

/* Keep reference execution on ordinary disjoint buffers. The independent
 * OpenSSL oracle is covered by differential.aes_gcm; this test isolates
 * caller-buffer geometry and prepared-key lifetime. */
static int
run_case (guarded_t *g, size_t key_len, size_t n, size_t aad_len,
          unsigned mode, size_t residue, uint32_t sequence, int aead)
{
  uint8_t key[32], iv[16], aad[MAX_AAD], input[MAX_PAYLOAD];
  uint8_t expected[MAX_PAYLOAD], expected_tag[16], bad_tag[16];
  size_t iv_len = aead ? 12u : 16u;
  size_t lengths[BUFFER_COUNT] = {
    key_len, iv_len, aad_len, n, n, n, 16u
  };
  ngi541_aead_key_t *ak = NULL;
  ngi541_cipher_key_t *ck = NULL;
  const char *step = "initialization";
  int rc = 1;

#define REQUIRE(test) do { if (!(test)) goto done; } while (0)
  for (size_t i = 0; i < BUFFER_COUNT; i++)
    place (&g[i], lengths[i], mode, (residue + 11u * i) % 64u);

  fill (key, key_len, aead ? 17u : 113u);
  memset (iv, 0, sizeof (iv));
  iv[0] = aead ? 0xa1u : 0xc1u;
  /* For CTR, keep the low counter word zero, so successive test
   * messages use disjoint counter ranges. */
  for (size_t i = 0; i < 4; i++)
    iv[4 + i] = (uint8_t) (sequence >> (8u * i));
  fill (aad, aad_len, 33u);
  fill (input, n, 77u);
  memcpy (g[KEY].data, key, key_len);
  memcpy (g[IV].data, iv, iv_len);
  if (aad_len)
    memcpy (g[AAD].data, aad, aad_len);
  if (n)
    memcpy (g[INPUT].data, input, n);

  if (aead)
    {
      ngi541_aead_key_params_t kp = {
        .struct_size = sizeof (kp), .algorithm = NGI541_AEAD_AES_GCM,
        .key = g[KEY].data, .key_len = key_len
      };
      ngi541_aead_encrypt_request_t ref = {
        .struct_size = sizeof (ref), .algorithm = NGI541_AEAD_AES_GCM,
        .key = key, .key_len = key_len, .iv = iv, .iv_len = iv_len,
        .aad = aad_len ? aad : NULL, .aad_len = aad_len,
        .plaintext = n ? input : NULL, .plaintext_len = n,
        .ciphertext = n ? expected : NULL, .ciphertext_capacity = n,
        .tag = expected_tag, .tag_len = sizeof (expected_tag)
      };
      ngi541_aead_encrypt_exec_request_t enc = {
        .struct_size = sizeof (enc), .iv = g[IV].data, .iv_len = iv_len,
        .aad = aad_len ? g[AAD].data : NULL, .aad_len = aad_len,
        .plaintext = n ? g[INPUT].data : NULL, .plaintext_len = n,
        .ciphertext = n ? g[OUTPUT].data : NULL, .ciphertext_capacity = n,
        .tag = g[TAG].data, .tag_len = 16u
      };
      ngi541_aead_decrypt_exec_request_t dec = {
        .struct_size = sizeof (dec), .iv = g[IV].data, .iv_len = iv_len,
        .aad = enc.aad, .aad_len = aad_len,
        .ciphertext = enc.ciphertext, .ciphertext_len = n,
        .tag = g[TAG].data, .tag_len = 16u,
        .plaintext = n ? g[PLAIN].data : NULL, .plaintext_capacity = n
      };

      step = "GCM reference";
      REQUIRE (ngi541_crypto_aead_encrypt (&ref) == NGI541_STATUS_OK);
      step = "GCM key creation";
      REQUIRE (ngi541_crypto_aead_key_create (&kp, &ak) == NGI541_STATUS_OK);
      REQUIRE (memcmp (g[KEY].data, key, key_len) == 0);
      memset (g[KEY].data, 0, key_len);
      step = "GCM prepared encrypt";
      REQUIRE (ngi541_crypto_aead_encrypt_prepared (ak, &enc) == NGI541_STATUS_OK);
      REQUIRE (!n || memcmp (g[OUTPUT].data, expected, n) == 0);
      REQUIRE (memcmp (g[TAG].data, expected_tag, 16) == 0);
      step = "GCM prepared decrypt";
      REQUIRE (ngi541_crypto_aead_decrypt_prepared (ak, &dec) == NGI541_STATUS_OK);
      REQUIRE (!n || memcmp (g[PLAIN].data, input, n) == 0);
      REQUIRE (memcmp (g[TAG].data, expected_tag, 16) == 0);

      step = "GCM bad tag";
      memcpy (bad_tag, expected_tag, 16);
      bad_tag[sequence % 16u] ^= 1u;
      memcpy (g[TAG].data, bad_tag, 16);
      REQUIRE (ngi541_crypto_aead_decrypt_prepared (ak, &dec) ==
               NGI541_STATUS_AUTH_FAILED);
      REQUIRE (memcmp (g[TAG].data, bad_tag, 16) == 0);
      REQUIRE (!n || memcmp (g[OUTPUT].data, expected, n) == 0);
    }
  else
    {
      ngi541_cipher_key_params_t kp = {
        .struct_size = sizeof (kp), .algorithm = NGI541_CIPHER_AES_CTR,
        .key = g[KEY].data, .key_len = key_len
      };
      ngi541_cipher_request_t ref = {
        .struct_size = sizeof (ref), .algorithm = NGI541_CIPHER_AES_CTR,
        .key = key, .key_len = key_len, .iv = iv, .iv_len = iv_len,
        .input = n ? input : NULL, .input_len = n,
        .output = n ? expected : NULL, .output_capacity = n
      };
      ngi541_cipher_exec_request_t req = {
        .struct_size = sizeof (req), .iv = g[IV].data, .iv_len = iv_len,
        .input = n ? g[INPUT].data : NULL, .input_len = n,
        .output = n ? g[OUTPUT].data : NULL, .output_capacity = n
      };

      step = "CTR reference";
      REQUIRE (ngi541_crypto_cipher_encrypt (&ref) == NGI541_STATUS_OK);
      step = "CTR key creation";
      REQUIRE (ngi541_crypto_cipher_key_create (&kp, &ck) == NGI541_STATUS_OK);
      REQUIRE (memcmp (g[KEY].data, key, key_len) == 0);
      memset (g[KEY].data, 0, key_len);
      step = "CTR prepared encrypt";
      REQUIRE (ngi541_crypto_cipher_encrypt_prepared (ck, &req) == NGI541_STATUS_OK);
      REQUIRE (!n || memcmp (g[OUTPUT].data, expected, n) == 0);
      step = "CTR prepared decrypt";
      req.input = n ? g[OUTPUT].data : NULL;
      req.output = n ? g[PLAIN].data : NULL;
      REQUIRE (ngi541_crypto_cipher_decrypt_prepared (ck, &req) == NGI541_STATUS_OK);
      REQUIRE (!n || memcmp (g[PLAIN].data, input, n) == 0);
      REQUIRE (!n || memcmp (g[OUTPUT].data, expected, n) == 0);

      if (n)
        {
          step = "CTR exact in-place encrypt/decrypt";
          req.input = g[PLAIN].data;
          req.output = g[PLAIN].data;
          REQUIRE (ngi541_crypto_cipher_encrypt_prepared (ck, &req) == NGI541_STATUS_OK);
          REQUIRE (memcmp (g[PLAIN].data, expected, n) == 0);
          REQUIRE (ngi541_crypto_cipher_decrypt_prepared (ck, &req) == NGI541_STATUS_OK);
          REQUIRE (memcmp (g[PLAIN].data, input, n) == 0);
        }
    }

  step = "immutable inputs and canaries";
  REQUIRE (memcmp (g[IV].data, iv, iv_len) == 0);
  REQUIRE (!aad_len || memcmp (g[AAD].data, aad, aad_len) == 0);
  REQUIRE (!n || memcmp (g[INPUT].data, input, n) == 0);
  for (size_t i = 0; i < BUFFER_COUNT; i++)
    REQUIRE (canaries_ok (&g[i]));
  rc = 0;

done:
  if (ak)
    ngi541_crypto_aead_key_destroy (ak);
  if (ck)
    ngi541_crypto_cipher_key_destroy (ck);
  if (rc)
    fprintf (stderr, "%s failed: key=%zu payload=%zu aad=%zu mode=%u residue=%zu sequence=%u\n",
             step, key_len, n, aad_len, mode, residue, (unsigned) sequence);
  return rc;
#undef REQUIRE
}

int
main (void)
{
  static const size_t boundaries[] = {
    95, 96, 97, 127, 128, 129, 191, 192, 193, 255, 256, 257,
    383, 384, 385, 511, 512, 513, 767, 768, 769,
    1023, 1024, 1025, 1199, 1200, 1201, 1452, 1472, 1535, 1536, 1537
  };
  static const size_t aads[] = {
    0, 1, 7, 8, 9, 11, 12, 13, 15, 16, 17, 31, 32, 33,
    63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513
  };
  static const size_t sweep[] = { 5, 17, 65, 257, 513, 1025, 1472 };
  guarded_t g[BUFFER_COUNT] = {0};
  long page_size = sysconf (_SC_PAGESIZE);
  uint32_t sequence = 0;
  size_t cases[2][3] = {{0}};
  int rc = 1;

  if (page_size < (long) (MAX_PAYLOAD + 128u) || page_size % 64 != 0)
    {
      fprintf (stderr, "Unsupported page geometry: %ld\n", page_size);
      return 1;
    }
  if (ngi541_engine_init () != NGI541_STATUS_OK)
    return 1;
  for (size_t i = 0; i < BUFFER_COUNT; i++)
    if (guard_init (&g[i], (size_t) page_size))
      {
        perror ("guard-page setup");
        goto done;
      }

#define COUNT(a) (sizeof (a) / sizeof ((a)[0]))
#define RUN(n, a, m, r, alg) do { \
    if (run_case (g, key_len, (n), (a), (m), (r), sequence++, (alg))) \
      goto done; \
    cases[(alg)][(m)]++; \
  } while (0)

  for (size_t key_len = 16; key_len <= 32; key_len += 8)
    {
      fprintf (stderr, "Prepared geometry: key_bits=%zu\n", key_len * 8);
      for (unsigned mode = 0; mode < 2; mode++)
        {
          for (size_t n = 0; n <= 65; n++)
            {
              RUN (n, 0, mode, 0, 0);
              RUN (n, aads[n % COUNT (aads)], mode, 0, 1);
            }
          for (size_t i = 0; i < COUNT (boundaries); i++)
            {
              RUN (boundaries[i], 0, mode, 0, 0);
              RUN (boundaries[i], aads[i % COUNT (aads)], mode, 0, 1);
            }
          for (size_t i = 0; i < COUNT (aads); i++)
            RUN (17, aads[i], mode, 0, 1);
        }
      for (size_t i = 0; i < COUNT (sweep); i++)
        for (size_t residue = 0; residue < 64; residue++)
          {
            RUN (sweep[i], 0, 2, residue, 0);
            RUN (sweep[i], 1 + (residue % 65), 2, residue, 1);
          }
    }
  for (unsigned alg = 0; alg < 2; alg++)
    printf ("Prepared %s geometry: guard_before=%zu guard_after=%zu alignment_cases=%zu\n",
            alg ? "GCM" : "CTR", cases[alg][0], cases[alg][1], cases[alg][2]);
  rc = 0;

done:
  for (size_t i = 0; i < BUFFER_COUNT; i++)
    if (g[i].mapping)
      munmap (g[i].mapping, 3 * g[i].page_size);
  return rc;
}
