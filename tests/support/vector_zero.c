/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Ivan Ivanets
 */

#include <stdio.h>
#include <vppinfra/vector.h>

#define CHECK_ZERO(type, count)                         \
  do                                                   \
    {                                                  \
      type value = type##_zero ();                     \
      for (unsigned int i = 0; i < (count); i++)        \
        {                                              \
          if (value[i] != 0)                           \
            {                                          \
              fprintf (stderr,                        \
                       #type " zero initialization "   \
                       "failed at lane %u\n", i);       \
              return 1;                                \
            }                                          \
        }                                              \
    }                                                  \
  while (0)

int
main (void)
{
  CHECK_ZERO (u8x16, 16);
  CHECK_ZERO (u16x8, 8);
  CHECK_ZERO (u32x4, 4);
  CHECK_ZERO (u64x2, 2);

#if defined(__AVX2__)
  CHECK_ZERO (u8x32, 32);
  CHECK_ZERO (u16x16, 16);
  CHECK_ZERO (u32x8, 8);
  CHECK_ZERO (u64x4, 4);
#endif

#if defined(__AVX512F__)

#ifndef CLIB_HAVE_VEC512
#error "AVX512F must enable generic 512-bit vector helpers"
#endif

  CHECK_ZERO (u8x64, 64);
  CHECK_ZERO (u16x32, 32);
  CHECK_ZERO (u32x16, 16);
  CHECK_ZERO (u64x8, 8);

#endif

  puts ("PASS: vector zero initialization");

  return 0;
}
