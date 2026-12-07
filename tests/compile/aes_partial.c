/*
 * SPDX-License-Identifier: Apache-2.0
 */

#include "core/aes/aes.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int
main (void)
{
  enum { WIDTH = N_AES_BYTES, GUARD = 64, ARENA = 3 * GUARD + WIDTH };
  _Alignas (64) u8 src_arena[ARENA];
  _Alignas (64) u8 dst_arena[ARENA];
  size_t cases = 0;

  /* Cross every length with every residue modulo 64.  The destination
   * residue is independently varied by a permutation of the source
   * residue; this is not a full source x destination Cartesian product. */
  for (size_t offset = 0; offset < 64; ++offset)
    for (size_t n = 1; n <= WIDTH; ++n)
      {
        size_t dst_offset = (offset * 17 + n) % 64;
        u8 *src = src_arena + GUARD + offset;
        u8 *dst = dst_arena + GUARD + dst_offset;

        memset (src_arena, 0x6d, sizeof (src_arena));
        memset (dst_arena, 0xa5, sizeof (dst_arena));
        for (size_t i = 0; i < n; ++i)
          src[i] = (u8) (i + 1);

        aes_data_t v = aes_load_partial (src, n);
        /* The valid bytes must survive the active-width load. */
        for (size_t i = 0; i < n; ++i)
          if (v[i] != src[i])
            {
              fprintf (stderr, "partial load: width=%d n=%zu offset=%zu byte=%zu\n",
                       WIDTH, n, offset, i);
              return 1;
            }

        aes_store_partial (v, dst, n);
        for (size_t i = 0; i < sizeof (dst_arena); ++i)
          {
            size_t start = GUARD + dst_offset;
            u8 expected = i >= start && i < start + n ?
              src[i - start] : 0xa5;
            if (dst_arena[i] != expected)
              {
                fprintf (stderr, "partial store: width=%d n=%zu offset=%zu byte=%zu\n",
                         WIDTH, n, dst_offset, i);
                return 1;
              }
          }

        /* Under ASan, any read or write past the exact allocation is
         * independently detectable even if the canary test passed. */
        u8 *exact_src = malloc (n);
        u8 *exact_dst = malloc (n);
        if (!exact_src || !exact_dst)
          {
            free (exact_src);
            free (exact_dst);
            return 1;
          }
        memcpy (exact_src, src, n);
        memset (exact_dst, 0, n);
        v = aes_load_partial (exact_src, n);
        aes_store_partial (v, exact_dst, n);
        int mismatch = memcmp (exact_src, exact_dst, n);
        free (exact_src);
        free (exact_dst);
        if (mismatch)
          {
            fprintf (stderr, "exact-size partial: width=%d n=%zu\n",
                     WIDTH, n);
            return 1;
          }
        ++cases;
      }

  for (size_t offset = 0; offset < 64; ++offset)
    {
      memset (src_arena, 0x6d, sizeof (src_arena));
      memset (dst_arena, 0xa5, sizeof (dst_arena));
      aes_data_t v = aes_load_partial (src_arena + GUARD, WIDTH);
      aes_store_partial (v, dst_arena + GUARD + offset, 0);
      for (size_t i = 0; i < sizeof (dst_arena); ++i)
        if (dst_arena[i] != 0xa5)
          {
            fprintf (stderr, "zero-length store modified destination\n");
            return 1;
          }
    }

  printf ("AES partial: width=%d alignment_length_cases=%zu\n", WIDTH, cases);
  return 0;
}
