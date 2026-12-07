/* SPDX-License-Identifier: Apache-2.0 */
#include "x86_isa.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#ifndef NGI541_QUALIFICATION_PROFILE
#error "Missing build profile"
#endif

int
main(int argc, char **argv)
{
  ngi541_x86_profile_t profile = NGI541_QUALIFICATION_PROFILE;
  if (argc != 1) {
    fprintf(stderr, "Usage: %s (checks the configured build profile)\n", argv[0]);
    return 2;
  }
  const char *name = profile == NGI541_X86_AESNI ? "AESNI" :
    profile == NGI541_X86_VAES256 ? "VAES256" : "VAES512";
  ngi541_x86_snapshot_t s = ngi541_x86_collect();
  ngi541_x86_result_t r = ngi541_x86_evaluate(profile, &s);
  printf("profile=%s\nmax_basic=0x%08" PRIx32 "\n"
         "leaf1_ecx=0x%08" PRIx32 "\nleaf7_ebx=0x%08" PRIx32 "\n"
         "leaf7_ecx=0x%08" PRIx32 "\nxcr0=0x%016" PRIx64 "\n"
         "result=%s\n", name, s.max_basic, s.leaf1_ecx, s.leaf7_ebx,
         s.leaf7_ecx, s.xcr0, ngi541_x86_result_name(r));
  return r == NGI541_X86_OK ? 0 : r == NGI541_X86_INVALID_PROFILE ? 2 : 1;
}
