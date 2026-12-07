/* SPDX-License-Identifier: Apache-2.0 */
#include "x86_isa.h"
#include <stddef.h>
#include <stdio.h>
#define B(n) (UINT32_C(1) << (n))
static unsigned checks;
static int failures;
static void expect(const char *name, ngi541_x86_profile_t p,
                   const ngi541_x86_snapshot_t *s, ngi541_x86_result_t wanted)
{
  ngi541_x86_result_t actual = ngi541_x86_evaluate(p, s);
  ++checks;
  if (actual != wanted) {
    fprintf(stderr, "%s: got %d expected %d\n", name, (int)actual, (int)wanted);
    ++failures;
  }
}
int main(void)
{
  /* No BITALG or unrelated feature is set in the complete snapshot. */
  const ngi541_x86_snapshot_t full = {
    7, B(0)|B(1)|B(9)|B(12)|B(19)|B(20)|B(23)|B(25)|B(26)|B(27)|B(28)|B(29),
    B(5)|B(16)|B(17)|B(30)|B(31), B(9)|B(10), UINT64_C(0xe7)
  };
  const unsigned base_bits[] = {0,1,9,19,20,23,25};
  const unsigned avx_bits[] = {26,27,28};
  const unsigned vaes_bits[] = {9,10};
  const unsigned zmm_bits[] = {5,6,7};
  const unsigned avx512_bits[] = {16,17,30,31};
  const unsigned extra_bits[] = {12,29};
  ngi541_x86_snapshot_t s;
  expect("invalid profile", (ngi541_x86_profile_t)0, &full, NGI541_X86_INVALID_PROFILE);
  expect("null snapshot", NGI541_X86_AESNI, NULL, NGI541_X86_MISSING_BASE);
  for (int p=1; p<=3; ++p) {
    ngi541_x86_profile_t profile = (ngi541_x86_profile_t)p;
    expect("positive", profile, &full, NGI541_X86_OK);
    s=full; s.max_basic=0;
    expect("no leaf1", profile, &s, NGI541_X86_MISSING_BASE);
    for (unsigned i=0; i<sizeof(base_bits)/sizeof(base_bits[0]); ++i) {
      s=full; s.leaf1_ecx &= ~B(base_bits[i]);
      expect("missing base feature", profile, &s, NGI541_X86_MISSING_BASE);
    }
  }
  s=full; s.max_basic=1; s.leaf1_ecx &= ~(B(26)|B(27)|B(28)); s.xcr0=0;
  expect("AESNI without AVX", NGI541_X86_AESNI, &s, NGI541_X86_OK);
  for (int p=2; p<=3; ++p) {
    ngi541_x86_profile_t profile = (ngi541_x86_profile_t)p;
    for (unsigned i=0; i<sizeof(avx_bits)/sizeof(avx_bits[0]); ++i) {
      s=full; s.leaf1_ecx &= ~B(avx_bits[i]);
      expect("missing AVX feature", profile, &s, NGI541_X86_MISSING_AVX_STATE);
    }
    for (unsigned i=1; i<=2; ++i) {
      s=full; s.xcr0 &= ~(UINT64_C(1)<<i);
      expect("missing XMM/YMM state", profile, &s, NGI541_X86_MISSING_AVX_STATE);
    }
    s=full; s.max_basic=1;
    expect("no leaf7", profile, &s, NGI541_X86_MISSING_VAES);
    s=full; s.leaf7_ebx &= ~B(5);
    expect("missing AVX2", profile, &s, NGI541_X86_MISSING_VAES);
    for (unsigned i=0; i<sizeof(vaes_bits)/sizeof(vaes_bits[0]); ++i) {
      s=full; s.leaf7_ecx &= ~B(vaes_bits[i]);
      expect("missing VAES feature", profile, &s, NGI541_X86_MISSING_VAES);
    }
  }
  s=full; s.leaf7_ebx=B(5); s.xcr0=6;
  expect("VAES256 without AVX512", NGI541_X86_VAES256, &s, NGI541_X86_OK);
  for (unsigned i=0; i<sizeof(avx512_bits)/sizeof(avx512_bits[0]); ++i) {
    s=full; s.leaf7_ebx &= ~B(avx512_bits[i]);
    expect("missing AVX512 feature", NGI541_X86_VAES512, &s, NGI541_X86_MISSING_AVX512);
  }
  for (unsigned i=0; i<sizeof(extra_bits)/sizeof(extra_bits[0]); ++i) {
    s=full; s.leaf1_ecx &= ~B(extra_bits[i]);
    expect("missing FMA/F16C", NGI541_X86_VAES512, &s, NGI541_X86_MISSING_AVX512);
  }
  for (unsigned i=0; i<sizeof(zmm_bits)/sizeof(zmm_bits[0]); ++i) {
    s=full; s.xcr0 &= ~(UINT64_C(1)<<zmm_bits[i]);
    expect("missing ZMM state", NGI541_X86_VAES512, &s, NGI541_X86_MISSING_ZMM_STATE);
  }
  printf("ISA qualification: %u/%u checks passed\n", checks-(unsigned)failures, checks);
  return failures ? 1 : 0;
}
