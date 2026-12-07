/* SPDX-License-Identifier: Apache-2.0 */
#include "x86_isa.h"
#include <cpuid.h>
#include <stddef.h>

#if !defined(__x86_64__) || defined(__AVX__) || defined(__AVX2__) || \
    defined(__AVX512F__) || defined(__VAES__) || defined(__VPCLMULQDQ__) || \
    defined(__AES__) || defined(__PCLMUL__) || defined(__POPCNT__) || \
    defined(__SSE3__) || defined(__SSSE3__) || defined(__SSE4_1__) || \
    defined(__SSE4_2__) || defined(__BMI__) || defined(__BMI2__) || \
    defined(__FMA__) || defined(__F16C__)
#error "ISA qualification code must use baseline x86-64"
#endif

#define BIT(n) (UINT32_C(1) << (n))
/* SSE3, PCLMUL, SSSE3, SSE4.1, SSE4.2, POPCNT, AES. */
#define BASE_ECX (BIT(0)|BIT(1)|BIT(9)|BIT(19)|BIT(20)|BIT(23)|BIT(25))
#define AVX_ECX (BIT(26)|BIT(27)|BIT(28))
#define VAES_ECX (BIT(9)|BIT(10))
#define AVX512_EBX (BIT(16)|BIT(17)|BIT(30)|BIT(31))
/* Clang may imply FMA and F16C for AVX512F. Conservative requirement. */
#define AVX512_EXTRA_ECX (BIT(12)|BIT(29))

ngi541_x86_result_t
ngi541_x86_evaluate(ngi541_x86_profile_t profile,
                    const ngi541_x86_snapshot_t *s)
{
  if (profile < NGI541_X86_AESNI || profile > NGI541_X86_VAES512)
    return NGI541_X86_INVALID_PROFILE;
  if (!s || s->max_basic < 1 || (s->leaf1_ecx & BASE_ECX) != BASE_ECX)
    return NGI541_X86_MISSING_BASE;
  if (profile == NGI541_X86_AESNI)
    return NGI541_X86_OK;
  if ((s->leaf1_ecx & AVX_ECX) != AVX_ECX ||
      (s->xcr0 & UINT64_C(0x6)) != UINT64_C(0x6))
    return NGI541_X86_MISSING_AVX_STATE;
  if (s->max_basic < 7 || !(s->leaf7_ebx & BIT(5)) ||
      (s->leaf7_ecx & VAES_ECX) != VAES_ECX)
    return NGI541_X86_MISSING_VAES;
  if (profile == NGI541_X86_VAES256)
    return NGI541_X86_OK;
  if ((s->leaf7_ebx & AVX512_EBX) != AVX512_EBX ||
      (s->leaf1_ecx & AVX512_EXTRA_ECX) != AVX512_EXTRA_ECX)
    return NGI541_X86_MISSING_AVX512;
  if ((s->xcr0 & UINT64_C(0xe6)) != UINT64_C(0xe6))
    return NGI541_X86_MISSING_ZMM_STATE;
  return NGI541_X86_OK;
}

ngi541_x86_snapshot_t
ngi541_x86_collect(void)
{
  ngi541_x86_snapshot_t s = {0};
  unsigned int a, b, c, d;
  s.max_basic = __get_cpuid_max(0, NULL);
  if (s.max_basic >= 1) {
    __cpuid_count(1, 0, a, b, c, d);
    s.leaf1_ecx = c;
  }
  if (s.max_basic >= 7) {
    __cpuid_count(7, 0, a, b, c, d);
    s.leaf7_ebx = b;
    s.leaf7_ecx = c;
  }
  /* XGETBV is legal only after the OS has enabled XSAVE. */
  if ((s.leaf1_ecx & AVX_ECX) == AVX_ECX) {
    unsigned int lo, hi;
    __asm__ volatile ("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    s.xcr0 = ((uint64_t) hi << 32) | lo;
  }
  return s;
}

const char *
ngi541_x86_result_name(ngi541_x86_result_t result)
{
  switch (result) {
    case NGI541_X86_OK: return "supported";
    case NGI541_X86_INVALID_PROFILE: return "invalid profile";
    case NGI541_X86_MISSING_BASE: return "missing baseline CPU features";
    case NGI541_X86_MISSING_AVX_STATE: return "missing AVX/XSAVE/OSXSAVE or XMM/YMM state";
    case NGI541_X86_MISSING_VAES: return "missing AVX2/VAES/VPCLMULQDQ";
    case NGI541_X86_MISSING_AVX512: return "missing AVX512F/BW/VL/DQ or FMA/F16C";
    case NGI541_X86_MISSING_ZMM_STATE: return "missing AVX-512 OS vector state";
    default: return "unknown result";
  }
}

#ifdef NGI541_QUALIFICATION_PROFILE
int
ngi541_x86_build_supported(void)
{
  const ngi541_x86_snapshot_t s = ngi541_x86_collect();
  return ngi541_x86_evaluate(NGI541_QUALIFICATION_PROFILE, &s)
    == NGI541_X86_OK;
}
#endif
