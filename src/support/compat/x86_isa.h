/* SPDX-License-Identifier: Apache-2.0 */
#ifndef NGI541_X86_ISA_QUALIFICATION_H
#define NGI541_X86_ISA_QUALIFICATION_H
#include <stdint.h>

typedef enum {
  NGI541_X86_AESNI = 1,
  NGI541_X86_VAES256 = 2,
  NGI541_X86_VAES512 = 3
} ngi541_x86_profile_t;

typedef struct {
  uint32_t max_basic;
  uint32_t leaf1_ecx;
  uint32_t leaf7_ebx;
  uint32_t leaf7_ecx;
  uint64_t xcr0;
} ngi541_x86_snapshot_t;

typedef enum {
  NGI541_X86_OK = 0,
  NGI541_X86_INVALID_PROFILE,
  NGI541_X86_MISSING_BASE,
  NGI541_X86_MISSING_AVX_STATE,
  NGI541_X86_MISSING_VAES,
  NGI541_X86_MISSING_AVX512,
  NGI541_X86_MISSING_ZMM_STATE
} ngi541_x86_result_t;

/* Internal API: evaluate supplied evidence without executing instructions. */
ngi541_x86_result_t ngi541_x86_evaluate(
    ngi541_x86_profile_t profile, const ngi541_x86_snapshot_t *s);
/* Must be compiled for baseline x86-64, not the target crypto ISA. */
ngi541_x86_snapshot_t ngi541_x86_collect(void);
const char *ngi541_x86_result_name(ngi541_x86_result_t result);
/* Internal control-plane check; does not make a target-ISA library safe
 * to load before external host qualification. */
int ngi541_x86_build_supported(void);
#endif
