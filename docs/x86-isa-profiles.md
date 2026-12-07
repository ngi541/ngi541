# x86-64 ISA profiles

NGI541 offers explicit **build-time** ISA selection with
`-DNGI541_X86_ISA=AESNI|VAES256|VAES512`. AESNI is the default.
These are whole-build profiles, not runtime multiversioning or automatic
fallback between ISA variants. Build and distribute each profile separately.

| Profile | Minimum feature set (in addition to x86-64) |
| --- | --- |
| AESNI | SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, AES, PCLMULQDQ |
| VAES256 | AESNI requirements, AVX, XSAVE/OSXSAVE, AVX2, VAES, VPCLMULQDQ, XMM/YMM OS state |
| VAES512 | VAES256 requirements, AVX512F/DQ/BW/VL, FMA, F16C, AVX-512 OS state |

Run the standalone `ngi541-isa-check` from the matching build or full
installation **before** launching or loading a consumer of that build.
Exit status 0 means the configured profile passed the CPU/OS capability check;
1 means unsupported; 2 indicates invalid usage/profile. Do not run an
unsupported profile. Internal provider probes are additional checks, not a
promise that arbitrary loading/execution of an ISA-targeted binary is safe.
Use a separate installation prefix for each profile.

```sh
cmake -S . -B build-vaes512 -DCMAKE_BUILD_TYPE=Release \
  -DNGI541_X86_ISA=VAES512 -DNGI541_BUILD_ENGINE=ON \
  -DNGI541_BUILD_TESTS=ON -DNGI541_BUILD_DIFFERENTIAL_TESTS=ON
cmake --build build-vaes512 --parallel
build-vaes512/ngi541-isa-check && \
  ctest --test-dir build-vaes512 --output-on-failure
```

Prepared keys are immutable after creation, with caller-owned operation
buffers and private execution state. No dynamic allocation or key expansion
is performed by prepared execution. The caller must keep a key alive during
all concurrent calls. The 512 KiB pthread regression exercises a specific
stack budget and is not a universal minimum stack-size guarantee.

Optimization is controlled by the build configuration; record effective
compiler flags and compiler version for performance comparisons. Release
and Debug builds have distinct code-generation characteristics. The local
sanitizer campaign uses `-O1 -g`; this is not a claim that all toolchains
produce identical stack frames. Native runtime qualification must be reported
separately from compilation, synthetic feature checks and negative host gates.
Unsupported CI runners provide compile/link and negative-gate evidence only.

Before a release or performance campaign, qualify the selected ISA on the
actual target host and retain correctness, compiler diagnostics and provenance
logs. Offline ACVP vector testing is not a formal validation certificate.
