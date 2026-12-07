# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Ivan Ivanets

include(CheckCCompilerFlag)

# ---------------------------------------------------------------------------
# General compiler configuration
# ---------------------------------------------------------------------------

if(CMAKE_C_COMPILER_ID MATCHES "Clang|AppleClang|GNU")

    add_compile_options(
        -fno-strict-aliasing
    )

    if(NGI541_ENABLE_STRICT_WARNINGS)
        add_compile_options(
            -Wall
            -Wextra
            -Wshadow
            -Wpointer-arith
            -Wcast-align
            -Wstrict-prototypes
            -Wmissing-prototypes
            -Wno-unused-function
            -Wno-unused-parameter
        )
    endif()

else()
    message(
        WARNING
        "NGI541 currently targets GCC/Clang-compatible compilers. "
        "Compiler '${CMAKE_C_COMPILER_ID}' is not yet validated."
    )
endif()

# ---------------------------------------------------------------------------
# ISA configuration helpers
# ---------------------------------------------------------------------------

function(ngi541_require_compiler_flag flag result_var)

    check_c_compiler_flag("${flag}" ${result_var})

    if(NOT ${result_var})
        message(
            FATAL_ERROR
            "Compiler '${CMAKE_C_COMPILER_ID}' does not support required "
            "NGI541 compiler flag '${flag}'"
        )
    endif()

endfunction()



# Explicit x86 ISA build profile.
# Each profile targets a specific minimum CPU capability set.
set(
    NGI541_X86_ISA
    "AESNI"
    CACHE STRING
    "NGI541 x86 ISA profile: AESNI, VAES256, VAES512"
)

set_property(
    CACHE NGI541_X86_ISA
    PROPERTY STRINGS AESNI VAES256 VAES512
)

set(_ngi541_valid_x86_isa AESNI VAES256 VAES512)

if(NOT NGI541_X86_ISA IN_LIST _ngi541_valid_x86_isa)
    message(
        FATAL_ERROR
        "Unsupported NGI541_X86_ISA=${NGI541_X86_ISA}"
    )
endif()


function(ngi541_configure_crypto_isa target)

    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")

        set(
            isa_flags
            -march=x86-64
            -msse4.2
            -maes
            -mpclmul
        )

        if(NGI541_X86_ISA STREQUAL "AESNI")

            list(APPEND isa_flags
                -mno-avx
                -mno-vaes
                -mno-vpclmulqdq
                -mno-avx512f
            )

        elseif(NGI541_X86_ISA STREQUAL "VAES256")

            list(APPEND isa_flags
                -mavx2
                -mvaes
                -mvpclmulqdq
                -mno-avx512f
            )

        elseif(NGI541_X86_ISA STREQUAL "VAES512")

            list(APPEND isa_flags
                -mavx2
                -mavx512f
                -mavx512bw
                -mavx512vl
                -mavx512dq
                -mvaes
                -mvpclmulqdq
                -mno-avx512bitalg
            )

        endif()

        foreach(flag IN LISTS isa_flags)

            string(MAKE_C_IDENTIFIER "${flag}" flag_id)

            ngi541_require_compiler_flag(
                "${flag}"
                "NGI541_COMPILER_HAS_${flag_id}"
            )

        endforeach()

        target_compile_options(
            ${target}
            INTERFACE
                ${isa_flags}
        )

        # The support layer must use the same ISA configuration
        # as the cryptographic core and engine.
        target_compile_options(
            ngi541_support
            PRIVATE
                ${isa_flags}
        )

        message(STATUS
            "NGI541 x86 ISA profile: ${NGI541_X86_ISA}"
        )

        message(STATUS
            "NGI541 x86 ISA flags: ${isa_flags}"
        )

    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")

        if(NOT NGI541_X86_ISA STREQUAL "AESNI")
            message(FATAL_ERROR
                "Extended x86 ISA profiles require x86-64"
            )
        endif()

        message(STATUS
            "NGI541 ARM64 crypto configuration will use the ARM crypto path"
        )

    else()

        message(
            FATAL_ERROR
            "Unsupported NGI541 architecture: ${CMAKE_SYSTEM_PROCESSOR}"
        )

    endif()

endfunction()
