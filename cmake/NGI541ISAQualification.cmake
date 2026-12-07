# SPDX-License-Identifier: Apache-2.0
# Standalone, baseline-only host qualification. Never link NGI541::core.
if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    return()
endif()

if(NGI541_X86_ISA STREQUAL "AESNI")
    set(_ngi541_qualification_profile 1)
elseif(NGI541_X86_ISA STREQUAL "VAES256")
    set(_ngi541_qualification_profile 2)
elseif(NGI541_X86_ISA STREQUAL "VAES512")
    set(_ngi541_qualification_profile 3)
else()
    message(FATAL_ERROR "Unknown x86 qualification profile")
endif()

function(ngi541_configure_qualification_target target)
    target_include_directories(${target} PRIVATE
        "${PROJECT_SOURCE_DIR}/src/support/compat")
    target_compile_options(${target} PRIVATE
        -march=x86-64 -mno-avx -mno-vaes -mno-vpclmulqdq
        -mno-avx512f -mno-sse3 -mno-ssse3 -mno-sse4.1 -mno-sse4.2
        -mno-popcnt -mno-aes -mno-pclmul -mno-bmi -mno-bmi2
        -mno-fma -mno-f16c -fno-lto)
    target_link_options(${target} PRIVATE -fno-lto)
    set_target_properties(${target} PROPERTIES
        INTERPROCEDURAL_OPTIMIZATION FALSE
        INTERPROCEDURAL_OPTIMIZATION_RELEASE FALSE
        INTERPROCEDURAL_OPTIMIZATION_RELWITHDEBINFO FALSE
        INTERPROCEDURAL_OPTIMIZATION_DEBUG FALSE
        INTERPROCEDURAL_OPTIMIZATION_MINSIZEREL FALSE)
endfunction()

add_executable(ngi541_isa_check
    "${PROJECT_SOURCE_DIR}/src/support/compat/x86_isa.c"
    "${PROJECT_SOURCE_DIR}/tools/ngi541_isa_check.c")
ngi541_configure_qualification_target(ngi541_isa_check)
target_compile_definitions(ngi541_isa_check PRIVATE
    NGI541_QUALIFICATION_PROFILE=${_ngi541_qualification_profile})
set_target_properties(ngi541_isa_check PROPERTIES OUTPUT_NAME ngi541-isa-check)
install(TARGETS ngi541_isa_check RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")

if(NGI541_BUILD_TESTS)
    add_executable(ngi541_x86_isa_test
        "${PROJECT_SOURCE_DIR}/src/support/compat/x86_isa.c"
        "${PROJECT_SOURCE_DIR}/tests/support/x86_isa_test.c")
    ngi541_configure_qualification_target(ngi541_x86_isa_test)
    add_test(NAME support.x86_isa_qualification COMMAND ngi541_x86_isa_test)
endif()

# The evaluator is a baseline object, not an ISA-targeted object.
# Include the object in both engine variants without an exported link dependency.
if(TARGET ngi541_engine AND TARGET ngi541_engine_shared)
    add_library(ngi541_x86_qualification_object OBJECT
        "${PROJECT_SOURCE_DIR}/src/support/compat/x86_isa.c")
    ngi541_configure_qualification_target(ngi541_x86_qualification_object)
    target_compile_definitions(ngi541_x86_qualification_object PRIVATE
        NGI541_QUALIFICATION_PROFILE=${_ngi541_qualification_profile})
    set_target_properties(ngi541_x86_qualification_object PROPERTIES
        POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)
    # All engine consumers, including tests that use raw engine
    # objects, obtain qualification through NGI541::core.
    # The qualification object retains its baseline-only flags.
    target_sources(ngi541_support PRIVATE
        $<TARGET_OBJECTS:ngi541_x86_qualification_object>)
endif()

# The online ACVP CI job builds only its probe target. CTest automatically
# schedules the host fixture, but does not build its executable.
if(NGI541_BUILD_TESTS AND TARGET ngi541_acvp_online_probe)
    add_dependencies(ngi541_acvp_online_probe ngi541_isa_check)
endif()

if(NGI541_BUILD_TESTS)
    add_test(NAME host.x86_isa_qualification COMMAND ngi541_isa_check)
    set_tests_properties(host.x86_isa_qualification PROPERTIES
        FIXTURES_SETUP ngi541_host_isa
        LABELS "isa-qualification")
endif()
