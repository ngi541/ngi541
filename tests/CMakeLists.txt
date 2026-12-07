add_executable(
    ngi541_core_compile_test
    compile/core_compile.c
)

target_link_libraries(
    ngi541_core_compile_test
    PRIVATE
        NGI541::core
)

add_test(
    NAME core.compile
    COMMAND ngi541_core_compile_test
)

add_executable(
    ngi541_vector_store_partial_test
    support/vector_store_partial.c
)

target_link_libraries(
    ngi541_vector_store_partial_test
    PRIVATE
        NGI541::core
)

add_test(
    NAME support.vector_store_partial
    COMMAND ngi541_vector_store_partial_test
)


if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")

    if(NGI541_X86_ISA STREQUAL "AESNI")
        set(expected_aes_lanes 1)
    elseif(NGI541_X86_ISA STREQUAL "VAES256")
        set(expected_aes_lanes 2)
    elseif(NGI541_X86_ISA STREQUAL "VAES512")
        set(expected_aes_lanes 4)
    endif()

    target_compile_definitions(
        ngi541_core_compile_test
        PRIVATE
            NGI541_EXPECTED_AES_LANES=${expected_aes_lanes}
    )

    add_executable(ngi541_aes_partial_test compile/aes_partial.c)
    target_link_libraries(ngi541_aes_partial_test PRIVATE NGI541::core)
    add_test(NAME core.aes_partial COMMAND ngi541_aes_partial_test)

    add_executable(
        ngi541_vector_zero_test
        support/vector_zero.c
    )

    target_link_libraries(
        ngi541_vector_zero_test
        PRIVATE
            NGI541::core
    )

    add_test(
        NAME support.vector_zero
        COMMAND ngi541_vector_zero_test
    )

endif()

if(NGI541_BUILD_ENGINE)
    add_subdirectory(engine)

    add_subdirectory(robustness)

    add_executable(
        ngi541_public_api_compile_test
        public/api_compile.c
    )

    target_link_libraries(
        ngi541_public_api_compile_test
        PRIVATE
            NGI541::engine
    )

    add_test(
        NAME public.api_compile
        COMMAND ngi541_public_api_compile_test
    )

    add_executable(
        ngi541_engine_not_initialized_test
        public/engine_not_initialized.c
    )

    target_link_libraries(
        ngi541_engine_not_initialized_test
        PRIVATE
            NGI541::engine
    )

    add_test(
        NAME public.engine_not_initialized
        COMMAND ngi541_engine_not_initialized_test
    )

    add_executable(
        ngi541_public_api_validation_test
        public/api_validation.c
    )

    target_link_libraries(
        ngi541_public_api_validation_test
        PRIVATE
            NGI541::engine
    )

    add_test(
        NAME public.api_validation
        COMMAND ngi541_public_api_validation_test
    )

    add_executable(
        ngi541_public_api_runtime_test
        public/api_runtime.c
    )

    target_link_libraries(
        ngi541_public_api_runtime_test
        PRIVATE
            NGI541::engine
    )

    add_test(
        NAME public.api_runtime
        COMMAND ngi541_public_api_runtime_test
    )

    add_executable(
        ngi541_sha256_kat_test
        public/sha256_kat.c
    )

    target_link_libraries(
        ngi541_sha256_kat_test
        PRIVATE
            NGI541::engine
    )

    add_test(
        NAME crypto.sha256_kat
        COMMAND ngi541_sha256_kat_test
    )

    add_executable(
        ngi541_aes_cbc_kat_test
        public/aes_cbc_kat.c
    )

    target_link_libraries(
        ngi541_aes_cbc_kat_test
        PRIVATE
            NGI541::engine
    )

    add_test(
        NAME crypto.aes_cbc_kat
        COMMAND ngi541_aes_cbc_kat_test
    )

    add_executable(
        ngi541_aes_ctr_kat_test
        public/aes_ctr_kat.c
    )

    target_link_libraries(
        ngi541_aes_ctr_kat_test
        PRIVATE
            NGI541::engine
    )

    add_test(
        NAME crypto.aes_ctr_kat
        COMMAND ngi541_aes_ctr_kat_test
    )

    add_executable(
        ngi541_aes_gcm_kat_test
        public/aes_gcm_kat.c
    )

    target_link_libraries(
        ngi541_aes_gcm_kat_test
        PRIVATE
            NGI541::engine
    )

    add_test(
        NAME crypto.aes_gcm_kat
        COMMAND ngi541_aes_gcm_kat_test
    )

    add_executable(
        ngi541_sha224_kat_test
        public/sha224_kat.c
    )

    target_link_libraries(
        ngi541_sha224_kat_test
        PRIVATE
            NGI541::engine
    )

    add_test(
        NAME crypto.sha224_kat
        COMMAND ngi541_sha224_kat_test
    )

    if(NGI541_BUILD_ACVP)
        add_subdirectory(acvp)
    endif()

    add_executable(
        ngi541_prepared_runtime_test
    
        public/prepared_runtime.c
    )
    
    target_link_libraries(
        ngi541_prepared_runtime_test
        PRIVATE
            NGI541::engine
    )
    
    add_test(
        NAME public.prepared_runtime
        COMMAND ngi541_prepared_runtime_test
    )

    find_package(
        Threads
        REQUIRED
    )

    add_executable(
        ngi541_prepared_concurrency_test
    
        public/prepared_concurrency.c
    )
    
    target_link_libraries(
        ngi541_prepared_concurrency_test
        PRIVATE
            NGI541::engine
            Threads::Threads
    )
    
    add_test(
        NAME public.prepared_concurrency
        COMMAND ngi541_prepared_concurrency_test
    )

    add_test(
        NAME public.prepared_concurrency_stack512k
        COMMAND ngi541_prepared_concurrency_test --stack-512k
    )

    add_executable(
        ngi541_prepared_validation_test
    
        public/prepared_validation.c
    )
    
    target_link_libraries(
        ngi541_prepared_validation_test
        PRIVATE
            NGI541::engine
    )
    
    add_test(
        NAME public.prepared_validation
        COMMAND ngi541_prepared_validation_test
    )

endif()

if(NGI541_BUILD_DIFFERENTIAL_TESTS)
    add_subdirectory(differential)
endif()

ngi541_require_qualified_test_host()
