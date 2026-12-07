add_executable(
    ngi541_engine_smoke

    engine_smoke.c

    $<TARGET_OBJECTS:ngi541_engine_objects>
)

target_include_directories(
    ngi541_engine_smoke
    PRIVATE
        ${PROJECT_SOURCE_DIR}/src
)

target_link_libraries(
    ngi541_engine_smoke
    PRIVATE
        NGI541::core
)

add_test(
    NAME engine.smoke
    COMMAND ngi541_engine_smoke
)

add_executable(
    ngi541_engine_dlopen_smoke

    engine_dlopen_smoke.c
)

target_link_libraries(
    ngi541_engine_dlopen_smoke
    PRIVATE
        ${CMAKE_DL_LIBS}
)

add_dependencies(
    ngi541_engine_dlopen_smoke
    ngi541_engine_shared
)

add_test(
    NAME engine.dlopen
    COMMAND
        ngi541_engine_dlopen_smoke
        $<TARGET_FILE:ngi541_engine_shared>
)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    add_executable(ngi541_isa_layout_test isa_layout.c)
    target_link_libraries(ngi541_isa_layout_test PRIVATE NGI541::core)
    add_test(NAME engine.isa_layout COMMAND ngi541_isa_layout_test)
endif()

ngi541_require_qualified_test_host()
