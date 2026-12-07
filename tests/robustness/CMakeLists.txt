if(UNIX)
    add_executable(ngi541_prepared_geometry_test prepared_geometry.c)
    target_link_libraries(ngi541_prepared_geometry_test PRIVATE NGI541::engine)
    add_test(NAME robustness.prepared_geometry COMMAND ngi541_prepared_geometry_test)
endif()

add_executable(
    ngi541_buffer_geometry_test
    buffer_geometry.c
)

target_link_libraries(
    ngi541_buffer_geometry_test
    PRIVATE
        NGI541::engine
)

add_test(
    NAME robustness.buffer_geometry
    COMMAND ngi541_buffer_geometry_test
)

ngi541_require_qualified_test_host()
