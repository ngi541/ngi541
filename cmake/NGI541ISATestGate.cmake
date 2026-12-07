# SPDX-License-Identifier: Apache-2.0
function(ngi541_require_qualified_test_host)
    if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
        return()
    endif()
    get_property(_registered DIRECTORY PROPERTY TESTS)
    foreach(_test IN LISTS _registered)
        set_property(TEST "${_test}" APPEND PROPERTY
            FIXTURES_REQUIRED ngi541_host_isa)
    endforeach()
endfunction()
