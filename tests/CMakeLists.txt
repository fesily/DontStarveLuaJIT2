# Keep registrations in this directory scope so executable paths, test fixtures,
# and resource locks stay shared across the suites.
if(MSVC)
    # Fixtures use distinct function addresses as identity (e.g. CfunctionHook);
    # identical bodies must not fold into one address.
    add_link_options("/OPT:NOICF")
endif()

function(ds_add_test group name)
    add_test(NAME "${name}" ${ARGN})
    set_property(TEST "${name}" PROPERTY DS_TEST_GROUP "${group}")
endfunction()

function(ds_add_standalone_lua_test group name interpreter script)
    ds_add_test(${group} ${name}
        COMMAND ${PYTHON_EXECUTABLE_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/run_lua.py"
            --standalone $<TARGET_FILE:${interpreter}> ${ARGN}
            "${CMAKE_SOURCE_DIR}/${script}")
    set_tests_properties(${name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        LABELS lua_executor
        TIMEOUT 90)
endfunction()

include(suites/standalone/Doctest.cmake)
include(suites/standalone/Native.cmake)
include(suites/standalone/Plugins.cmake)
include(suites/standalone/Vm.cmake)
include(suites/standalone/Tooling.cmake)
include(suites/standalone/Relocation.cmake)
include(suites/standalone/DoctestLinks.cmake)
include(suites/standalone/NativeSdk.cmake)
include(suites/standalone/PhysicsJolt.cmake)

include(suites/game/Signatures.cmake)
include(suites/game/Runtime.cmake)
include(suites/game/Scheduling.cmake)

get_property(_ds_tests DIRECTORY PROPERTY TESTS)
foreach(_ds_test IN LISTS _ds_tests)
    get_property(_ds_group TEST "${_ds_test}" PROPERTY DS_TEST_GROUP)
    if(_ds_group MATCHES "^offline_")
        set(_ds_suite offline)
    elseif(_ds_group MATCHES "^game_")
        set(_ds_suite game_required)
    else()
        message(FATAL_ERROR "Test '${_ds_test}' needs an offline_* or game_* group")
    endif()
    set_property(TEST "${_ds_test}" APPEND PROPERTY LABELS "${_ds_suite};${_ds_group}")
endforeach()
