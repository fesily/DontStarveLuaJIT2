# Gate: no path may be narrowed through the ANSI code page outside util/PathText.
# A name the code page cannot map makes path::string() throw error 1113, which
# used to abort inject before core.vm loaded (0xE06D7363). See
# tools/check_path_narrowing.py for the sanctioned conversions.
ds_add_test(offline_tooling path_narrowing
    COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_SOURCE_DIR}/tools/check_path_narrowing.py --quiet
)
set_tests_properties(path_narrowing PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

ds_add_standalone_lua_test(offline_tooling plugin_option_bake_check lua
    tools/bake_plugin_options.lua --script-arg=--check)

ds_add_test(offline_tooling plugin_trunk_surface
    COMMAND ${PYTHON_EXECUTABLE_NAME}
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin/check_trunk_surface.py
        ${CMAKE_SOURCE_DIR})
set_tests_properties(plugin_trunk_surface PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

# tools/deploy_mod.py: target resolution, packaged-tree twins, skip rules.
ds_add_test(offline_tooling plugin_deploy_mod
    COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_deploy_mod.py)
set_tests_properties(plugin_deploy_mod PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

# --- Game test harness ---
# harness_unit: helper unit tests, no game needed.
ds_add_test(offline_tooling harness_unit
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}
        KLEI_ROOT=${CMAKE_CURRENT_BINARY_DIR}/klei-isolated
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/harness/test_harness_unit.py)
set_tests_properties(harness_unit PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS harness)

# plugin_server isolation guards: offline refusal/positive gate counterexamples.
ds_add_test(offline_tooling plugin_server_isolation_guards
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/plugin_server/test_isolation_guards.py)
set_tests_properties(plugin_server_isolation_guards PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS harness)

ds_add_test(offline_tooling game_performance_unit
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/performance/test_performance.py)
set_tests_properties(game_performance_unit PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} LABELS "harness;performance")
