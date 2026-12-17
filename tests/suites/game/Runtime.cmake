# Root CMake can disable the configured game path on hosted CI. An empty
# path lets the Python harness use its normal installation discovery.
set(DS_TEST_GAME_DIR "")
if(GAME_DIR)
    set(DS_TEST_GAME_DIR "${GAME_DIR}")
endif()

# 32-bit builds must drive the 32-bit game binaries (bin/), not the x64
# binaries that SteamCMD also installs in the same directory (bin64/).
set(DS_TEST_BIN32 "")
if(CMAKE_SIZEOF_VOID_P EQUAL 4)
    set(DS_TEST_BIN32 "1")
endif()
set(DS_TEST_INJECTOR "")
set(DS_TEST_PLUGIN_DIR "")
if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(DS_TEST_INJECTOR "${CMAKE_BINARY_DIR}/src/DontStarveInjector/libInjector.so")
    set(DS_TEST_PLUGIN_DIR "${CMAKE_BINARY_DIR}/src/DontStarveInjector/plugins")
endif()

function(ds_add_game_runtime_test group name timeout script)
    ds_add_test(${group} ${name}
        COMMAND ${PYTHON_EXECUTABLE_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/${script}" ${ARGN})
    # Run Python directly so CTest can see its skip exit code.
    set_tests_properties(${name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
        ENVIRONMENT "REPO_ROOT=${CMAKE_SOURCE_DIR};PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR};GAME_DIR=${DS_TEST_GAME_DIR};DST_GAME_DIR=${DS_TEST_GAME_DIR};DS_CTEST_REPORT_SKIP=1;DS_TEST_BIN32=${DS_TEST_BIN32};DS_TEST_INJECTOR=${DS_TEST_INJECTOR};DS_TEST_PLUGIN_DIR=${DS_TEST_PLUGIN_DIR}"
        SKIP_RETURN_CODE 77
        TIMEOUT ${timeout}
        LABELS game
        RESOURCE_LOCK dst_game_server)
endfunction()

function(ds_add_game_lua_test name vm script)
    ds_add_game_runtime_test(game_lua ${name} 120 run_lua.py
        --game ${vm} --injector $<TARGET_FILE:Injector>
        "${CMAKE_CURRENT_SOURCE_DIR}/${script}")
    set_property(TEST ${name} APPEND PROPERTY ENVIRONMENT "DS_TEST_LUA_VM=${vm};DS_TEST_LUA_ENV=game")
    set_property(TEST ${name} APPEND PROPERTY LABELS lua_executor)
endfunction()

# The injector reads -e through CommandLineToArgvW or /proc/self/cmdline.
if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
    ds_add_game_lua_test(game_lua_executor_puc51 puc51 harness/lua_smoke.lua)
    if(NOT DS_PUC_ONLY)
        ds_add_game_lua_test(game_lua_executor_luajit luajit harness/lua_smoke.lua)
    endif()
endif()

ds_add_game_runtime_test(game_server plugin_dedicated_sim_pause 600
    plugin_server/run_dedicated_sim_pause.py)

ds_add_game_runtime_test(game_client plugin_client_inject_smoke 900
    plugin_client/run_client_inject_smoke.py)
ds_add_game_runtime_test(game_client plugin_client_host_smoke 900
    plugin_client/run_client_inject_smoke.py --mode host)

ds_add_game_runtime_test(game_server game_mod_throw_abort 180 game_mods/test_throw_abort.py)

# Validate PUC bytecode in modmain, worldgen and across saves.
ds_add_game_runtime_test(game_server game_puc_string_dump 1800
    game_mods/test_puc_dump.py
    --injector $<TARGET_FILE:Injector> --core-vm $<TARGET_FILE:plugin_core_vm>)
if(DS_PUC_ONLY)
    set_tests_properties(game_puc_string_dump PROPERTIES DISABLED TRUE)
endif()

# The mod loads with native injection disabled and must fail cleanly.
ds_add_game_runtime_test(game_server game_disable_flag_boot 600
    game_mods/test_disable_flag_boot.py)
set_property(TEST game_mod_throw_abort game_puc_string_dump game_disable_flag_boot
    APPEND PROPERTY LABELS harness)

if(DS_PUC_ONLY)
    set(_ds_service_expected_vm game)
else()
    set(_ds_service_expected_vm luajit)
endif()
add_library(ds_lua_bridge_fixture MODULE plugin_module_fixtures/lua_bridge.cpp)
target_include_directories(ds_lua_bridge_fixture PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${CMAKE_SOURCE_DIR}/src/SignatureProvider
    ${CMAKE_SOURCE_DIR}/src/FunctionRelocation
    ${FRIDA_GUM_INCLUDE_DIR})
set_target_properties(ds_lua_bridge_fixture PROPERTIES
    PREFIX "" OUTPUT_NAME "plugin_lua_bridge"
    LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:test_dynamic_plugin_loader>/loader_fixtures"
    RUNTIME_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:test_dynamic_plugin_loader>/loader_fixtures")
ds_add_game_runtime_test(game_server game_plugin_services 150 game_mods/test_plugin_services.py
    $<TARGET_FILE:Injector> $<TARGET_FILE:plugin_core_vm> ${_ds_service_expected_vm}
    $<TARGET_FILE:ds_lua_bridge_fixture>)
set_property(TEST game_plugin_services APPEND PROPERTY LABELS plugin)
ds_add_game_runtime_test(game_client game_external_native_client 120 game_mods/test_external_native_client.py
    $<TARGET_FILE:Injector> $<TARGET_FILE:plugin_core_vm> ${_ds_service_expected_vm}
    $<TARGET_FILE:ds_lua_bridge_fixture>)
set_property(TEST game_external_native_client APPEND PROPERTY LABELS plugin)
if(NOT DS_PUC_ONLY)
    ds_add_game_runtime_test(game_server game_plugin_services_puc 150 game_mods/test_plugin_services.py
        $<TARGET_FILE:Injector> $<TARGET_FILE:plugin_core_vm> game
        $<TARGET_FILE:ds_lua_bridge_fixture>)
    set_property(TEST game_plugin_services_puc APPEND PROPERTY LABELS plugin)
    ds_add_game_runtime_test(game_client game_external_native_client_puc 120 game_mods/test_external_native_client.py
        $<TARGET_FILE:Injector> $<TARGET_FILE:plugin_core_vm> game
        $<TARGET_FILE:ds_lua_bridge_fixture>)
    set_property(TEST game_external_native_client_puc APPEND PROPERTY LABELS plugin)
endif()

option(DS_TEST_GAME_PERFORMANCE "Run worldgen and startup performance profiles." OFF)
if(DS_TEST_GAME_PERFORMANCE)
    foreach(_ds_perf_profile IN ITEMS worldgen startup)
        ds_add_game_runtime_test(game_performance game_performance_${_ds_perf_profile} 1800
            performance/run.py --profile ${_ds_perf_profile} --warmup 0 --repeat 1)
        set_property(TEST game_performance_${_ds_perf_profile} APPEND PROPERTY LABELS performance)
    endforeach()
endif()
