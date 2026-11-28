if (WIN32)
    add_library(lua51_sync_strfmt_pushfstring_module MODULE
        lua51_sync/strfmt_pushfstring_module.c)
    add_custom_target(lua51_sync_artifacts
        DEPENDS lua ${LUAJIT_EXECUTABLE_TARGET} lua51_sync_strfmt_pushfstring_module)
    set_target_properties(lua51_sync_strfmt_pushfstring_module PROPERTIES
        PREFIX ""
        OUTPUT_NAME "strfmt_pushfstring_module")
    foreach (cfg Debug Release RelWithDebInfo MinSizeRel)
        string(TOUPPER "${cfg}" cfg_upper)
        set_target_properties(lua51_sync_strfmt_pushfstring_module PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY_${cfg_upper} "${CMAKE_CURRENT_BINARY_DIR}/lua51_sync/${cfg}"
            LIBRARY_OUTPUT_DIRECTORY_${cfg_upper} "${CMAKE_CURRENT_BINARY_DIR}/lua51_sync/${cfg}")
    endforeach ()

    add_test(
        NAME lua51_sync
        COMMAND ${CMAKE_COMMAND} -E env
            LUA51_SYNC_BUILD_DIR=${CMAKE_BINARY_DIR}
            LUA51_SYNC_CONFIG=$<CONFIG>
            ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/lua51_sync/run.py
    )
    set_tests_properties(lua51_sync PROPERTIES
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endif ()

# tests/ is on the include path so shared test headers are spelled from the test
# root ("support/fr_context_env.hpp"). Directory scope: every target below.
include_directories(${CMAKE_CURRENT_SOURCE_DIR})

# doctest runner shared by every migrated C++ test executable: one test source
# per executable, TEST_CASEs inside. Test targets link ds_test_doctest (which
# exports doctest::doctest); the two protocol executables keep their own main and
# link doctest::doctest only. See tests/support/doctest_main.cpp.
find_package(doctest CONFIG REQUIRED)
add_library(ds_test_doctest STATIC
    ${CMAKE_CURRENT_SOURCE_DIR}/support/doctest_main.cpp)
target_link_libraries(ds_test_doctest PUBLIC doctest::doctest)
target_compile_features(ds_test_doctest PRIVATE cxx_std_17)

# External pack core TUs. Production compiles these only into Injector; the
# tests compile the same files so admission/profile behaviour cannot drift.
find_package(ZLIB REQUIRED)
find_path(SOL2_INCLUDE_DIRS "sol/abort.hpp")
set(EXTERNAL_PACK_CORE_SOURCES
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModinfo.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPackages.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPackFs.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPluginAdmission.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPluginDiscovery.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalOwnerConfig.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/CascadeEngine.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/sources/SaveParse.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/EnabledDstMods.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPath.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/path/ConfigPaths.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/path/OwnerDirs.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/InjectorHostConfig.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/game_info.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/util/PersistentString.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/util/GamePaths.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/util/platform.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/sdk/steam/Workshop.cpp)
set(EXTERNAL_PACK_CORE_LIBS liblua_static ZLIB::ZLIB spdlog::spdlog Frida::Gum ${CMAKE_DL_LIBS})

# Gate: no path may be narrowed through the ANSI code page outside util/PathText.
# A name the code page cannot map makes path::string() throw error 1113, which
# used to abort inject before core.vm loaded (0xE06D7363). See
# tools/check_path_narrowing.py for the sanctioned conversions.
add_test(
    NAME path_narrowing
    COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_SOURCE_DIR}/tools/check_path_narrowing.py --quiet
)
set_tests_properties(path_narrowing PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_test(
    NAME fork_save_lua
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        FORK_SAVE_CONFIG=$<CONFIG>
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/fork_save/run.py
)
set_tests_properties(fork_save_lua PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

# Root CMakeLists sets GAME_DIR OFF on GITHUB_ACTIONS (after REAL_PATH), so the
# test env value is resolved here once and forwarded to game ctests as both
# GAME_DIR and DST_GAME_DIR ("" means unset for the harness).
if(GAME_DIR)
    set(DS_TEST_GAME_DIR "${GAME_DIR}")
else()
    set(DS_TEST_GAME_DIR "")
endif()

# libzip is a shared vcpkg DLL whose bzip2/zlib runtime deps are not CMake
# targets here. Copy the trio next to the test executable: otherwise the loader
# searches PATH, where a JDK's bin/zip.dll (a JNI library importing jvm.dll)
# can satisfy the zip.dll import and fail with 0xc0000135/0xc0000139.
if(WIN32)
    function(ds_copy_libzip_runtime target)
        add_custom_command(TARGET ${target} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:libzip::zip>" "$<TARGET_FILE_DIR:${target}>"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE_DIR:libzip::zip>/$<IF:$<CONFIG:Debug>,bz2d.dll,bz2.dll>"
                "$<TARGET_FILE_DIR:${target}>"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE_DIR:libzip::zip>/$<IF:$<CONFIG:Debug>,zlibd1.dll,zlib1.dll>"
                "$<TARGET_FILE_DIR:${target}>"
            VERBATIM)
    endfunction()
endif()

add_executable(test_buffer_name_pool
    ${CMAKE_CURRENT_SOURCE_DIR}/test_buffer_name_pool.cpp)
target_include_directories(test_buffer_name_pool PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_vbpool)
target_compile_features(test_buffer_name_pool PRIVATE cxx_std_17)
add_test(NAME BufferNamePool COMMAND test_buffer_name_pool)

if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64|X86_64)$")
    add_executable(test_fast_hook
        test_fast_hook.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/FastHook.cpp)
    target_include_directories(test_fast_hook PRIVATE ${DONTSTARVEINJECTOR_ROOT} ${FRIDA_GUM_INCLUDE_DIR})
    target_compile_features(test_fast_hook PRIVATE cxx_std_23)
    target_link_libraries(test_fast_hook PRIVATE Frida::Gum)
    if(WIN32)
        add_custom_command(TARGET test_fast_hook POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${FRIDA_GUM_RUNTIME}" "$<TARGET_FILE_DIR:test_fast_hook>"
            VERBATIM)
    endif()
    add_test(NAME fast_hook COMMAND test_fast_hook)
endif()

# AllocShim wrapper semantics: ownership dispatch, provider fallbacks, zero-size
# rules. Links the real static mimalloc, so the harbour of every assertion is the
# same allocator the injector installs.
find_package(mimalloc CONFIG REQUIRED)
get_target_property(_ds_mimalloc_type mimalloc-static TYPE)
if (NOT _ds_mimalloc_type STREQUAL "STATIC_LIBRARY")
    message(FATAL_ERROR "test_alloc_shim needs a STATIC mimalloc-static, got '${_ds_mimalloc_type}'")
endif()
add_executable(test_alloc_shim
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_alloc_shim.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/AllocShim.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_win.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_elf.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_macho.cpp)
target_include_directories(test_alloc_shim PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_alloc_shim PRIVATE cxx_std_23)
target_link_libraries(test_alloc_shim PRIVATE mimalloc-static)
# The backends are the injector's real hook implementations; Windows needs gum and
# its runtime next to the executable, POSIX needs nothing beyond libc.
if (WIN32)
    target_sources(test_alloc_shim PRIVATE ${DONTSTARVEINJECTOR_UTIL_DIR}/FastHook.cpp)
    target_include_directories(test_alloc_shim PRIVATE ${DONTSTARVEINJECTOR_ROOT} ${FRIDA_GUM_INCLUDE_DIR})
    target_link_libraries(test_alloc_shim PRIVATE Frida::Gum)
    add_custom_command(TARGET test_alloc_shim POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${FRIDA_GUM_RUNTIME}" "$<TARGET_FILE_DIR:test_alloc_shim>"
        VERBATIM)
endif()
add_test(NAME alloc_shim COMMAND test_alloc_shim)

# Separate executable: installing the real backend rewires this process's CRT, so it
# must not share a process with the hook-free wrapper tests.
if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64|X86_64)$")
    add_executable(test_alloc_shim_install
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_alloc_shim_install.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/AllocShim.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_win.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_elf.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_macho.cpp)
    target_include_directories(test_alloc_shim_install PRIVATE
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
    target_compile_features(test_alloc_shim_install PRIVATE cxx_std_23)
    target_link_libraries(test_alloc_shim_install PRIVATE mimalloc-static)
    if (WIN32)
        target_sources(test_alloc_shim_install PRIVATE ${DONTSTARVEINJECTOR_UTIL_DIR}/FastHook.cpp)
        target_include_directories(test_alloc_shim_install PRIVATE
            ${DONTSTARVEINJECTOR_ROOT} ${FRIDA_GUM_INCLUDE_DIR})
        target_link_libraries(test_alloc_shim_install PRIVATE Frida::Gum)
        add_custom_command(TARGET test_alloc_shim_install POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${FRIDA_GUM_RUNTIME}" "$<TARGET_FILE_DIR:test_alloc_shim_install>"
            VERBATIM)
    endif()
    add_test(NAME alloc_shim_install COMMAND test_alloc_shim_install)
endif()

# Injector file hijack: the production relocation/afterload policy driven through a real C
# entry hook on the VM's stock `require` (dlopen'd, never linked). The policy TU is compiled
# in directly; the installer (InjectorFileHijackInstall.cpp) stays game-side.
if(TARGET luajit-5.1 AND TARGET ds_test_doctest)
    add_executable(test_injector_file_hijack_host
        plugin/injector_file_hijack_host.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/game/CfunctionHook.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/game/PrivateLuaRegistry.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/game/InjectorFileHijack.cpp)
    target_include_directories(test_injector_file_hijack_host PRIVATE
        ${DONTSTARVEINJECTOR_ROOT}
        ${FRIDA_GUM_INCLUDE_DIR}
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/signature_load
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/util
        ${CMAKE_SOURCE_DIR}/src/FunctionRelocation
        ${PROJECT_SOURCE_DIR}/3rd/luajit/src
        ${CMAKE_BINARY_DIR}/3rd/luajit/variants/default
        ${CMAKE_SOURCE_DIR}/3rd)
    target_compile_features(test_injector_file_hijack_host PRIVATE cxx_std_23)
    target_link_libraries(test_injector_file_hijack_host PRIVATE ds_test_doctest spdlog::spdlog fast_assert fast_assert_owner Frida::Gum ${CMAKE_DL_LIBS})
    add_test(NAME plugin_injector_file_hijack
        COMMAND ${CMAKE_COMMAND} -E env
            DS_HIJACK_VM=$<TARGET_FILE:luajit-5.1>
            DS_HIJACK_IS_LUAJIT=1
            DS_HIJACK_FRAMEWORK=${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/injector/GameLuaInjectFramework.lua
            $<TARGET_FILE:test_injector_file_hijack_host>)
    set_tests_properties(plugin_injector_file_hijack PROPERTIES
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        LABELS "plugin")
    add_dependencies(test_injector_file_hijack_host luajit-5.1)
    # Same production TUs against the engine's classic VM: no jit helper, so the key is the
    # static one from PrivateLuaRegistry.cpp. A separate registration keeps both paths covered.
    add_test(NAME plugin_injector_file_hijack_puc51
        COMMAND ${CMAKE_COMMAND} -E env
            DS_HIJACK_VM=$<TARGET_FILE:liblua>
            DS_HIJACK_IS_LUAJIT=0
            DS_HIJACK_FRAMEWORK=${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/injector/GameLuaInjectFramework.lua
            $<TARGET_FILE:test_injector_file_hijack_host>)
    set_tests_properties(plugin_injector_file_hijack_puc51 PROPERTIES
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        LABELS "plugin")
    add_dependencies(test_injector_file_hijack_host liblua)
endif()

# Targets that compile the external-pack core list include ConfigSchema.cpp, which
# includes the generated src/modinfo.hpp (create_modinfo_hpp).
foreach(_ext_tgt test_external_plugin_discovery test_external_discover_gate
                  test_external_pack_lua_io test_dynamic_plugin_loader)
    if (TARGET ${_ext_tgt})
        add_dependencies(${_ext_tgt} create_modinfo_hpp)
    endif()
endforeach()

# --- PluginHost pure-logic unit tests (M0) ---
set(PLUGIN_HOST_SOURCES
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginHost.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginOptionRules.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginServices.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/GameInjectorLuaRegistry.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp
)

# ConfigSchema.cpp includes generated src/modinfo.hpp (create_modinfo_hpp).
# Any target that compiles ConfigSchema.cpp must depend on that custom target.
set(DS_CONFIG_SCHEMA_TARGETS
    test_plugin_host_graph
    test_config_schema
    test_config_source_whitelist
    test_config_resolve
    test_config_view_build
    test_dynamic_plugin_loader
    test_plugin_services
    test_signature_provider_registration
)
# Targets added later that also use PLUGIN_HOST_SOURCES / ConfigSchema should
# call: add_dependencies(<tgt> create_modinfo_hpp)


add_executable(test_plugin_host_graph
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_host_graph.cpp
    ${PLUGIN_HOST_SOURCES})
target_include_directories(test_plugin_host_graph PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_host_graph PRIVATE cxx_std_23)
target_compile_definitions(test_plugin_host_graph PRIVATE DS_PLUGIN_HOST_STATIC)
add_test(NAME plugin_host_graph COMMAND test_plugin_host_graph)

add_executable(test_plugin_option_rules
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_option_rules.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginOptionRules.cpp)
target_include_directories(test_plugin_option_rules PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_option_rules PRIVATE cxx_std_23)
add_test(NAME plugin_option_rules COMMAND test_plugin_option_rules)

add_executable(test_config_schema
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_config_schema.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_config_schema PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_config_schema PRIVATE cxx_std_23)
add_test(NAME config_schema COMMAND test_config_schema)

add_executable(test_sun_model
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_sun_model.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_shadow/SunModel.cpp)
target_include_directories(test_sun_model PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_shadow)
target_compile_features(test_sun_model PRIVATE cxx_std_23)
add_test(NAME sun_model COMMAND test_sun_model)

add_executable(test_shadow_matrix
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_shadow_matrix.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_shadow/SilhouetteMath.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_shadow/SunModel.cpp)
target_include_directories(test_shadow_matrix PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_shadow)
target_compile_features(test_shadow_matrix PRIVATE cxx_std_23)
add_test(NAME shadow_matrix COMMAND test_shadow_matrix)

add_executable(test_config_source_whitelist
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_config_source_whitelist.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/CascadeEngine.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_config_source_whitelist PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_config_source_whitelist PRIVATE cxx_std_23)
target_compile_definitions(test_config_source_whitelist PRIVATE DS_PLUGIN_HOST_STATIC)
find_package(spdlog CONFIG REQUIRED)
target_link_libraries(test_config_source_whitelist PRIVATE spdlog::spdlog)
add_test(NAME config_source_whitelist COMMAND test_config_source_whitelist)

# Workshop layout: "<name>.pkg" twins materialized before LoadLibrary (header-only).
add_executable(test_packaged_module
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_packaged_module.cpp)
target_include_directories(test_packaged_module PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_packaged_module PRIVATE cxx_std_23)
add_test(NAME packaged_module COMMAND test_packaged_module)

# Lua-visible game IO: "../mods/workshop-<id>/<file>" must resolve to
# <workshop root>/<id>/<file> exactly once (da5b9f0 doubled the id).
add_executable(test_workshop_path_map
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_workshop_path_map.cpp)
target_include_directories(test_workshop_path_map PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_link_libraries(test_workshop_path_map PRIVATE ds_test_doctest)
target_compile_features(test_workshop_path_map PRIVATE cxx_std_17)
add_test(NAME workshop_path_map COMMAND test_workshop_path_map)

add_executable(test_config_resolve
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_config_resolve.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/CascadeEngine.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_config_resolve PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_config_resolve PRIVATE cxx_std_23)
target_compile_definitions(test_config_resolve PRIVATE DS_PLUGIN_HOST_STATIC)
find_package(spdlog CONFIG REQUIRED)
target_link_libraries(test_config_resolve PRIVATE spdlog::spdlog)
add_test(NAME config_resolve COMMAND test_config_resolve)


set(PLUGIN_CONFIG_VIEW_SOURCES
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginConfigBridge.cpp
)

# ConfigView SSOT merge (BuildConfigView). Historical ctest name plugin_config_bridge
# remains as an alias so -R plugin_ still matches this gate.
add_executable(test_config_view_build
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_config_view_build.cpp
    ${PLUGIN_HOST_SOURCES}
    ${PLUGIN_CONFIG_VIEW_SOURCES})
target_include_directories(test_config_view_build PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_config_view_build PRIVATE cxx_std_23)
target_compile_definitions(test_config_view_build PRIVATE DS_PLUGIN_HOST_STATIC)
add_test(NAME config_view_build COMMAND test_config_view_build)
add_test(NAME plugin_config_bridge COMMAND test_config_view_build)

add_executable(test_dynamic_plugin_loader
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_dynamic_plugin_loader.cpp
    ${PLUGIN_HOST_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/DynamicPluginLoader.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModuleAbi.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPendingUpdates.cpp
    ${EXTERNAL_PACK_CORE_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginProcessLock.cpp)
target_include_directories(test_dynamic_plugin_loader PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${SOL2_INCLUDE_DIRS}
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_dynamic_plugin_loader PRIVATE cxx_std_23)
target_compile_definitions(test_dynamic_plugin_loader PRIVATE DS_PLUGIN_HOST_STATIC)
# The fixture modules resolve PluginHost's symbols from this executable.
set_target_properties(test_dynamic_plugin_loader PROPERTIES ENABLE_EXPORTS ON)
if (TARGET liblua_static)
    target_link_libraries(test_dynamic_plugin_loader PRIVATE ${EXTERNAL_PACK_CORE_LIBS})
    add_dependencies(test_dynamic_plugin_loader liblua_static)
endif()
# Manifest/ABI gate fixtures: self-contained modules (no Injector link, no host
# calls) so the loader can be driven from a bare ctest, without the game process.
foreach(_ds_loader_fixture IN ITEMS loader_abi1 loader_abi_current loader_late_bridge)
    add_library(ds_${_ds_loader_fixture} MODULE
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin_module_fixtures/${_ds_loader_fixture}.cpp)
    target_include_directories(ds_${_ds_loader_fixture} PRIVATE
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
    target_compile_features(ds_${_ds_loader_fixture} PRIVATE cxx_std_23)
    set_target_properties(ds_${_ds_loader_fixture} PROPERTIES
        PREFIX ""
        OUTPUT_NAME "${_ds_loader_fixture}"
        LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:test_dynamic_plugin_loader>/loader_fixtures"
        RUNTIME_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:test_dynamic_plugin_loader>/loader_fixtures")
    add_dependencies(test_dynamic_plugin_loader ds_${_ds_loader_fixture})
endforeach()
add_test(NAME plugin_dynamic_loader
    COMMAND ${CMAKE_COMMAND} -E env
        DS_LOADER_FIXTURE_ABI1=$<TARGET_FILE:ds_loader_abi1>
        DS_LOADER_FIXTURE_ABI2=$<TARGET_FILE:ds_loader_abi_current>
        $<TARGET_FILE:test_dynamic_plugin_loader>)

add_executable(test_plugin_path
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_path.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPath.cpp)
target_include_directories(test_plugin_path PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_path PRIVATE cxx_std_23)
target_compile_definitions(test_plugin_path PRIVATE DS_PLUGIN_HOST_STATIC)
add_test(NAME plugin_path COMMAND test_plugin_path)

add_executable(test_signature_mod_root
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_signature_mod_root.cpp)
target_include_directories(test_signature_mod_root PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/signature_load)
target_compile_features(test_signature_mod_root PRIVATE cxx_std_23)
add_test(NAME signature_mod_root COMMAND test_signature_mod_root)

# signatures_*.json layout gate: format_version + per-platform sections, and the
# stale-format / foreign-platform rejection that drives "regenerate from scratch".
if (TARGET ds_signature)
    add_executable(test_signature_json_format
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_signature_json_format.cpp)
    target_include_directories(test_signature_json_format PRIVATE
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/signature_load)
    target_compile_features(test_signature_json_format PRIVATE cxx_std_23)
    target_link_libraries(test_signature_json_format PRIVATE
        ds_signature nlohmann_json::nlohmann_json spdlog::spdlog)
    if (TARGET Frida::Gum)
        target_link_libraries(test_signature_json_format PRIVATE Frida::Gum)
    endif()
    add_test(NAME signature_json_format COMMAND test_signature_json_format)
endif()


add_executable(test_injector_bootstrap
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_injector_bootstrap.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/loader/bootstrap/InjectorBootstrap.cpp)
target_include_directories(test_injector_bootstrap PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_injector_bootstrap PRIVATE cxx_std_23)
# Bootstrap must not require DONTSTARVEINJECTOR_BUILD / Gum.
add_test(NAME injector_bootstrap COMMAND test_injector_bootstrap)
if (WIN32)
    target_link_libraries(test_injector_bootstrap PRIVATE shell32)
else()
    target_link_libraries(test_injector_bootstrap PRIVATE ${CMAKE_DL_LIBS})
endif()

add_executable(test_crash_sentinel
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_crash_sentinel.cpp)
target_include_directories(test_crash_sentinel PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_crash_sentinel PRIVATE cxx_std_23)
add_test(NAME crash_sentinel COMMAND test_crash_sentinel)



add_executable(test_plugin_pending_updates
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_pending_updates.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPendingUpdates.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginProcessLock.cpp)
target_include_directories(test_plugin_pending_updates PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_pending_updates PRIVATE cxx_std_23)
# Compile PluginProcessLock into the test image (not via Injector import lib).
target_compile_definitions(test_plugin_pending_updates PRIVATE DS_PLUGIN_HOST_STATIC)
add_test(NAME plugin_pending_updates COMMAND test_plugin_pending_updates)

# Cross-process lock over a shared plugins tree (spawns itself as the second process).
add_executable(test_plugin_process_lock
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_process_lock.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginProcessLock.cpp)
target_include_directories(test_plugin_process_lock PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_process_lock PRIVATE cxx_std_23)
target_compile_definitions(test_plugin_process_lock PRIVATE DS_PLUGIN_HOST_STATIC)
add_test(NAME plugin_process_lock COMMAND test_plugin_process_lock)

add_executable(test_plugin_pin_config
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_pin_config.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginPinConfig.cpp)
target_include_directories(test_plugin_pin_config PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_pin_config PRIVATE cxx_std_23)
find_package(nlohmann_json CONFIG REQUIRED)
target_link_libraries(test_plugin_pin_config PRIVATE nlohmann_json::nlohmann_json)
add_test(NAME plugin_pin_config COMMAND test_plugin_pin_config)

add_executable(test_plugin_proxy_url
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_proxy_url.cpp)
target_include_directories(test_plugin_proxy_url PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_proxy_url PRIVATE cxx_std_23)
add_test(NAME plugin_proxy_url COMMAND test_plugin_proxy_url)

add_executable(test_plugin_local_inventory
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_local_inventory.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginLocalInventory.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginPinConfig.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPath.cpp
    # Same parser as the Injector: the package's modinfo.lua is the identity.
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModinfo.cpp)
target_include_directories(test_plugin_local_inventory PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_plugin_local_inventory PRIVATE cxx_std_23)
# Compile PluginPath into the test image (not via Injector import lib).
target_compile_definitions(test_plugin_local_inventory PRIVATE DS_PLUGIN_HOST_STATIC)
find_package(nlohmann_json CONFIG REQUIRED)
target_link_libraries(test_plugin_local_inventory PRIVATE
    nlohmann_json::nlohmann_json
    liblua_static)
add_dependencies(test_plugin_local_inventory liblua_static)
add_test(NAME plugin_local_inventory COMMAND test_plugin_local_inventory)

add_executable(test_plugin_hash_zip
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_hash_zip.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginHash.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginZipExtract.cpp)
target_include_directories(test_plugin_hash_zip PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_hash_zip PRIVATE cxx_std_23)
find_package(libzip CONFIG REQUIRED)
target_link_libraries(test_plugin_hash_zip PRIVATE libzip::zip)
if(WIN32)
    ds_copy_libzip_runtime(test_plugin_hash_zip)
endif()
add_test(NAME plugin_hash_zip COMMAND test_plugin_hash_zip)

add_executable(test_plugin_apply_offline
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_apply_offline.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginApply.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginHash.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginHttp.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginZipExtract.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginPinConfig.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_manager/PluginLocalInventory.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPath.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModinfo.cpp)
target_include_directories(test_plugin_apply_offline PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_plugin_apply_offline PRIVATE cxx_std_23)
target_compile_definitions(test_plugin_apply_offline PRIVATE DS_PLUGIN_HOST_STATIC)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(libzip CONFIG REQUIRED)
target_link_libraries(test_plugin_apply_offline PRIVATE
    nlohmann_json::nlohmann_json
    libzip::zip
    liblua_static)
add_dependencies(test_plugin_apply_offline liblua_static)
if (WIN32)
    target_link_libraries(test_plugin_apply_offline PRIVATE winhttp)
endif()
# Fixed stamp so build-config refusal cases are deterministic (see PluginApply.hpp).
target_compile_definitions(test_plugin_apply_offline PRIVATE DS_PLUGIN_BUILD_CONFIG="Debug")
if(WIN32)
    ds_copy_libzip_runtime(test_plugin_apply_offline)
endif()
add_test(NAME plugin_apply_offline COMMAND test_plugin_apply_offline)

# L0 lua_event bus — no hard-coded plugin DLL forwarder
add_executable(test_lua_event_bus
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_lua_event_bus.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/event/LuaEventBus.cpp)
target_include_directories(test_lua_event_bus PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_lua_event_bus PRIVATE cxx_std_23)
target_compile_definitions(test_lua_event_bus PRIVATE DS_PLUGIN_HOST_STATIC)
add_test(NAME lua_event_bus COMMAND test_lua_event_bus)

# Process-wide named service table (plugin → host → core.vm)
# Signature provider registration lifecycle (staging/publish, ids, versions).
add_executable(test_signature_provider_registration
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_signature_provider_registration.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginHost.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginServices.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginOptionRules.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/GameInjectorLuaRegistry.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_signature_provider_registration PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_signature_provider_registration PRIVATE cxx_std_23)
target_compile_definitions(test_signature_provider_registration PRIVATE DS_PLUGIN_HOST_STATIC)
add_dependencies(test_signature_provider_registration create_modinfo_hpp)
add_test(NAME signature_provider_registration COMMAND test_signature_provider_registration)

add_executable(test_plugin_services
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_services.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginServices.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginHost.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginOptionRules.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/GameInjectorLuaRegistry.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_plugin_services PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_services PRIVATE cxx_std_23)
target_compile_definitions(test_plugin_services PRIVATE DS_PLUGIN_HOST_STATIC)
add_test(NAME plugin_services COMMAND test_plugin_services)

# External plugin manifest trust gate + restricted sandbox (PUC 5.1).
add_executable(test_external_plugin_modinfo
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_external_plugin_modinfo.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModinfo.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPackages.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPath.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_external_plugin_modinfo PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_external_plugin_modinfo PRIVATE cxx_std_23)
target_compile_definitions(test_external_plugin_modinfo PRIVATE DS_PLUGIN_HOST_STATIC)
if (TARGET liblua_static)
    target_link_libraries(test_external_plugin_modinfo PRIVATE liblua_static)
    add_dependencies(test_external_plugin_modinfo liblua_static)
else()
    message(FATAL_ERROR "liblua_static required for test_external_plugin_modinfo")
endif()
# ConfigSchema.cpp includes the generated src/modinfo.hpp (create_modinfo_hpp).
add_dependencies(test_external_plugin_modinfo create_modinfo_hpp)
add_test(NAME external_plugin_modinfo COMMAND test_external_plugin_modinfo)

# Per-lua_State external pack read API. The export TU is the production one; the
# host drives it on a real PUC 5.1 state (the Lua51 VM's runtime) and compiles the
# same admission core as production.
add_executable(test_external_pack_lua_io
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_external_pack_lua_io.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/injector/ExternalPackLuaExports.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/injector/PluginHostRef.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginHost.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginOptionRules.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginServices.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/GameInjectorLuaRegistry.cpp
    ${EXTERNAL_PACK_CORE_SOURCES})
target_include_directories(test_external_pack_lua_io PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${SOL2_INCLUDE_DIRS}
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_external_pack_lua_io PRIVATE cxx_std_23)
target_compile_definitions(test_external_pack_lua_io PRIVATE DS_PLUGIN_HOST_STATIC)
if (TARGET liblua_static)
    target_link_libraries(test_external_pack_lua_io PRIVATE ${EXTERNAL_PACK_CORE_LIBS})
    add_dependencies(test_external_pack_lua_io liblua_static)
else()
    message(FATAL_ERROR "liblua_static required for test_external_pack_lua_io")
endif()
add_test(NAME external_pack_lua_io COMMAND test_external_pack_lua_io)

add_executable(test_external_plugin_discovery
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_external_plugin_discovery.cpp
    ${EXTERNAL_PACK_CORE_SOURCES}
    ${PLUGIN_HOST_SOURCES})
target_include_directories(test_external_plugin_discovery PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${SOL2_INCLUDE_DIRS}
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_external_plugin_discovery PRIVATE cxx_std_23)
target_compile_definitions(test_external_plugin_discovery PRIVATE DS_PLUGIN_HOST_STATIC)
if (TARGET liblua_static)
    target_link_libraries(test_external_plugin_discovery PRIVATE ${EXTERNAL_PACK_CORE_LIBS})
    add_dependencies(test_external_plugin_discovery liblua_static)
else()
    message(FATAL_ERROR "liblua_static required for test_external_plugin_discovery")
endif()
add_test(NAME external_plugin_discovery COMMAND test_external_plugin_discovery)

# --- PUC 5.1 string.dump proof host ---
# Dual-VM by construction: the host links the production dump service and the
# PUC reference oracle, then loads the LuaJIT library under test at runtime with
# dlopen(RTLD_LOCAL)/LoadLibraryW and resolves every lua_* entry point from that
# handle. It must never link LuaJIT, so the same binary can drive the default,
# arena-GC, no-JIT and macro-off VMs (see the make-tree matrix in the plan).
add_executable(test_puc_dump_host
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/puc_dump_host.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/puc_dump_reference.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/game/PrivateLuaRegistry.cpp)
target_include_directories(test_puc_dump_host PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original
    ${PROJECT_SOURCE_DIR}/3rd/luajit/src
    ${DONTSTARVEINJECTOR_ROOT}
    ${FRIDA_GUM_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/signature_load
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/util
    ${CMAKE_SOURCE_DIR}/src/FunctionRelocation
    ${CMAKE_BINARY_DIR}/3rd/luajit/variants/default
    ${CMAKE_SOURCE_DIR}/3rd)
target_compile_features(test_puc_dump_host PRIVATE cxx_std_23)
set_target_properties(test_puc_dump_host PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>")
# PrivateLuaRegistry.cpp includes lua.hpp, which pulls the generated
# variants/default/luajit.h; that header is a custom-command output of the VM
# target, so the include dir alone does not order the compile after it.
if (TARGET luajit-5.1)
    add_dependencies(test_puc_dump_host luajit-5.1)
endif()
if (TARGET ds_puc51_dump)
    target_link_libraries(test_puc_dump_host PRIVATE ds_puc51_dump)
    add_dependencies(test_puc_dump_host ds_puc51_dump)
else()
    message(FATAL_ERROR "ds_puc51_dump required for test_puc_dump_host")
endif()
if (TARGET liblua_static)
    target_link_libraries(test_puc_dump_host PRIVATE liblua_static)
    add_dependencies(test_puc_dump_host liblua_static)
else()
    message(FATAL_ERROR "liblua_static required for test_puc_dump_host")
endif()
target_link_libraries(test_puc_dump_host PRIVATE spdlog::spdlog fast_assert fast_assert_owner Frida::Gum)
if (NOT WIN32)
    target_link_libraries(test_puc_dump_host PRIVATE ${CMAKE_DL_LIBS})
endif()

# Absolute host path for ad-hoc build matrices that live outside this build tree.
file(GENERATE
    OUTPUT "${CMAKE_BINARY_DIR}/tests/$<CONFIG>/puc_dump_host_artifact.txt"
    CONTENT "$<TARGET_FILE:test_puc_dump_host>")

# The two shipped VMs; the arena-GC build exercises the GCMARK traversal path.
set(DS_PUC_DUMP_VM_DEFAULT $<TARGET_FILE:luajit-5.1>)
set(DS_PUC_DUMP_VM_ARENAGC $<TARGET_FILE:luajit-5.1-arenagc>)

add_test(NAME puc_string_dump_default
    COMMAND test_puc_dump_host --vm ${DS_PUC_DUMP_VM_DEFAULT} --self-test)
set_tests_properties(puc_string_dump_default PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS "plugin;puc_dump")

add_test(NAME puc_string_dump_arenagc
    COMMAND test_puc_dump_host --vm ${DS_PUC_DUMP_VM_ARENAGC} --self-test)
set_tests_properties(puc_string_dump_arenagc PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS "plugin;puc_dump")

# One build target that produces everything the two tests and the Lua spec need.
add_custom_target(puc_string_dump_artifacts
    DEPENDS test_puc_dump_host luajit-5.1 luajit-5.1-arenagc lua luac)

# Enabled DST mod enumeration (profile parse + root resolve)
add_executable(test_enabled_dst_mods
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_enabled_dst_mods.cpp
    ${EXTERNAL_PACK_CORE_SOURCES})
target_include_directories(test_enabled_dst_mods PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_enabled_dst_mods PRIVATE cxx_std_23)
target_compile_definitions(test_enabled_dst_mods PRIVATE DS_PLUGIN_HOST_STATIC)
if (TARGET liblua_static)
    target_link_libraries(test_enabled_dst_mods PRIVATE ${EXTERNAL_PACK_CORE_LIBS})
    add_dependencies(test_enabled_dst_mods liblua_static)
else()
    message(FATAL_ERROR "liblua_static required for test_enabled_dst_mods")
endif()
add_test(NAME enabled_dst_mods COMMAND test_enabled_dst_mods)

# External discovery trust gate (mock load_fn; no real LoadLibrary)
add_executable(test_external_discover_gate
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_external_discover_gate.cpp
    ${EXTERNAL_PACK_CORE_SOURCES}
    ${PLUGIN_HOST_SOURCES})
target_include_directories(test_external_discover_gate PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${SOL2_INCLUDE_DIRS}
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_external_discover_gate PRIVATE cxx_std_23)
target_compile_definitions(test_external_discover_gate PRIVATE DS_PLUGIN_HOST_STATIC)
if (TARGET liblua_static)
    target_link_libraries(test_external_discover_gate PRIVATE ${EXTERNAL_PACK_CORE_LIBS})
    add_dependencies(test_external_discover_gate liblua_static)
else()
    message(FATAL_ERROR "liblua_static required for test_external_discover_gate")
endif()
add_test(NAME external_discover_gate COMMAND test_external_discover_gate)

# Mod/scripts/luajit_surface.lua: the granted env's GLOBAL proxy under DST's
# scripts/strict.lua (main-chunk declarations, function refusals, __declared bookkeeping).
add_test(
    NAME lua_surface
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/plugin/run_lua_host.py
        ${CMAKE_CURRENT_SOURCE_DIR}/lua_surface/luajit_surface_spec.lua
)
set_tests_properties(lua_surface PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_test(
    NAME config_patch_screen
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/config_patch/run_spec.py
)
set_tests_properties(config_patch_screen PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_test(
    NAME plugin_package_load
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/plugin/run_package_load.py
)
set_tests_properties(plugin_package_load PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_test(
    NAME plugin_option_bake
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/plugin/run_bake_plugin_options.py
)
set_tests_properties(plugin_option_bake PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

add_test(
    NAME plugin_option_bake_check
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/plugin/run_bake_check.py
)
set_tests_properties(plugin_option_bake_check PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

# Release catalogue generator + package-manifest parser together: identity comes
# from each installed package's modinfo.lua through ds_plugin_modinfo_tool.
add_test(
    NAME plugin_release_catalog
    COMMAND ${PYTHON_EXECUTABLE_NAME}
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_gen_plugins_manifest.py
        --manifest-tool=$<TARGET_FILE:ds_plugin_modinfo_tool>)
set_tests_properties(plugin_release_catalog PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS "plugin")

add_test(
    NAME plugin_trunk_surface
    COMMAND ${PYTHON_EXECUTABLE_NAME}
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin/check_trunk_surface.py
        ${CMAKE_SOURCE_DIR})
set_tests_properties(plugin_trunk_surface PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

# External pack real-game chain (S1-S4). The probe module is a real MODULE target:
# the harness copies it into a generated pack root, and native admission must come
# from a real modoverrides.lua / client_save profile, never -force_enable_mods.
if (TARGET Injector)
    add_library(external_pack_probe MODULE
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin_external_pack/native/external_pack_probe.cpp)
    target_include_directories(external_pack_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
    target_compile_features(external_pack_probe PRIVATE cxx_std_23)
    target_link_libraries(external_pack_probe PRIVATE Injector)
    set_target_properties(external_pack_probe PROPERTIES
        PREFIX ""
        OUTPUT_NAME "plugin_probe"
        LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:Injector>/tests"
        RUNTIME_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:Injector>/tests")

    # Second fixture: a native face whose first phase is AfterLuaBridge. The harness
    # asserts it stays unmapped until that phase and that its export reaches a
    # lower-priority Lua-only pack that declares a top-level dependency on it.
    add_library(external_pack_late_probe MODULE
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin_external_pack/native/external_pack_late_probe.cpp)
    target_include_directories(external_pack_late_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
    target_compile_features(external_pack_late_probe PRIVATE cxx_std_23)
    target_link_libraries(external_pack_late_probe PRIVATE Injector)
    set_target_properties(external_pack_late_probe PROPERTIES
        PREFIX ""
        OUTPUT_NAME "plugin_late_probe"
        LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:Injector>/tests"
        RUNTIME_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:Injector>/tests")

    foreach(_ds_ext_role IN ITEMS server client)
        add_test(NAME plugin_external_pack_${_ds_ext_role}
            COMMAND ${CMAKE_COMMAND} -E env
                REPO_ROOT=${CMAKE_SOURCE_DIR}
                PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}
                GAME_DIR=${DS_TEST_GAME_DIR}
                DST_GAME_DIR=${DS_TEST_GAME_DIR}
                EP_NATIVE_MODULE=$<TARGET_FILE:external_pack_probe>
                EP_LATE_NATIVE_MODULE=$<TARGET_FILE:external_pack_late_probe>
                ${PYTHON_EXECUTABLE_NAME}
                ${CMAKE_CURRENT_SOURCE_DIR}/plugin_external_pack/run.py
                --role ${_ds_ext_role} --with-native)
        set_tests_properties(plugin_external_pack_${_ds_ext_role} PROPERTIES
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            TIMEOUT 1800
            LABELS "game;harness")
    endforeach()
    set_tests_properties(plugin_external_pack_server plugin_external_pack_client
        PROPERTIES RESOURCE_LOCK dst_game_server)
endif()

# tools/deploy_mod.py: target resolution, packaged-tree twins, skip rules.
add_test(
    NAME plugin_deploy_mod
    COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_deploy_mod.py)
set_tests_properties(plugin_deploy_mod PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})




add_test(NAME plugin_dedicated_sim_pause
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        DST_GAME_DIR=${DS_TEST_GAME_DIR}
        GAME_DIR=${DS_TEST_GAME_DIR}
        ${PYTHON_EXECUTABLE_NAME}
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin_server/run_dedicated_sim_pause.py)
set_tests_properties(plugin_dedicated_sim_pause PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    TIMEOUT 600)

add_test(NAME plugin_client_inject_smoke
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        DST_GAME_DIR=${DS_TEST_GAME_DIR}
        GAME_DIR=${DS_TEST_GAME_DIR}
        ${PYTHON_EXECUTABLE_NAME}
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin_client/run_client_inject_smoke.py)
set_tests_properties(plugin_client_inject_smoke PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    TIMEOUT 900)

add_test(NAME plugin_client_host_smoke
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        DST_GAME_DIR=${DS_TEST_GAME_DIR}
        GAME_DIR=${DS_TEST_GAME_DIR}
        LC_MODE=host
        ${PYTHON_EXECUTABLE_NAME}
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin_client/run_client_inject_smoke.py
        --mode host)
set_tests_properties(plugin_client_host_smoke PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    TIMEOUT 900)

# --- Game test harness ---
# harness_unit: helper unit tests, no game needed.
add_test(NAME harness_unit
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/harness/test_harness_unit.py)
set_tests_properties(harness_unit PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS harness)

add_test(NAME game_performance_unit
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/performance/test_performance.py)
set_tests_properties(game_performance_unit PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR} LABELS "harness;performance")

option(DS_TEST_GAME_PERFORMANCE "Run worldgen and startup performance profiles." OFF)
if(DS_TEST_GAME_PERFORMANCE)
    foreach(_ds_perf_profile worldgen startup)
        add_test(NAME game_performance_${_ds_perf_profile}
            COMMAND ${CMAKE_COMMAND} -E env
                REPO_ROOT=${CMAKE_SOURCE_DIR}
                GAME_DIR=${DS_TEST_GAME_DIR}
                DST_GAME_DIR=${DS_TEST_GAME_DIR}
                ${PYTHON_EXECUTABLE_NAME}
                ${CMAKE_CURRENT_SOURCE_DIR}/performance/run.py
                --profile ${_ds_perf_profile} --warmup 0 --repeat 1)
        set_tests_properties(game_performance_${_ds_perf_profile} PROPERTIES
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            TIMEOUT 1800 LABELS "game;performance" RESOURCE_LOCK dst_game_server)
    endforeach()
endif()

# game_mod_throw_abort: dedicated + injected throwing mod; SKIP (exit 0) when
# GAME_DIR is not a real install, FAIL when DS_REQUIRE_GAME=1.
add_test(NAME game_mod_throw_abort
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}
        GAME_DIR=${DS_TEST_GAME_DIR}
        DST_GAME_DIR=${DS_TEST_GAME_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/game_mods/test_throw_abort.py)
set_tests_properties(game_mod_throw_abort PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    TIMEOUT 180
    LABELS "game;harness")

# game_puc_string_dump: a mod's string.dump must return real PUC Lua 5.1
# bytecode in modmain and worldgen, and a record carried to a second fresh save
# must not stop the mod from loading. The built injector/core.vm paths are passed
# explicitly so the run never depends on whatever sits in Mod/deps.
add_test(NAME game_puc_string_dump
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}
        GAME_DIR=${DS_TEST_GAME_DIR}
        DST_GAME_DIR=${DS_TEST_GAME_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/game_mods/test_puc_dump.py
        --injector $<TARGET_FILE:Injector>
        --core-vm $<TARGET_FILE:plugin_core_vm>)
set_tests_properties(game_puc_string_dump PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    TIMEOUT 1800
    LABELS "game;harness")

# game_disable_flag_boot: native side off, Lua side on. `-DontStarveInjectorDisable`
# returns from Inject() before any signature/VM work, while the engine still loads
# the mod through modoverrides.lua; the hand-off must then refuse to run on the
# missing GameInjector (luajit_env_bootstrap.lua:19) instead of booting half a
# runtime, the engine must disable the broken mod, and the process must not fault.
add_test(NAME game_disable_flag_boot
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        PYTHONPATH=${CMAKE_CURRENT_SOURCE_DIR}
        GAME_DIR=${DS_TEST_GAME_DIR}
        DST_GAME_DIR=${DS_TEST_GAME_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/game_mods/test_disable_flag_boot.py)
set_tests_properties(game_disable_flag_boot PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    TIMEOUT 600
    LABELS "game;harness")

# Game-launching tests share the installed game, the injected files/Mod tree,
# the save environment and runtime caches; the cluster server.ini also pins
# ServerPort 10999 / SteamAuthPort 8766 / SteamMasterServerPort 27016, so a
# parallel `ctest -j` run fails with SOCKET_PORT_ALREADY_IN_USE. Serialize them
# with a resource lock. A dynamic port would not be enough: the shared install
# and save environment are the real contention, not only the ports.
set_tests_properties(
    plugin_dedicated_sim_pause
    plugin_client_inject_smoke
    plugin_client_host_smoke
    game_mod_throw_abort
    game_puc_string_dump
    game_disable_flag_boot
    PROPERTIES RESOURCE_LOCK dst_game_server)

# --- LuaJIT traceback engine-parity ---
# The shipped DS VM must print what the engine-embedded Lua 5.1 db_errorfb
# prints: unnamed metamethod frames (LJ_DS_DEBUG_FUNCNAME_PATCH) and one
# "        =(tail call) ?" line per elided tail call instead of the upstream
# "(...tail calls...)" marker (LJ_DS_TRACEBACK_PATCH). Both cases fail when the
# corresponding switch in 3rd/luajit/src/lj_arch.h is turned off.
foreach(_ds_vm_parity_case metamethod_name tailcall_lines)
    add_test(NAME luajit_parity_${_ds_vm_parity_case}
        COMMAND ${LUAJIT_HOST_EXECUTABLE_TARGET}
            -joff
            ${CMAKE_CURRENT_SOURCE_DIR}/lua_vm_parity/${_ds_vm_parity_case}.lua)
    set_tests_properties(luajit_parity_${_ds_vm_parity_case} PROPERTIES
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        LABELS luajit_parity)
endforeach()

# Main-chunk top-level tail calls: the chunk is called from C, so its frame
# carries a C-caller marker; an in-place tail call must still leave one 5.1
# "tail" level per elided frame.  The repro ships in tests/lua_vm_parity/
# (fork-side copy in 3rd/luajit/test/compat51/); details in
# 3rd/luajit/doc/tailcall-level-parity.md.  Fails when LUA_COMPAT_TAILCALL_COUNT
# is switched off.
add_test(NAME luajit_parity_mainchunk_tailcall
    COMMAND ${LUAJIT_HOST_EXECUTABLE_TARGET}
        -joff
        ${CMAKE_CURRENT_SOURCE_DIR}/lua_vm_parity/mainchunk_tailcall.lua)
set_tests_properties(luajit_parity_mainchunk_tailcall PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS luajit_parity)

# Engine-parity repro for a tail call to a C function (DST's RunInEnvironment
# does `return xpcall(...)`): LUA_COMPAT_TAILCALL_CFRAME keeps the caller frame
# and names the C frame, so the report matches the engine's. The script prints
# the report and pins the shape; see mac-lua51-parity-audit 5.2.
add_test(NAME luajit_parity_xpcall_tailcall
    COMMAND ${LUAJIT_HOST_EXECUTABLE_TARGET}
        -joff
        ${CMAKE_CURRENT_SOURCE_DIR}/lua_vm_parity/xpcall_tailcall.lua)
set_tests_properties(luajit_parity_xpcall_tailcall PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS luajit_parity)

# C-callee tail calls: result forwarding (0..N values), surviving caller frames
# and Lua tail calls still eliding in interpreted functions. JIT-on checks
# validate result forwarding without requiring compiled tail-frame parity.
add_test(NAME luajit_parity_c_tailcall_values
    COMMAND ${LUAJIT_HOST_EXECUTABLE_TARGET}
        -joff
        ${CMAKE_CURRENT_SOURCE_DIR}/lua_vm_parity/c_tailcall_values.lua)
set_tests_properties(luajit_parity_c_tailcall_values PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS luajit_parity)


# --- LuaJIT variant registry characterization test ---
# Asserts that the generated variant contract file describes the registered
# LuaJIT variants and their target/output/executable names. The contract file
# is generated at configure time by luajit_generate_variant_contract().
add_test(
    NAME luajit_variant_registry
    COMMAND ${CMAKE_COMMAND}
        -DLUAJIT_VARIANT_CONTRACT_FILE=${CMAKE_BINARY_DIR}/luajit_variant_contract.txt
        -P ${CMAKE_CURRENT_SOURCE_DIR}/luajit_variant_registry_test.cmake
)

add_test(
    NAME luajit_gengc_output_name
    COMMAND ${CMAKE_COMMAND}
        -DLUAJIT_GENGC_TARGET_FILE_NAME_FILE=${CMAKE_BINARY_DIR}/$<CONFIG>/luajit_gengc_target_file_name.txt
        -P ${CMAKE_CURRENT_SOURCE_DIR}/luajit_gengc_output_name_test.cmake
)

# Ensure generated modinfo.hpp exists before compiling ConfigSchema.cpp.
foreach(_ds_cfg_tgt IN LISTS DS_CONFIG_SCHEMA_TARGETS)
    if (TARGET ${_ds_cfg_tgt})
        add_dependencies(${_ds_cfg_tgt} create_modinfo_hpp)
    endif()
endforeach()

if (WIN32)
  # PE x64 entry discovery: synthetic PE32+ buffers for .pdata/chained/TLS/seed
  # handling and recursive descent, plus the real Mod/deps/lua51.dll against an
  # independent .pdata/export oracle.
  add_executable(test_pe_function_discovery
      ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_pe_function_discovery.cpp)
  target_include_directories(test_pe_function_discovery PRIVATE
      ${FUNCTION_RELOCATION_INCLUDE_DIR}
      ${FRIDA_GUM_INCLUDE_DIR})
  target_compile_features(test_pe_function_discovery PRIVATE cxx_std_23)
  # Prefer static so the test does not delay-load Injector for gum.
  # Static reloc TUs pull frida-gum via headers; tools/tests must link gum.
  target_link_libraries(test_pe_function_discovery PRIVATE function_relocation_static Frida::Gum)
  # Stage imported runtime DLLs (frida-gum.dll, pe-parse.dll) next to the exe;
  # a clean build otherwise fails with 0xc0000135 (DLL not found).
  add_custom_command(TARGET test_pe_function_discovery POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different
          $<TARGET_RUNTIME_DLLS:test_pe_function_discovery>
          "$<TARGET_FILE_DIR:test_pe_function_discovery>"
      COMMAND_EXPAND_LISTS
      VERBATIM)
  add_test(NAME pe_function_discovery COMMAND test_pe_function_discovery)
  set_tests_properties(pe_function_discovery PROPERTIES
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endif()

if (APPLE)
  # Mach-O entry discovery: the test executable's own LC_FUNCTION_STARTS plus the
  # shared ULEB128 blob decoder (bounds/termination/overflow negatives).
  add_executable(test_macho_function_discovery
      ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_macho_function_discovery.cpp)
  target_include_directories(test_macho_function_discovery PRIVATE
      ${FUNCTION_RELOCATION_INCLUDE_DIR}
      ${FRIDA_GUM_INCLUDE_DIR})
  target_compile_features(test_macho_function_discovery PRIVATE cxx_std_23)
  target_link_libraries(test_macho_function_discovery PRIVATE function_relocation_static Frida::Gum)
  add_test(NAME macho_function_discovery COMMAND test_macho_function_discovery)
  set_tests_properties(macho_function_discovery PROPERTIES
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endif()

# network.stats decoder: synthetic x86-64 windows -> NetStatsLayout (plan step 2).
# Both shapes are host-independent, and the Linux build ships the Linux shape, so
# the fixtures run on every platform (only the optional real-binary probe inside
# the source is Windows-only).
add_executable(test_net_stats_decode
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_net_stats_decode.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_stats/ClientPingDecode.cpp)
target_include_directories(test_net_stats_decode PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_stats
    ${FUNCTION_RELOCATION_INCLUDE_DIR}
    ${FRIDA_GUM_INCLUDE_DIR})
target_compile_features(test_net_stats_decode PRIVATE cxx_std_23)
target_link_libraries(test_net_stats_decode PRIVATE function_relocation_static Frida::Gum)
if (DEFINED FRIDA_GUM_RUNTIME)
  add_custom_command(TARGET test_net_stats_decode POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${FRIDA_GUM_RUNTIME}"
        "$<TARGET_FILE_DIR:test_net_stats_decode>"
    VERBATIM)
endif()
add_test(NAME net_stats_decode COMMAND test_net_stats_decode)

if (UNIX AND NOT APPLE)
  # src/FunctionRelocation finds libdwarf in its own directory scope, so the
  # imported target is not visible from this sibling directory; find it here.
  find_package(libdwarf CONFIG REQUIRED)
  add_executable(test_eh_frame_starts
      ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_eh_frame_starts.cpp)
  target_include_directories(test_eh_frame_starts PRIVATE
      ${FUNCTION_RELOCATION_INCLUDE_DIR}
      ${FRIDA_GUM_INCLUDE_DIR})
  target_compile_features(test_eh_frame_starts PRIVATE cxx_std_23)
  # The test reads the reference FDE table through libdwarf itself, so the
  # include directory and the library must be explicit here.
  target_link_libraries(test_eh_frame_starts PRIVATE function_relocation_static
      Frida::Gum libdwarf::dwarf)
  add_test(NAME eh_frame_starts COMMAND test_eh_frame_starts)
  set_tests_properties(eh_frame_starts PROPERTIES
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

  add_library(elf_plt_collision_fixture SHARED
      function_relocation/elf_plt_local_fixture.c function_relocation/elf_plt_global_fixture.c)
  add_library(elf_plt_external_fixture SHARED
      function_relocation/elf_plt_local_fixture.c function_relocation/elf_plt_external_fixture.c)
  add_library(elf_plt_provider_fixture SHARED function_relocation/elf_plt_provider_fixture.c)
  target_link_libraries(elf_plt_external_fixture PRIVATE elf_plt_provider_fixture)
  foreach(_ds_plt_fixture IN ITEMS elf_plt_collision_fixture elf_plt_external_fixture elf_plt_provider_fixture)
      target_compile_options(${_ds_plt_fixture} PRIVATE -fno-inline)
      # These fixtures must retain interposable PLT calls despite the project's
      # default -Bsymbolic-functions policy for production shared libraries.
      target_link_options(${_ds_plt_fixture} PRIVATE -Wl,-Bno-symbolic)
      set_target_properties(${_ds_plt_fixture} PROPERTIES C_VISIBILITY_PRESET default)
  endforeach()
  add_executable(test_elf_plt_symbols function_relocation/test_elf_plt_symbols.cpp)
  target_compile_features(test_elf_plt_symbols PRIVATE cxx_std_23)
  target_link_libraries(test_elf_plt_symbols PRIVATE function_relocation_static Frida::Gum)
  add_dependencies(test_elf_plt_symbols elf_plt_collision_fixture elf_plt_external_fixture elf_plt_provider_fixture)
  if (TARGET stage_lua51_training)
      add_dependencies(test_elf_plt_symbols stage_lua51_training)
  endif()
  add_test(NAME elf_plt_symbols COMMAND test_elf_plt_symbols
      $<TARGET_FILE:elf_plt_collision_fixture> $<TARGET_FILE:elf_plt_external_fixture>
      $<TARGET_FILE:elf_plt_provider_fixture> "${LUA_LIBRARIES_PATH}")
endif()

# fast_assert across dynamic modules: owner (Injector stand-in), importing
# consumer, and a consumer that keeps its own copy (negative control).
add_library(fa_test_owner SHARED fast_assert/owner.cpp)
target_compile_features(fa_test_owner PRIVATE cxx_std_23)
target_link_libraries(fa_test_owner PRIVATE fast_assert fast_assert_owner)

add_library(fa_test_consumer SHARED fast_assert/consumer.cpp)
target_compile_features(fa_test_consumer PRIVATE cxx_std_23)
# Headers only + the owner: every fast_assert symbol is imported (import lib /
# DT_NEEDED), nothing is compiled into this module.
target_link_libraries(fa_test_consumer PRIVATE fast_assert fa_test_owner)

add_library(fa_test_consumer_own SHARED fast_assert/consumer.cpp)
target_compile_features(fa_test_consumer_own PRIVATE cxx_std_23)
# Compiles the implementation itself: must keep an independent copy.
target_link_libraries(fa_test_consumer_own PRIVATE fast_assert fast_assert_owner)

add_executable(test_fast_assert_cross_dso fast_assert/test_cross_dso.cpp)
target_compile_features(test_fast_assert_cross_dso PRIVATE cxx_std_23)
target_link_libraries(test_fast_assert_cross_dso PRIVATE fast_assert ${CMAKE_DL_LIBS})
add_dependencies(test_fast_assert_cross_dso fa_test_owner fa_test_consumer fa_test_consumer_own)
add_test(NAME fast_assert_cross_dso
    COMMAND ${CMAKE_COMMAND} -E env
        DS_FA_OWNER=$<TARGET_FILE:fa_test_owner>
        DS_FA_CONSUMER=$<TARGET_FILE:fa_test_consumer>
        DS_FA_CONSUMER_OWN=$<TARGET_FILE:fa_test_consumer_own>
        $<TARGET_FILE:test_fast_assert_cross_dso>)

# Soft-match accept policy primitives (plan function-relocation-match-v2 todo 1).
# Header-only: depends only on MatchPolicy.hpp + the C++23 standard library, so
# the test is portable across all platforms that build function_relocation.
add_executable(test_match_accept_policy
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_match_accept_policy.cpp)
target_include_directories(test_match_accept_policy PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_match_accept_policy PRIVATE cxx_std_23)
add_test(NAME match_accept_policy COMMAND test_match_accept_policy)

# Micro-window pattern generator + multi-hit same-entry resolver (plan todo 2).
# Header-only: depends on MatchPolicy.hpp + MicroWindow.hpp + the C++23 stdlib.
add_executable(test_micro_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_micro_windows.cpp)
target_include_directories(test_micro_windows PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_micro_windows PRIVATE cxx_std_23)
add_test(NAME micro_windows COMMAND test_micro_windows)

# unique_const xref-site gum pattern (wildcard disp32/imm32). Header-only.
add_executable(test_xref_pattern
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_xref_pattern.cpp)
target_include_directories(test_xref_pattern PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_xref_pattern PRIVATE cxx_std_23)
target_link_libraries(test_xref_pattern PRIVATE function_relocation_static Frida::Gum nlohmann_json::nlohmann_json)
add_test(NAME xref_pattern COMMAND test_xref_pattern)

add_executable(test_graph_seed
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_graph_seed.cpp)
target_include_directories(test_graph_seed PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_graph_seed PRIVATE cxx_std_23)
target_link_libraries(test_graph_seed PRIVATE function_relocation_static Frida::Gum)
add_test(NAME graph_seed COMMAND test_graph_seed)
add_executable(test_unique_signature function_relocation/test_unique_signature.cpp)
target_compile_features(test_unique_signature PRIVATE cxx_std_23)
target_link_libraries(test_unique_signature PRIVATE function_relocation_static Frida::Gum nlohmann_json::nlohmann_json)
add_test(NAME unique_signature COMMAND test_unique_signature)
add_executable(test_memory_signature_abi function_relocation/test_memory_signature_abi.cpp)
target_compile_features(test_memory_signature_abi PRIVATE cxx_std_23)
target_link_libraries(test_memory_signature_abi PRIVATE function_relocation Frida::Gum)
add_test(NAME memory_signature_abi COMMAND test_memory_signature_abi)
if (WIN32)
    foreach(_ds_decode_test IN ITEMS test_xref_pattern test_graph_seed test_unique_signature test_memory_signature_abi)
        add_custom_command(TARGET ${_ds_decode_test} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                $<TARGET_RUNTIME_DLLS:${_ds_decode_test}> "$<TARGET_FILE_DIR:${_ds_decode_test}>"
            COMMAND_EXPAND_LISTS VERBATIM)
    endforeach()
endif()

add_executable(test_game_info_arguments plugin/test_game_info_arguments.cpp)
target_include_directories(test_game_info_arguments PRIVATE ${DONTSTARVEINJECTOR_ROOT})
target_compile_features(test_game_info_arguments PRIVATE cxx_std_23)
add_test(NAME game_info_arguments COMMAND test_game_info_arguments)

if (TARGET verify_linux_signatures)
    foreach(_ds_variant IN ITEMS client server)
        if (_ds_variant STREQUAL "client")
            set(_ds_game_binary "${GAME_DIR}/bin64/dontstarve_steam_x64")
        else()
            set(_ds_game_binary "${GAME_DIR}/bin64/dontstarve_dedicated_server_nullrenderer_x64")
        endif()
        # Mod/install_linux.sh replaces the shipped name with an LD_PRELOAD wrapper
        # script and keeps the ELF as <name>_1 (same convention as
        # tests/harness/game_dir.py); the tool scans ELF images and refuses a script.
        if (EXISTS "${_ds_game_binary}_1")
            file(READ "${_ds_game_binary}" _ds_game_magic HEX LIMIT 4)
            if (NOT _ds_game_magic STREQUAL "7f454c46")
                set(_ds_game_binary "${_ds_game_binary}_1")
            endif()
        endif()
        if (EXISTS "${_ds_game_binary}" AND EXISTS "${LUA_LIBRARIES_PATH}")
            add_test(NAME linux_signatures_${_ds_variant}
                COMMAND verify_linux_signatures "${LUA_LIBRARIES_PATH}" "${_ds_game_binary}")
            set_tests_properties(linux_signatures_${_ds_variant} PROPERTIES LABELS linux_game_signatures TIMEOUT 120)
            add_test(NAME linux_signatures_cache_${_ds_variant}
                COMMAND verify_linux_signatures "${LUA_LIBRARIES_PATH}" "${_ds_game_binary}" --check-cache)
            set_tests_properties(linux_signatures_cache_${_ds_variant} PROPERTIES LABELS linux_game_signatures TIMEOUT 240)
        endif()
    endforeach()
endif()



# Windows counterpart of linux_signatures_*: drive the shipped signature_updater
# tool over the installed game binaries -- `create` rebuilds every entry from
# scratch, `update` re-resolves the stored DB (incremental path). DBs land in a
# scratch dir (SIGNATURE_TOOL_OUTPUT_DIR); Mod/signatures_*.json stay untouched.
if (WIN32 AND TARGET signature_updater)
    set(_ds_win_client "${GAME_DIR}/bin64/dontstarve_steam_x64.exe")
    set(_ds_win_server "${GAME_DIR}/bin64/dontstarve_dedicated_server_nullrenderer_x64.exe")
    if (EXISTS "${_ds_win_client}" AND EXISTS "${_ds_win_server}"
            AND EXISTS "${LUA_LIBRARIES_PATH}" AND EXISTS "${GAME_DIR}/version.txt")
        add_test(NAME windows_signatures
            COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/signatures/run.py
                $<TARGET_FILE:signature_updater>)
        set_tests_properties(windows_signatures PROPERTIES
            LABELS windows_game_signatures TIMEOUT 1800)
        add_test(NAME windows_signatures_cache
            COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/signatures/run.py
                $<TARGET_FILE:signature_updater> --check-cache)
        set_tests_properties(windows_signatures_cache PROPERTIES
            LABELS windows_game_signatures TIMEOUT 1800)
        # Staleness witness: the runtime and signature_updater share the writer, the
        # DB is tracked by git, and an unchanged document is not rewritten. So running
        # the update here and finding a tracked file modified means the committed copy
        # is stale - fail, and let the game tests wait for this setup (FIXTURES_REQUIRED
        # below) instead of each run rewriting Mod/ underneath the gates.
        add_test(NAME signatures_up_to_date
            COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/signatures/run.py
                $<TARGET_FILE:signature_updater> --require-fresh)
        set_tests_properties(signatures_up_to_date PROPERTIES
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            LABELS windows_game_signatures
            FIXTURES_SETUP signature_db
            TIMEOUT 1800)
    endif()
endif()



# Soft multi-feature scoring + twin fail-closed (plan todo 3).
# Header-only: depends on MatchPolicy.hpp + MicroWindow.hpp + the C++23 stdlib.
add_executable(test_soft_score
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_soft_score.cpp)
target_include_directories(test_soft_score PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_soft_score PRIVATE cxx_std_23)
add_test(NAME soft_score COMMAND test_soft_score)

# Virtual flatten1 + call-edit StillCall|Inlined|Missing + dual-channel agree
# (plan function-relocation-match-v2 todo 4). Header-only.
add_executable(test_virtual_flatten
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_virtual_flatten.cpp)
target_include_directories(test_virtual_flatten PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_virtual_flatten PRIVATE cxx_std_23)
add_test(NAME virtual_flatten COMMAND test_virtual_flatten)

# limit_signature + knowns isolation + fix_func_address_by_signature
# orchestration (plan function-relocation-match-v2 todo 5). Header-only.
add_executable(test_orchestration
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_orchestration.cpp)
target_include_directories(test_orchestration PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_orchestration PRIVATE cxx_std_23)
add_test(NAME orchestration COMMAND test_orchestration)

# SignatureInfo schema freeze (plan function-relocation-match-v2 todo 7).
# Header-only: structured binding fails to compile if a fourth field is added.
add_executable(test_schema_freeze
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_schema_freeze.cpp)
target_include_directories(test_schema_freeze PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_schema_freeze PRIVATE cxx_std_23)
add_test(NAME schema_freeze COMMAND test_schema_freeze)

set_tests_properties(
    match_accept_policy
    micro_windows
    soft_score
    virtual_flatten
    orchestration
    schema_freeze
    PROPERTIES LABELS match_v2)

# --- doctest wiring: one runner per test executable ---
# One test source per executable, TEST_CASEs inside, one doctest runner. Every
# ordinary test target links ds_test_doctest (STATIC, exports doctest::doctest);
# the two protocol executables (test_plugin_process_lock keeps --hold-lock,
# test_elf_plt_symbols keeps its four positional library arguments) define their
# own main and only link doctest::doctest. Listed explicitly instead of a loop
# over all targets so a new test target cannot silently skip the runner; targets
# that a platform does not build are guarded with if(TARGET ...).
set(DS_DOCTEST_RUNNER_TARGETS
    test_buffer_name_pool
    test_fast_assert_cross_dso
    test_fast_hook
    test_alloc_shim
    test_alloc_shim_install
    test_plugin_host_graph
    test_plugin_option_rules
    test_config_schema
    test_sun_model
    test_shadow_matrix
    test_config_source_whitelist
    test_packaged_module
    test_config_resolve
    test_config_view_build
    test_dynamic_plugin_loader
    test_plugin_path
    test_signature_mod_root
    test_signature_json_format
    test_injector_bootstrap
    test_crash_sentinel
    test_plugin_pending_updates
    test_plugin_pin_config
    test_plugin_proxy_url
    test_plugin_local_inventory
    test_plugin_hash_zip
    test_plugin_apply_offline
    test_lua_event_bus
    test_signature_provider_registration
    test_plugin_services
    test_external_plugin_modinfo
    test_external_pack_lua_io
    test_external_plugin_discovery
    test_enabled_dst_mods
    test_external_discover_gate
    test_net_stats_decode
    test_game_info_arguments
    test_pe_function_discovery
    test_macho_function_discovery
    test_eh_frame_starts
    test_match_accept_policy
    test_micro_windows
    test_xref_pattern
    test_graph_seed
    test_unique_signature
    test_memory_signature_abi
    test_soft_score
    test_virtual_flatten
    test_orchestration
    test_schema_freeze
)
foreach(_ds_doctest_target IN LISTS DS_DOCTEST_RUNNER_TARGETS)
    if (TARGET ${_ds_doctest_target})
        target_link_libraries(${_ds_doctest_target} PRIVATE ds_test_doctest)
    endif()
endforeach()

set(DS_DOCTEST_PROTOCOL_TARGETS
    test_plugin_process_lock
    test_elf_plt_symbols
)
foreach(_ds_doctest_target IN LISTS DS_DOCTEST_PROTOCOL_TARGETS)
    if (TARGET ${_ds_doctest_target})
        target_link_libraries(${_ds_doctest_target} PRIVATE doctest::doctest)
    endif()
endforeach()

# --- CTest scheduling: classification labels + resource locks ---
# Isolated tests run under `ctest -j N` without locks. Only shared resources get
# one, and RESOURCE_LOCK (never RUN_SERIAL) so a locked group still overlaps
# every unrelated test:
#   game                 real game launches: one install, one Mod tree, one save
#                        environment -> dst_game_server (set where registered).
#   game_signatures      drive the signature tools over the installed binaries.
#   ds_relocation_log    share tests/<Config>/FunctionRelocation.log: its path is
#                        derived from the main module location (core/ctx.cpp,
#                        config.hpp), so it cannot be isolated with a cwd.
#   ds_signature_tool_log shares the rotating log next to the signature tool exe.
# Labels/locks are appended, never replaced, and only to tests this platform
# actually registered. Resource locks are per-ctest-process: two build trees or
# two concurrent ctest runs do not share them.
get_property(DS_REGISTERED_TESTS DIRECTORY PROPERTY TESTS)

function(ds_test_append_label label)
    foreach(_t IN LISTS ARGN)
        if (NOT _t IN_LIST DS_REGISTERED_TESTS)
            continue()
        endif()
        get_property(_existing TEST ${_t} PROPERTY LABELS)
        if (label IN_LIST _existing)
            continue()
        endif()
        set_property(TEST ${_t} APPEND PROPERTY LABELS ${label})
    endforeach()
endfunction()

function(ds_test_append_lock lock)
    foreach(_t IN LISTS ARGN)
        if (NOT _t IN_LIST DS_REGISTERED_TESTS)
            continue()
        endif()
        get_property(_existing TEST ${_t} PROPERTY RESOURCE_LOCK)
        if (lock IN_LIST _existing)
            continue()
        endif()
        set_property(TEST ${_t} APPEND PROPERTY RESOURCE_LOCK ${lock})
    endforeach()
endfunction()

# Tests that really start the game. harness_unit / game_performance_unit /
# game_info_arguments do not launch it and stay outside this label.
ds_test_append_label(game
    plugin_dedicated_sim_pause
    plugin_client_inject_smoke
    plugin_client_host_smoke
    game_mod_throw_abort
    game_disable_flag_boot
    game_performance_worldgen
    game_performance_startup)
# Platform signature gates: windows_* on Windows, linux_* on Linux.
ds_test_append_label(game_signatures
    windows_signatures
    windows_signatures_cache
    linux_signatures_client
    linux_signatures_server
    linux_signatures_cache_client
    linux_signatures_cache_server)

# Every test that initializes the function_relocation ctx writes the same
# tests/<Config>/FunctionRelocation.log. memory_signature_abi / fast_hook only
# use gum, so they stay unlocked.
ds_test_append_lock(ds_relocation_log
    xref_pattern
    graph_seed
    unique_signature
    net_stats_decode
    pe_function_discovery
    macho_function_discovery
    eh_frame_starts
    elf_plt_symbols)
ds_test_append_lock(ds_signature_tool_log
    signatures_up_to_date
    windows_signatures
    windows_signatures_cache
    linux_signatures_client
    linux_signatures_server
    linux_signatures_cache_client
    linux_signatures_cache_server)

# The freshness setup must finish before anything launches the game (which would
# otherwise rewrite Mod/signatures_*.json mid-run) or snapshots those files.
if ("signatures_up_to_date" IN_LIST DS_REGISTERED_TESTS)
    foreach(_ds_sig_consumer IN ITEMS
            plugin_dedicated_sim_pause
            plugin_client_inject_smoke
            plugin_client_host_smoke
            game_mod_throw_abort
            game_puc_string_dump
            game_performance_worldgen
            game_performance_startup
            windows_signatures
            windows_signatures_cache
            linux_signatures_client
            linux_signatures_server
            linux_signatures_cache_client
            linux_signatures_cache_server)
        if (_ds_sig_consumer IN_LIST DS_REGISTERED_TESTS)
            set_property(TEST ${_ds_sig_consumer} APPEND PROPERTY FIXTURES_REQUIRED signature_db)
        endif()
    endforeach()
endif()

# Every target that compiles the external admission core (or the loader) reads
# generated/BuiltinPluginIdentities.inc, produced from the packages' own
# modinfo.lua files by ds_plugin_modinfo_tool (root CMakeLists.txt).
foreach(_ds_identity_target IN ITEMS
        test_dynamic_plugin_loader
        test_external_pack_lua_io
        test_external_plugin_discovery
        test_enabled_dst_mods
        test_external_discover_gate)
    if (TARGET ${_ds_identity_target})
        target_include_directories(${_ds_identity_target} PRIVATE ${CMAKE_BINARY_DIR})
        add_dependencies(${_ds_identity_target} create_builtin_plugin_identities)
    endif ()
endforeach()
