# Shared file and configuration sources for plugin tests.
find_package(ZLIB REQUIRED)
find_path(SOL2_INCLUDE_DIRS "sol/abort.hpp")
set(EXTERNAL_PACK_CORE_SOURCES
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModinfo.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPackages.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPackFs.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPluginDiscovery.cpp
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

# Injector file hijack: the production relocation/afterload policy driven through a real C
# entry hook on the VM's stock `require` (dlopen'd, never linked). The policy TU is compiled
# in directly; the installer (InjectorFileHijackInstall.cpp) stays game-side.
if(TARGET luajit-5.1 AND TARGET ds_test_doctest)
    add_executable(test_injector_file_hijack_host
        plugin/injector_file_hijack_host.cpp
        plugin/core_vm_sdk_test_provider.cpp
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
        ${CMAKE_BINARY_DIR}/generated/sdk-providers/CoreVmSdk
        ${CMAKE_SOURCE_DIR}/3rd)
    target_compile_features(test_injector_file_hijack_host PRIVATE cxx_std_23)
    target_compile_definitions(test_injector_file_hijack_host PRIVATE NATIVE_SDK_BUILDING_COREVMSDK=1)
    if(TARGET ds_sdk_contract_CoreVmSdk)
        add_dependencies(test_injector_file_hijack_host ds_sdk_contract_CoreVmSdk)
    endif()
    target_link_libraries(test_injector_file_hijack_host PRIVATE ds_test_doctest spdlog::spdlog fast_assert fast_assert_owner Frida::Gum ${CMAKE_DL_LIBS})
    ds_add_test(offline_plugins plugin_injector_file_hijack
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
    ds_add_test(offline_plugins plugin_injector_file_hijack_puc51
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

# --- Native plugin host tests ---
set(PLUGIN_HOST_SOURCES
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginHost.cpp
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
    ${PLUGIN_HOST_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPackFs.cpp)
target_include_directories(test_plugin_host_graph PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_host_graph PRIVATE cxx_std_23)
target_compile_definitions(test_plugin_host_graph PRIVATE DS_PLUGIN_HOST_STATIC)
ds_add_test(offline_plugins plugin_host_graph COMMAND test_plugin_host_graph)

# Provider discovery is declared by plugin.json native.providers and resolved
# from the owning plugin's package directory. Runs on Windows and Linux with a
# mock NativeSdkStarter (no native SDK runtime linked).
if(DS_NATIVE_SDK_HOST_ENABLED AND TARGET ds_native_sdk_product)
    add_executable(test_plugin_host_providers
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_host_providers.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginHost.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginServices.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/GameInjectorLuaRegistry.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPackFs.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModinfo.cpp)
    target_include_directories(test_plugin_host_providers PRIVATE
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core
        ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
        ${CMAKE_BINARY_DIR}/3rd/lua51original
        ${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include
        ${CMAKE_SOURCE_DIR}/3rd/native-sdk/runtime
        ${CMAKE_SOURCE_DIR}/3rd/native-sdk/framework/include)
    target_compile_features(test_plugin_host_providers PRIVATE cxx_std_23)
    target_compile_definitions(test_plugin_host_providers PRIVATE
        DS_PLUGIN_HOST_STATIC
        DS_NATIVE_SDK_HOST_ENABLED=1)
    target_link_libraries(test_plugin_host_providers PRIVATE
        ds_test_doctest nlohmann_json::nlohmann_json native_sdk_framework)
    if (TARGET native_sdk_runtime)
        target_link_libraries(test_plugin_host_providers PRIVATE native_sdk_runtime)
    endif()
    if (TARGET liblua_static)
        target_link_libraries(test_plugin_host_providers PRIVATE liblua_static)
        add_dependencies(test_plugin_host_providers liblua_static)
    else()
        message(FATAL_ERROR "liblua_static required for test_plugin_host_providers")
    endif()
    ds_add_test(offline_plugins plugin_host_providers COMMAND test_plugin_host_providers)
endif()

add_executable(test_config_schema
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_config_schema.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_config_schema PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_config_schema PRIVATE cxx_std_23)
ds_add_test(offline_plugins config_schema COMMAND test_config_schema)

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
ds_add_test(offline_plugins config_source_whitelist COMMAND test_config_source_whitelist)

if(TARGET native_sdk_framework)
    add_executable(test_injector_host_digest
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_injector_host_digest.cpp)
    target_compile_features(test_injector_host_digest PRIVATE cxx_std_23)
    target_link_libraries(test_injector_host_digest PRIVATE native_sdk_framework)
    ds_add_test(offline_plugins injector_host_digest COMMAND test_injector_host_digest)
endif()

# Workshop layout: "<name>.pkg" twins materialized before LoadLibrary (header-only).
add_executable(test_packaged_module
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_packaged_module.cpp)
target_include_directories(test_packaged_module PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_packaged_module PRIVATE cxx_std_23)
ds_add_test(offline_plugins packaged_module COMMAND test_packaged_module)

# Lua-visible game IO: "../mods/workshop-<id>/<file>" must resolve to
# <workshop root>/<id>/<file> exactly once (da5b9f0 doubled the id).
add_executable(test_workshop_path_map
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_workshop_path_map.cpp)
target_include_directories(test_workshop_path_map PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_link_libraries(test_workshop_path_map PRIVATE ds_test_doctest)
target_compile_features(test_workshop_path_map PRIVATE cxx_std_17)
ds_add_test(offline_plugins workshop_path_map COMMAND test_workshop_path_map)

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
ds_add_test(offline_plugins config_resolve COMMAND test_config_resolve)

# Client modconfiguration precedence: saved_server, then saved, then saved_client,
# i.e. the value the mod's own Lua sees (modutil.lua:GetModConfigData without the
# local-config flag). The save parser loads Lua tables, hence the sol2/Lua deps.
add_executable(test_save_parse
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_save_parse.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/sources/SaveParse.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/util/PersistentString.cpp)
target_include_directories(test_save_parse PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${SOL2_INCLUDE_DIRS}
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_save_parse PRIVATE cxx_std_23)
target_compile_definitions(test_save_parse PRIVATE DS_PLUGIN_HOST_STATIC)
if (TARGET liblua_static)
    target_link_libraries(test_save_parse PRIVATE
        liblua_static ZLIB::ZLIB spdlog::spdlog ${CMAKE_DL_LIBS})
    add_dependencies(test_save_parse liblua_static)
else()
    message(FATAL_ERROR "liblua_static required for test_save_parse")
endif()
# ConfigSchema.cpp includes the generated src/modinfo.hpp (create_modinfo_hpp).
add_dependencies(test_save_parse create_modinfo_hpp)
ds_add_test(offline_plugins save_parse COMMAND test_save_parse)


set(PLUGIN_CONFIG_VIEW_SOURCES
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginConfigBridge.cpp
)

# ConfigView SSOT merge (BuildConfigView). Historical ctest name plugin_config_bridge
# remains as an alias so -R plugin_ still matches this gate.
add_executable(test_config_view_build
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_config_view_build.cpp
    ${PLUGIN_CONFIG_VIEW_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_config_view_build PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_config_view_build PRIVATE cxx_std_23)
target_compile_definitions(test_config_view_build PRIVATE DS_PLUGIN_HOST_STATIC)
ds_add_test(offline_plugins config_view_build COMMAND test_config_view_build)
ds_add_test(offline_plugins plugin_config_bridge COMMAND test_config_view_build)

add_executable(test_dynamic_plugin_loader
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_dynamic_plugin_loader.cpp
    ${PLUGIN_HOST_SOURCES}
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/DynamicPluginLoader.cpp
    ${EXTERNAL_PACK_CORE_SOURCES})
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
foreach(_ds_loader_fixture IN ITEMS loader_abi_current)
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
add_library(ds_loader_sdk MODULE plugin_module_fixtures/loader_sdk.c)
target_include_directories(ds_loader_sdk PRIVATE ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
set_target_properties(ds_loader_sdk PROPERTIES
    PREFIX ""
    OUTPUT_NAME "loader_sdk"
    LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:test_dynamic_plugin_loader>/loader_fixtures"
    RUNTIME_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:test_dynamic_plugin_loader>/loader_fixtures")
add_dependencies(test_dynamic_plugin_loader ds_loader_sdk)
ds_add_test(offline_plugins plugin_dynamic_loader
    COMMAND ${CMAKE_COMMAND} -E env
        $<TARGET_FILE:test_dynamic_plugin_loader> --test-case-exclude=*/sdk_partial_exits)
ds_add_test(offline_plugins plugin_sdk_partial_exit
    COMMAND ${CMAKE_COMMAND} -E env DS_TEST_PLUGIN_SDK_START=partial
        ${CMAKE_COMMAND} -DTEST_EXE=$<TARGET_FILE:test_dynamic_plugin_loader>
        -P ${CMAKE_CURRENT_SOURCE_DIR}/plugin/check_sdk_partial.cmake)

add_executable(test_plugin_path
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_path.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPath.cpp)
target_include_directories(test_plugin_path PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_path PRIVATE cxx_std_23)
target_compile_definitions(test_plugin_path PRIVATE DS_PLUGIN_HOST_STATIC)
ds_add_test(offline_plugins plugin_path COMMAND test_plugin_path)

add_executable(test_signature_mod_root
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_signature_mod_root.cpp)
target_include_directories(test_signature_mod_root PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/signature_load)
target_compile_features(test_signature_mod_root PRIVATE cxx_std_23)
ds_add_test(offline_plugins signature_mod_root COMMAND test_signature_mod_root)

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
    ds_add_test(offline_plugins signature_json_format COMMAND test_signature_json_format)
endif()


add_executable(test_injector_bootstrap
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_injector_bootstrap.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/loader/bootstrap/InjectorBootstrap.cpp)
target_include_directories(test_injector_bootstrap PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_injector_bootstrap PRIVATE cxx_std_23)
# Bootstrap must not require DONTSTARVEINJECTOR_BUILD / Gum.
ds_add_test(offline_plugins injector_bootstrap COMMAND test_injector_bootstrap)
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
ds_add_test(offline_plugins crash_sentinel COMMAND test_crash_sentinel)



# L0 lua_event bus — no hard-coded plugin DLL forwarder
add_executable(test_lua_event_bus
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_lua_event_bus.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/event/LuaEventBus.cpp)
target_include_directories(test_lua_event_bus PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_lua_event_bus PRIVATE cxx_std_23)
target_compile_definitions(test_lua_event_bus PRIVATE DS_PLUGIN_HOST_STATIC)
ds_add_test(offline_plugins lua_event_bus COMMAND test_lua_event_bus)

# Process-wide named service table (plugin → host → core.vm)
# Signature provider registration lifecycle (staging/publish, ids, versions).
add_executable(test_signature_provider_registration
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_signature_provider_registration.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginHost.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginServices.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/GameInjectorLuaRegistry.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPackFs.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_signature_provider_registration PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_signature_provider_registration PRIVATE cxx_std_23)
target_compile_definitions(test_signature_provider_registration PRIVATE DS_PLUGIN_HOST_STATIC)
add_dependencies(test_signature_provider_registration create_modinfo_hpp)
ds_add_test(offline_plugins signature_provider_registration COMMAND test_signature_provider_registration)

add_executable(test_plugin_services
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_plugin_services.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginServices.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/GameInjectorLuaRegistry.cpp)
target_include_directories(test_plugin_services PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_plugin_services PRIVATE cxx_std_23)
target_compile_definitions(test_plugin_services PRIVATE DS_PLUGIN_HOST_STATIC)
ds_add_test(offline_plugins plugin_services COMMAND test_plugin_services)

# Restricted configuration parsing (PUC 5.1).
add_executable(test_external_plugin_modinfo
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_external_plugin_modinfo.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModinfo.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPackages.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPackFs.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPath.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/ConfigSchema.cpp)
target_include_directories(test_external_plugin_modinfo PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original)
target_compile_features(test_external_plugin_modinfo PRIVATE cxx_std_23)
target_compile_definitions(test_external_plugin_modinfo PRIVATE DS_PLUGIN_HOST_STATIC)
target_link_libraries(test_external_plugin_modinfo PRIVATE nlohmann_json::nlohmann_json)
if (MSVC)
    # The test writes a UTF-8 modinfo.lua from a non-ASCII literal (zh = "客户端延迟").
    # Without /utf-8 MSVC stores the literal as cp936, whose trail bytes include
    # 0x5C, and the Lua lexer then reports "unfinished string".
    target_compile_options(test_external_plugin_modinfo PRIVATE /utf-8)
endif()
if (TARGET liblua_static)
    target_link_libraries(test_external_plugin_modinfo PRIVATE liblua_static)
    add_dependencies(test_external_plugin_modinfo liblua_static)
else()
    message(FATAL_ERROR "liblua_static required for test_external_plugin_modinfo")
endif()
# ConfigSchema.cpp includes the generated src/modinfo.hpp (create_modinfo_hpp).
add_dependencies(test_external_plugin_modinfo create_modinfo_hpp)
ds_add_test(offline_plugins external_plugin_modinfo COMMAND test_external_plugin_modinfo)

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
ds_add_test(offline_plugins external_plugin_discovery COMMAND test_external_plugin_discovery)

# Enabled DST mod enumeration (profile parse + root resolve)
add_executable(test_enabled_dst_mods
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_enabled_dst_mods.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/path/ModIdentity.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/config/sources/ModOverridesSource.cpp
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
add_dependencies(test_enabled_dst_mods create_modinfo_hpp)
ds_add_test(offline_plugins enabled_dst_mods COMMAND test_enabled_dst_mods)

ds_add_standalone_lua_test(offline_plugins config_patch_screen lua
    tests/config_patch/config_patch_screen_spec.lua)
ds_add_standalone_lua_test(offline_plugins crash_recovery lua
    tests/plugin/crash_recovery_spec.lua)
ds_add_standalone_lua_test(offline_plugins plugin_package_load lua
    tests/plugin/package_load_spec.lua)
ds_add_standalone_lua_test(offline_plugins plugin_option_bake lua
    tests/plugin/bake_plugin_options_spec.lua)
set_property(TEST plugin_option_bake PROPERTY ENVIRONMENT "BAKE_PLUGIN_OPTIONS_AS_MODULE=1")

# Targets that compile the external-pack core list include ConfigSchema.cpp, which
# includes the generated src/modinfo.hpp (create_modinfo_hpp).
foreach(_ext_tgt test_external_plugin_discovery test_external_discover_gate
                  test_external_pack_lua_io test_dynamic_plugin_loader)
    if (TARGET ${_ext_tgt})
        add_dependencies(${_ext_tgt} create_modinfo_hpp)
    endif()
endforeach()

# Ensure generated modinfo.hpp exists before compiling ConfigSchema.cpp.
foreach(_ds_cfg_tgt IN LISTS DS_CONFIG_SCHEMA_TARGETS)
    if (TARGET ${_ds_cfg_tgt})
        add_dependencies(${_ds_cfg_tgt} create_modinfo_hpp)
    endif()
endforeach()
