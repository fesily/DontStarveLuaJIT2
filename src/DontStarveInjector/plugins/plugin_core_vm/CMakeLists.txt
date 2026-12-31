# core.vm — optional Host plugin id core.vm + pure VM libs staged by stage_core_vm_deps.cmake. All platforms.
# Gum symbols from Frida::Gum shared (linked explicitly on this gum-using plugin).
#
# Layout (design 2026-08-10):
#   signature_load/ → STATIC ds_signature
#   io/             → gameio (SDK integration belongs to the host)
#   game/           → VM contexts + Replace + switch (files land in later tasks)
#   injector/       → GameInjector open
#   event/          → LuaEventBus
#   optional/       → debugger / fake
# External pure VM libs: lua51DS / lua51DS_gengc / lua51Original (Mod/deps) — not plugins.

set(PLUGIN_CORE_VM_DIR ${CMAKE_CURRENT_SOURCE_DIR})

add_subdirectory(signature_load)
if (TARGET stage_lua51_training)
    add_dependencies(ds_signature stage_lua51_training)
endif()

add_custom_command(OUTPUT ${PLUGIN_CORE_VM_DIR}/injector/GameLuaInjectFramework.c
        COMMAND ${PYTHON_EXECUTABLE_NAME} "${PROJECT_SOURCE_DIR}/tools/lua2c.py"
                "${PLUGIN_CORE_VM_DIR}/injector/GameLuaInjectFramework.lua"
                "${PLUGIN_CORE_VM_DIR}/injector/GameLuaInjectFramework.c"
        DEPENDS ${PLUGIN_CORE_VM_DIR}/injector/GameLuaInjectFramework.lua
        WORKING_DIRECTORY ${PLUGIN_CORE_VM_DIR}/injector
)
add_custom_target(GameLuaInjectFramework DEPENDS ${PLUGIN_CORE_VM_DIR}/injector/GameLuaInjectFramework.c)

# The one Lua entry runner is embedded like the framework: the game VM compiles it
# itself, so it never depends on the engine's mod loader reaching a file path.
add_custom_command(OUTPUT ${PLUGIN_CORE_VM_DIR}/injector/PluginPackageLoader.c
        COMMAND ${PYTHON_EXECUTABLE_NAME} "${PROJECT_SOURCE_DIR}/tools/lua2c.py"
                "${PROJECT_SOURCE_DIR}/Mod/plugins/package_load.lua"
                "${PLUGIN_CORE_VM_DIR}/injector/PluginPackageLoader.c"
        DEPENDS ${PROJECT_SOURCE_DIR}/Mod/plugins/package_load.lua
        WORKING_DIRECTORY ${PLUGIN_CORE_VM_DIR}/injector
)
add_custom_target(PluginPackageLoader DEPENDS ${PLUGIN_CORE_VM_DIR}/injector/PluginPackageLoader.c)

set(LUA_SURFACE_SOURCE "${PROJECT_SOURCE_DIR}/Mod/scripts/luajit_surface.lua")
set(LUA_SURFACE_EMBEDDED "${CMAKE_CURRENT_BINARY_DIR}/LuaJitSurface.inc")
add_custom_command(OUTPUT "${LUA_SURFACE_EMBEDDED}"
    COMMAND ${PYTHON_EXECUTABLE_NAME} "${PROJECT_SOURCE_DIR}/tools/lua2c.py"
            "${LUA_SURFACE_SOURCE}" "${LUA_SURFACE_EMBEDDED}"
    DEPENDS "${LUA_SURFACE_SOURCE}" "${PROJECT_SOURCE_DIR}/tools/lua2c.py"
    VERBATIM)

# --- I/O face (same MODULE, grouped under io/) ---
set(PLUGIN_CORE_VM_IO_SOURCES
    io/gameio.cpp
    ${DONTSTARVEINJECTOR_UTIL_DIR}/lua_io2.cpp
    ${DONTSTARVEINJECTOR_UTIL_DIR}/zipfile.cpp
)

set(PLUGIN_CORE_VM_GAME_SOURCES
    game/GameLuaContext.cpp
    game/GameLuaContextGame.cpp
    game/GameLuaContextJit.cpp
    game/GameLuaContextLua51.cpp
    game/CfunctionHook.cpp
    game/PrivateLuaRegistry.cpp
    game/InjectorFileHijack.cpp
    game/InjectorFileHijackInstall.cpp
    game/VmSwitch.cpp
    game/ReplaceLuaModule.cpp
    game/GameDbgExports.cpp
)
set(PLUGIN_CORE_VM_INJECTOR_SOURCES
    injector/GameLuaModule.cpp
    injector/GameLuaInjectFramework.c
    injector/PluginPackageLoader.c
    injector/GameInjectorApply.cpp
    injector/PluginStageDispatch.cpp
    injector/PluginHostRef.cpp
)
set(PLUGIN_CORE_VM_EVENT_SOURCES
    event/LuaEventBus.cpp
)
set(PLUGIN_CORE_VM_OPTIONAL_SOURCES
    optional/lua_debugger_helper.cpp
    optional/lua_fake.cpp
)
set(PLUGIN_CORE_VM_ENTRY_SOURCES
    plugin_core_vm.cpp
)
set(PLUGIN_CORE_VM_SOURCES
    ${PLUGIN_CORE_VM_ENTRY_SOURCES}
    ${PLUGIN_CORE_VM_GAME_SOURCES}
    ${PLUGIN_CORE_VM_INJECTOR_SOURCES}
    ${PLUGIN_CORE_VM_EVENT_SOURCES}
    ${PLUGIN_CORE_VM_OPTIONAL_SOURCES}
    ${PLUGIN_CORE_VM_IO_SOURCES}
)
if (MSVC)
    list(APPEND PLUGIN_CORE_VM_SOURCES GameLua.def)
endif()

ds_add_dynamic_plugin(plugin_core_vm ${PLUGIN_CORE_VM_SOURCES} "${LUA_SURFACE_EMBEDDED}")
ds_sdk_link_contracts(plugin_core_vm DstSDK InjectorHost CoreVmSdk)

target_include_directories(plugin_core_vm PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(plugin_core_vm GameLuaInjectFramework PluginPackageLoader create_missfuncs)
if (TARGET luajit-5.1)
    add_dependencies(plugin_core_vm luajit-5.1)
    set(LUAJIT_SUPPORT_DIR "${PROJECT_BINARY_DIR}/3rd/luajit/variants/default")
    add_custom_command(TARGET plugin_core_vm POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${LUAJIT_SUPPORT_DIR}/jit" "$<TARGET_FILE_DIR:plugin_core_vm>/scripts/jit"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${LUAJIT_SUPPORT_DIR}/vmdef.lua" "$<TARGET_FILE_DIR:plugin_core_vm>/scripts/jit/vmdef.lua"
        VERBATIM)
endif ()

target_link_libraries(plugin_core_vm PRIVATE
    ds_signature
    # Header-only view of 3rd/fast_assert (game/PrivateLuaRegistry.cpp). The
    # implementation is owned and exported by Injector, which this plugin
    # already links (ds_add_dynamic_plugin), so nothing is compiled twice.
    fast_assert
    spdlog::spdlog
    nlohmann_json::nlohmann_json
    function_relocation
    range-v3::meta range-v3::concepts range-v3::range-v3
    ZLIB::ZLIB
    libzip::zip
    SLikeNet
)
target_compile_definitions(plugin_core_vm PRIVATE
    SPDLOG_COMPILED_LIB
    SPDLOG_FMT_EXTERNAL
    DS_INJECTOR_CONSUMER=1
    DS_CORE_VM_BUILD=1
)
if (MSVC)
    target_compile_definitions(plugin_core_vm PRIVATE SUPPORT_PROGRESS)
endif()

target_include_directories(plugin_core_vm PRIVATE
    ${DONTSTARVEINJECTOR_ROOT}
    ${PLUGIN_CORE_VM_DIR}
    ${PLUGIN_CORE_VM_DIR}/io
    ${FRIDA_GUM_INCLUDE_DIR}
    ${FUNCTION_RELOCATION_INCLUDE_DIR}
    ${SOL2_INCLUDE_DIRS}
    ${LUAJIT_INCLUDE_DIR}
    ${PLF_HIVE_INCLUDE_DIRS}
    ${PROJECT_SOURCE_DIR}/3rd
)


# Consumers (lagcomp, profiler, Injector) need GameLua.hpp + signature headers.
target_include_directories(Injector PUBLIC
    ${PLUGIN_CORE_VM_DIR}
    ${PLUGIN_CORE_VM_DIR}/signature_load
    ${PLUGIN_CORE_VM_DIR}/io)

# Optional fake-API trampolines (lua_fake.cpp) — parent option ENABLE_FAKE_API.
if (ENABLE_FAKE_API)
    target_compile_definitions(plugin_core_vm PRIVATE ENABLE_FAKE_API)
endif()
if (ENABLE_ONLY_LUA51)
    target_compile_definitions(plugin_core_vm PRIVATE ENABLE_ONLY_LUA51)
endif()
if (DS_PUC_ONLY)
    target_compile_definitions(plugin_core_vm PRIVATE DS_PUC_ONLY=1)
endif ()

# Build-tree stage: lua51* under Injector/deps; require Mod/signatures_*.json present.
# Package install: lua51* → Mod/deps, signatures → Mod/ root.
add_custom_command(TARGET plugin_core_vm POST_BUILD
    COMMAND ${CMAKE_COMMAND}
        "-DDS_OUT=$<TARGET_FILE_DIR:Injector>/deps"
        "-DDS_CFG=$<CONFIG>"
        "-DDS_SOURCE_DIR=${CMAKE_SOURCE_DIR}"
        "-DDS_BINARY_DIR=${CMAKE_BINARY_DIR}"
        "-DDS_TRAINING_LIBRARY=${LUA_LIBRARIES_PATH}"
        "-DDS_PUC_ONLY=${DS_PUC_ONLY}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/stage_core_vm_deps.cmake"
    COMMENT "stage core.vm lua into Injector/deps; require Mod/signatures_*.json"
    VERBATIM)
