option(ENABLE_FAKE_API "check inejctor hook lua func" OFF)
option(ENABLE_ONLY_LUA51 "load lua51.dll" OFF)
option(ENABLE_USE_LISTENER "use api listener" OFF)
option(ENABLE_STEAM_SUPPORT "Enable Steam support" ON)

set(SOURCES
        DontStarveInjector.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/FastHook.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/inlinehook.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/platform.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/gum_platform.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/module.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/lua51_object.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/PersistentString.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/GamePaths.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/Unsafedata.cpp
        config/ConfigSession.cpp
        GameRuntimeApis.cpp
        config/sources/LuajitConfigFile.cpp
        game_info.cpp
        sdk/steam/Workshop.cpp
        config/InjectorHostConfig.cpp
        core/PluginHost.cpp
        core/PluginServices.cpp
        core/GameInjectorLuaRegistry.cpp
        core/SignatureManager.cpp
        core/InjectorSignatures.cpp
        core/InjectorProviderRegistration.cpp
        config/ConfigSchema.cpp
        config/CascadeEngine.cpp
        config/ConfigResolve.cpp
        config/path/ConfigPaths.cpp
        config/path/OwnerDirs.cpp
        config/path/ModIdentity.cpp
        config/sources/ModinfoDefaultSource.cpp
        config/sources/LuajitConfigSource.cpp
        config/sources/SaveFileSource.cpp
        config/sources/ModOverridesSource.cpp
        config/sources/EnvOrCmdSource.cpp
        config/sources/SaveParse.cpp
        core/PluginConfigBridge.cpp
        core/DynamicPluginLoader.cpp
        core/PluginPath.cpp
        core/CoreVmBootstrap.cpp
        core/PluginModinfo.cpp
        core/PluginPackages.cpp
        core/ExternalPackFs.cpp
        core/EnabledDstMods.cpp
)

# Allocator shim: one portable kernel plus the platform backend (core/alloc/).
list(APPEND SOURCES core/alloc/AllocShim.cpp)
if (WIN32)
    list(APPEND SOURCES core/alloc/backend_win.cpp)
elseif (APPLE)
    list(APPEND SOURCES core/alloc/backend_macho.cpp)
else ()
    list(APPEND SOURCES core/alloc/backend_elf.cpp)
endif ()


if (ENABLE_STEAM_SUPPORT)
    list(APPEND SOURCES sdk/steam/Steam.cpp)
    find_package(Steam REQUIRED)
endif ()

# GameForkSave lives in plugin_save_fork (all platforms). Gum is Frida::Gum shared.

find_package(libzip CONFIG REQUIRED)
find_package(ZLIB REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(spdlog CONFIG REQUIRED)
find_package(range-v3 CONFIG REQUIRED)
find_package(Tracy CONFIG REQUIRED)
find_package(mimalloc CONFIG REQUIRED)
find_package(Threads REQUIRED)
# POSIX preload stub: a MI_OVERRIDE=ON archive, kept separate from the
# MI_OVERRIDE=OFF one the Windows CRT shim consumes. Linux links the archive
# directly; macOS force-loads it so the __DATA,__interpose table is present.
if (UNIX)
    find_library(DS_MIMALLOC_OVERRIDE_LIBRARY NAMES mimalloc-override)
    if (NOT DS_MIMALLOC_OVERRIDE_LIBRARY)
        message(FATAL_ERROR "mimalloc-override static archive is required for the POSIX InjectorStub")
    endif()
endif ()
find_package(Boost REQUIRED COMPONENTS pfr)
find_package(slikenet CONFIG REQUIRED)
# SLikeNet find_dependency(OpenSSL): vcpkg MODULE pins a single debug/lib
# IMPORTED_LOCATION on multi-config → RPATH cycle with libzip's lib/ vs debug/lib.
include(DsFixOpenSSLMultiConfig)
ds_fix_openssl_multiconfig()

find_path(SOL2_INCLUDE_DIRS "sol/abort.hpp")
find_path(PLF_HIVE_INCLUDE_DIRS "plf_hive.h")

if (WIN32)
    find_package(unofficial-angle REQUIRED MODULE)
endif()

set(CMAKE_SKIP_BUILD_RPATH  FALSE)
set(CMAKE_BUILD_WITH_INSTALL_RPATH FALSE)
# Never bake host absolute link dirs into installed RUNPATH (breaks other machines).
# Portable layout uses INSTALL_RPATH=$ORIGIN[/deps|/../lib] + staged Mod/deps.
set(CMAKE_INSTALL_RPATH_USE_LINK_PATH FALSE)

# PUC 5.1 dump service (DS: real Lua 5.1 string.dump for mods). Private static
# library: it owns the second PUC 5.1 state per call, so the game VM never links a
# PUC runtime and only ever sees the POD ABI in 3rd/luajit/src/lua_ds_pucdump.h.
add_library(ds_puc51_dump STATIC core/LuaPucDumpService.cpp)
set_target_properties(ds_puc51_dump PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(ds_puc51_dump PRIVATE
    # PUC 5.1 internal headers first: lobject.h/lstate.h/lundump.h must resolve to
    # the 3rd/lua51original tree, never to the LuaJIT one.
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original
    ${CMAKE_CURRENT_SOURCE_DIR}
    # ABI header only (lua_ds_pucdump.h); it defines no lua_* type. Kept PRIVATE:
    # Injector compiles against 3rd/lua51original and must not gain a LuaJIT
    # include path (it would resolve lualib.h/luaconf.h to the other VM).
    ${PROJECT_SOURCE_DIR}/3rd/luajit/src
)
target_compile_features(ds_puc51_dump PRIVATE cxx_std_23)
if (NOT MSVC)
    set_target_properties(ds_puc51_dump PROPERTIES CXX_VISIBILITY_PRESET hidden)
endif ()
if (TARGET liblua_static)
    target_link_libraries(ds_puc51_dump PRIVATE liblua_static)
    add_dependencies(ds_puc51_dump liblua_static)
else()
    message(FATAL_ERROR "liblua_static (3rd/lua51original) required for ds_puc51_dump")
endif ()

add_library(Injector SHARED ${SOURCES})
target_link_libraries(Injector PRIVATE ds_puc51_dump)
if (MSVC)
    target_compile_definitions(Injector PRIVATE SUPPORT_PROGRESS)
endif()
target_compile_definitions(Injector PRIVATE MOD_VERSION="${CMAKE_PROJECT_VERSION}")
target_compile_definitions(Injector PRIVATE DONTSTARVEINJECTOR_BUILD)
target_include_directories(Injector PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

# fast_assert implementation: the Injector is its single owner in this process
# (fast_assert_owner is compiled with FAST_ASSERT_BUILD, so every entry point is
# dllexport / visibility("default") here). Plugins link only the header-only
# `fast_assert` view and import the code through Injector's import library /
# DT_NEEDED — same arrangement as core/PluginPath.
target_link_libraries(Injector PRIVATE fast_assert fast_assert_owner)

if (ENABLE_STEAM_SUPPORT)
    target_compile_definitions(Injector PRIVATE ENABLE_STEAM_SUPPORT)
    target_include_directories(Injector PRIVATE ${STEAM_INCLUDE_DIR} ${STEAM_SDK_INCLUDE_DIR})
    target_link_libraries(Injector PRIVATE ${STEAM_LIBRARIES})
endif()

# Portable: only the loader-relative token (no host abs paths). BUILD==INSTALL so
# RPATH_CHANGE works. Local debug: stage deps into Mod/deps (cmake --install) or
# set LD_LIBRARY_PATH / DYLD_LIBRARY_PATH.
if (APPLE)
    set(DS_LOADER_DIR "@loader_path")
    # The Steam SDK dylib records @loader_path/libsteam_api.dylib; for the
    # mod-root Injector that means "next to the mod", where nothing ships it, and
    # a second copy would give the process two Steam API states. The game's own
    # copy lives in <app>/Contents/Library, i.e. @executable_path/../Library.
    # BUILD_RPATH additionally carries the Steam SDK directory: the POST_BUILD rewrite below
    # turns the dependency into @rpath/libsteam_api.dylib, and CMake does not add a linked
    # dylib's own directory to the build tree, which left the build-tree module unloadable.
    set(_ds_steam_rpath "")
    if (STEAM_LIBRARIES)
        get_filename_component(_ds_steam_dir "${STEAM_LIBRARIES}" DIRECTORY)
        set(_ds_steam_rpath "${_ds_steam_dir}")
    endif()
    set_target_properties(Injector PROPERTIES
        INSTALL_RPATH "${DS_LOADER_DIR}/deps;@executable_path/../Library"
        BUILD_RPATH "${DS_LOADER_DIR}/deps;${_ds_steam_rpath}")
    add_custom_command(TARGET Injector POST_BUILD
        COMMAND /usr/bin/install_name_tool
            -change "@loader_path/libsteam_api.dylib" "@rpath/libsteam_api.dylib"
            "$<TARGET_FILE:Injector>"
        VERBATIM)
else()
    set(DS_LOADER_DIR "$ORIGIN")
    set_target_properties(Injector PROPERTIES
        INSTALL_RPATH "${DS_LOADER_DIR}/deps"
        BUILD_RPATH "${DS_LOADER_DIR}/deps"
    )
endif()

add_dependencies(Injector create_missfuncs)
add_dependencies(Injector create_modinfo_hpp)
target_include_directories(Injector PRIVATE ${CMAKE_BINARY_DIR})

target_include_directories(Injector PRIVATE ${SOL2_INCLUDE_DIRS})
target_include_directories(Injector PUBLIC ${FRIDA_GUM_INCLUDE_DIR})
target_link_libraries(Injector PRIVATE Frida::Gum)

target_link_libraries(Injector PRIVATE Boost::pfr)
target_link_libraries(Injector PRIVATE libzip::zip)
target_link_libraries(Injector PRIVATE ZLIB::ZLIB)
target_link_libraries(Injector PRIVATE nlohmann_json::nlohmann_json)
target_link_libraries(Injector PRIVATE spdlog::spdlog)
target_link_libraries(Injector PRIVATE range-v3::meta range-v3::concepts range-v3::range-v3)
target_link_libraries(Injector PRIVATE SLikeNet)
target_include_directories(Injector PRIVATE ${PLF_HIVE_INCLUDE_DIRS})
# The shim calls mi_* directly, so mimalloc must be a static library: a mimalloc
# DLL would either be missing from Mod/deps or expose a second, foreign heap.
get_target_property(_mi_type mimalloc-static TYPE)
if (NOT _mi_type STREQUAL "STATIC_LIBRARY")
    message(FATAL_ERROR "mimalloc-static must be STATIC_LIBRARY, got '${_mi_type}'")
endif()
target_link_libraries(Injector PRIVATE mimalloc-static)
unset(_mi_type)
if (NOT DISABLE_TRACY_FUTURE)
    target_link_libraries(Injector PRIVATE Tracy::TracyClient)
else()
    target_compile_definitions(Injector PRIVATE DISABLE_TRACY_FUTURE)
endif()
target_link_libraries(Injector PRIVATE function_relocation)

if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    # The DST Linux client indirect-calls through .plt.sec (IBT), so the shim entries
    # it reaches must begin with ENDBR64.
    set_source_files_properties(core/alloc/AllocShim.cpp PROPERTIES COMPILE_OPTIONS "-fcf-protection=branch")
endif ()
# Fixed-signature machinery (shared, global-state-free): the Manager is the only
# runtime registry, this lib supplies scan/cache/runner primitives.
target_link_libraries(Injector PRIVATE ds_signature_provider)
target_include_directories(Injector PUBLIC ${FUNCTION_RELOCATION_INCLUDE_DIR})

# L0 config cascade (save write-back + stock sol2) uses a dedicated PUC
# Lua 5.1 VM (3rd/lua51original → liblua_static). Do NOT link game LuaJIT here:
# core.vm owns the game VM; sol in GameLuaModule is GameDbg-specialized and lives
# only in plugin_core_vm.
#
# Headers: PRIVATE 3rd/lua51original so Injector TUs (sol cascade
# incomplete type) see stock lua.h — not LUAJIT_INCLUDE_DIR (that stays on core.vm).
target_include_directories(Injector PRIVATE
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original  # generated luaconf.h if needed
)
# Prefer build-tree include for configured luaconf.h
if (TARGET liblua_static)
    # PRIVATE static embed: cascade-only VM. Symbols must not export from Injector
    # (liblua_static is built with hidden visibility on ELF).
    target_link_libraries(Injector PRIVATE liblua_static)
    add_dependencies(Injector liblua_static)
    if (NOT MSVC AND NOT APPLE)
        # Defense in depth: do not re-export static lib symbols from Injector.so
        # (--exclude-libs is GNU ld only; on Darwin liblua_static is already
        # compiled with -fvisibility=hidden, which Mach-O honors).
        target_link_options(Injector PRIVATE "-Wl,--exclude-libs,ALL")
    endif()
else()
    message(FATAL_ERROR "liblua_static (3rd/lua51original) required for L0 config cascade")
endif()

# Optional legacy switches: macros only — do not re-link game JIT into L0.
if (ENABLE_ONLY_LUA51)
    target_compile_definitions(Injector PUBLIC ENABLE_ONLY_LUA51)
endif ()
if (ENABLE_FAKE_API)
    target_compile_definitions(Injector PUBLIC ENABLE_FAKE_API)
    target_include_directories(Injector PRIVATE ${LUA_INCLUDE_DIR})
endif ()
if (ENABLE_USE_LISTENER)
    target_compile_definitions(Injector PUBLIC ENABLE_USE_LISTENER)
endif ()

if (MSVC)
    target_link_options(Injector PUBLIC "/NODEFAULTLIB:LIBCMT")
endif ()

# Package layout (mod-local Injector bootstrap):
# - Real Injector installs to Mod root (all platforms): Mod root (.)/
#   e.g. Mod/Injector.dll, Mod/libInjector.so, Mod/libInjector.dylib
# - Thin shell only under bin64/<plat>/ under Mod:
#     Windows: Winmm.dll
#     Linux:   lib64/libInjector.so stub (game PRELOAD)
#     macOS:   shell/libInjector.dylib stub
# - plugins → Mod/plugins; deps → Mod/deps
# - game bin64 never receives real Injector / plugins / deps
install(TARGETS Injector
    RUNTIME DESTINATION . COMPONENT injector
    LIBRARY DESTINATION . COMPONENT injector)

if (DEFINED FRIDA_GUM_RUNTIME)
    install(FILES "${FRIDA_GUM_RUNTIME}" DESTINATION deps COMPONENT deps)
endif()

if (WIN32)
    set(_ds_angle_bin "${PROJECT_SOURCE_DIR}/3rd/angle/win64/bin")
    set(_ds_angle_deps "")
    # Canonical shared ANGLE names (optional helpers / tools).
    foreach(_ds_angle_dll IN ITEMS libGLESv2.dll libEGL.dll vulkan-1.dll)
        if (EXISTS "${_ds_angle_bin}/${_ds_angle_dll}")
            list(APPEND _ds_angle_deps "${_ds_angle_bin}/${_ds_angle_dll}")
        endif()
    endforeach()
    # Sideload pair for runtime rebind (unique basenames; avoid game-resident collision).
    foreach(_ds_angle_dll IN ITEMS ds_GLESv2.dll ds_libEGL.dll)
        if (EXISTS "${_ds_angle_bin}/${_ds_angle_dll}")
            list(APPEND _ds_angle_deps "${_ds_angle_bin}/${_ds_angle_dll}")
        endif()
    endforeach()
    if (_ds_angle_deps)
        install(FILES ${_ds_angle_deps} DESTINATION deps COMPONENT deps)
    endif()
endif()

add_subdirectory(loader/bootstrap)

# POSIX game-side shell (libInjector.so/.dylib). Windows uses Winmm.
# Thin shell only: injector_bootstrap + libdl. No vcpkg/third-party shared libs.
# OUTPUT_NAME Injector → libInjector.*; dual destinations:
#   real Injector → package root (mod root)
#   stub          → lib64/ (Linux) or shell/ (macOS)
if (NOT WIN32)
    add_library(InjectorStub SHARED
        ${DONTSTARVEINJECTOR_ROOT}/loader/injector_stub.cpp)
    target_link_libraries(InjectorStub PRIVATE injector_bootstrap ${CMAKE_DL_LIBS})
    if (UNIX)
        # The stub is the preload object, so its allocator definitions must be
        # the process-wide ones. Linux uses direct symbol definitions; macOS
        # uses mimalloc's __DATA,__interpose table, which requires loading every
        # object from the archive (-force_load) instead of --undefined=malloc.
        target_link_libraries(InjectorStub PRIVATE Threads::Threads)
        if (APPLE)
            target_link_options(InjectorStub PRIVATE
                "LINKER:-force_load,${DS_MIMALLOC_OVERRIDE_LIBRARY}")
        else ()
            target_link_libraries(InjectorStub PRIVATE
                "${DS_MIMALLOC_OVERRIDE_LIBRARY}")
            target_link_options(InjectorStub PRIVATE "LINKER:--undefined=malloc")
        endif ()
    endif ()
    target_include_directories(InjectorStub PRIVATE ${DONTSTARVEINJECTOR_ROOT})
    target_compile_features(InjectorStub PRIVATE cxx_std_23)
    set_target_properties(InjectorStub PROPERTIES
        OUTPUT_NAME "Injector"
        PREFIX "lib"
        # Keep build-tree stub separate from real Injector output dir.
        LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:Injector>/stub"
        # The shell and the real Injector are two modules that both include the bootstrap
        # headers (`kModFolderAliases`, marker names, ...). GCC emits namespace-scope
        # `inline constexpr` objects as STB_GNU_UNIQUE, and the dynamic linker unifies them by
        # name: the PRELOADed shell is loaded first, so a stale shell (built before the array
        # grew) would serve its shorter object to the real module's longer range-for, reading
        # past it. Hidden visibility + no-unique give each module its own copy instead.
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
    )
    if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        # STB_GNU_UNIQUE only exists in ELF; clang on Darwin rejects the flag.
        target_compile_options(InjectorStub PRIVATE -fno-gnu-unique)
    endif()
    # The shell keeps its file name (the game PRELOADs bin64/lib64/libInjector.so)
    # but must NOT advertise the real module's SONAME: the loader matches a
    # plugin's DT_NEEDED "libInjector.so" against already-loaded objects by that
    # name first, and with plugins loaded RTLD_LOCAL it would bind them to the
    # stub (which exports none of the DS_* API) instead of resolving the real
    # injector from the plugin's RUNPATH ($ORIGIN/../.. = mod root).
    # -Wl,-soname does not work here: CMake emits its own soname flag after the
    # target link options, so the only effective switch is NO_SONAME.
    set_target_properties(InjectorStub PROPERTIES NO_SONAME TRUE)
    if (UNIX AND NOT APPLE)
        # Game PRELOAD path is bin64/lib64; package mirror under bin64/<plat>/lib64
        install(TARGETS InjectorStub LIBRARY DESTINATION "${DS_INSTALL_SHELL_DIR}/lib64" COMPONENT injector_shell)
    else()
        # macOS: do not install stub next to real libInjector.dylib at package root.
        install(TARGETS InjectorStub LIBRARY DESTINATION "${DS_INSTALL_SHELL_DIR}/shell" COMPONENT injector_shell)
    endif()
endif()

if (WIN32)
    add_subdirectory(loader)
endif ()

add_subdirectory(util)

# Dynamic plugin modules (Phase B). Build-tree output under Injector/plugins/<name>/;
# install to Mod/plugins/<name>/.
# Each plugin owns plugins/<name>/CMakeLists.txt; this file only defines the
# shared helper and orchestrates add_subdirectory.
#
# Install / package policy:
# - plugin package → plugins/<name>/  (DLL + modinfo/modmain/scripts)
# - shared runtimes + lua51* + signatures → deps/
# - Injector → Mod root (.); shell → bin64/<platform> under Mod
# - GAME_INSTALL_PREFIX: shell only; never plugin packages into game bin64

# Stage each target's manifest, options and Lua files next to its module.
function(ds_stage_plugin_package name source_dir has_native)
    set(_src_modinfo "${source_dir}/modinfo.lua")
    if (NOT EXISTS "${_src_modinfo}")
        message(FATAL_ERROR "package ${name}: missing ${_src_modinfo}")
    endif ()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_src_modinfo}")

    set(_stage_dir "$<TARGET_FILE_DIR:Injector>/plugins/${name}")
    file(GENERATE OUTPUT "${_stage_dir}/modinfo.lua" INPUT "${_src_modinfo}")
    install(FILES "${_stage_dir}/modinfo.lua"
        DESTINATION plugins/${name}
        COMPONENT plugins)

    if (EXISTS "${source_dir}/plugin.json")
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source_dir}/plugin.json")
        file(GENERATE OUTPUT "${_stage_dir}/plugin.json" INPUT "${source_dir}/plugin.json")
        install(FILES "${_stage_dir}/plugin.json" DESTINATION plugins/${name} COMPONENT plugins)
    else()
        message(FATAL_ERROR "package ${name}: missing ${source_dir}/plugin.json")
    endif ()

    set(_src_modmain "${source_dir}/modmain.lua")
    if (EXISTS "${_src_modmain}")
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_src_modmain}")
        file(GENERATE OUTPUT "${_stage_dir}/modmain.lua" INPUT "${_src_modmain}")
        install(FILES "${_stage_dir}/modmain.lua"
            DESTINATION plugins/${name}
            COMPONENT plugins)
    elseif (NOT has_native)
        message(FATAL_ERROR
            "package ${name}: a Lua-only package needs ${_src_modmain} as its entry.")
    endif ()

    file(GLOB _pkg_scripts CONFIGURE_DEPENDS "${source_dir}/scripts/*.lua")
    foreach(_script IN LISTS _pkg_scripts)
        get_filename_component(_script_name "${_script}" NAME)
        file(GENERATE OUTPUT "${_stage_dir}/scripts/${_script_name}" INPUT "${_script}")
        install(FILES "${_stage_dir}/scripts/${_script_name}"
            DESTINATION plugins/${name}/scripts
            COMPONENT plugins)
    endforeach ()
endfunction()

function(ds_add_dynamic_plugin name)
    add_library(${name} MODULE ${ARGN})
    # Plugin dir (CMAKE_CURRENT_SOURCE_DIR when called from plugins/<name>/)
    # plus Injector root so "config/InjectorHostConfig.hpp", "util/...", "core/..." resolve.
    target_include_directories(${name} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${DONTSTARVEINJECTOR_ROOT}
        ${DONTSTARVEINJECTOR_UTIL_DIR}
        ${PROJECT_SOURCE_DIR}/src/SignatureProvider)
    target_compile_features(${name} PRIVATE cxx_std_23)
    target_link_libraries(${name} PRIVATE Injector)
    if (APPLE)
        # Plugins call DS_LUAJIT_* entry points that live in the host module /
        # other plugins and are resolved from the loaded process (ELF shared
        # objects allow that by default; MH_BUNDLE defaults to -undefined error).
        target_link_options(${name} PRIVATE "LINKER:-undefined,dynamic_lookup")
        # The Apple-facing loaders (CoreVmBootstrap::kCoreVmModuleName,
        # DynamicPluginLoader::plugin_module_extension, PackagedModule
        # kPlatformModuleSuffix, ExternalPluginDiscovery) all spell the module
        # suffix ".dylib"; CMake's MODULE default on Apple is the ELF ".so",
        # which the core.vm bootstrap never looks for.
        set_target_properties(${name} PROPERTIES SUFFIX ".dylib")
    endif()
    # Multi-config generators (Ninja Multi-Config / VS) need per-config props;
    # bare RUNTIME_OUTPUT_DIRECTORY alone can leave stale flat plugins/plugin_*.dll.
    # plugins/<name>/plugin.so → deps is <loader>/../../deps (portable, no host paths).
    # ELF spells the loader-relative token $ORIGIN, Mach-O spells it @loader_path.
    # ELF also packs a run-path into one ":"-joined string, while each Mach-O
    # LC_RPATH takes a single path, i.e. the property has to be a real list.
    if (APPLE)
        set(_ds_plugin_loader "@loader_path")
        set(_ds_plugin_rpath "${_ds_plugin_loader}/../..;${_ds_plugin_loader}/../../deps")
    else()
        set(_ds_plugin_loader "$ORIGIN")
        set(_ds_plugin_rpath "${_ds_plugin_loader}/../..:${_ds_plugin_loader}/../../deps")
    endif()
    set_target_properties(${name} PROPERTIES
        PREFIX ""
        OUTPUT_NAME "${name}"
        # loader/../.. first: plugins DT_NEEDED libInjector.so, and that module
        # lives at the mod root (deps/ only carries third-party + the VM).
        INSTALL_RPATH "${_ds_plugin_rpath}"
        BUILD_RPATH "${_ds_plugin_rpath}"
        RUNTIME_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        ARCHIVE_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        LIBRARY_OUTPUT_DIRECTORY_DEBUG "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        LIBRARY_OUTPUT_DIRECTORY_RELEASE "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        LIBRARY_OUTPUT_DIRECTORY_RELWITHDEBINFO "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        LIBRARY_OUTPUT_DIRECTORY_MINSIZEREL "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        ARCHIVE_OUTPUT_DIRECTORY_DEBUG "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        ARCHIVE_OUTPUT_DIRECTORY_RELEASE "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        ARCHIVE_OUTPUT_DIRECTORY_RELWITHDEBINFO "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
        ARCHIVE_OUTPUT_DIRECTORY_MINSIZEREL "$<TARGET_FILE_DIR:Injector>/plugins/${name}"
    )
    # Package-local only (COMPONENT plugins). Not part of game bin64 deploy.
    # MODULE targets cannot take RUNTIME_DEPENDENCY_SET; third-party shared
    # ports are staged into Mod/deps via install(CODE)+GET_RUNTIME_DEPENDENCIES
    # below. VCPKG_APPLOCAL_DEPS is OFF so nothing is dumped next to plugin_*.
    install(TARGETS ${name}
        RUNTIME DESTINATION plugins/${name} COMPONENT plugins
        LIBRARY DESTINATION plugins/${name} COMPONENT plugins
        ARCHIVE DESTINATION plugins/${name} COMPONENT plugins)

    # Manifest + Lua face, staged next to the module (see ds_stage_plugin_package).
    ds_stage_plugin_package(${name} "${CMAKE_CURRENT_SOURCE_DIR}" TRUE)
endfunction()


# Lua-only packages: no module, same package layout/staging/install rules.
add_subdirectory(plugins/plugin_jit_tailcall)
add_subdirectory(plugins/plugin_jit_runtime)

# Always-on / cross-platform plugins. Gum only for plugins that call gum/cs.
add_subdirectory(plugins/plugin_dummy)
add_subdirectory(plugins/plugin_save_fork)
add_subdirectory(plugins/plugin_core_vm)
target_link_libraries(plugin_core_vm PRIVATE Frida::Gum)

# Gum plugins link Frida::Gum shared directly (no Injector re-export; selective).
# Stage layout is platform-agnostic (3rd/frida-gum/<plat>/lib + Frida::Gum).
# Design 2026-08-07: enable on POSIX once the shared stage is present — do not
# skip solely for missing Injector re-export.
set(_ds_gum_stage_ok FALSE)
if (TARGET Frida::Gum AND FRIDA_GUM_RUNTIME AND EXISTS "${FRIDA_GUM_RUNTIME}")
    set(_ds_gum_stage_ok TRUE)
endif()

if (_ds_gum_stage_ok)
    add_subdirectory(plugins/plugin_debug_profiler)
    set(_ds_gum_plugins plugin_debug_profiler)
    if ((WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux") AND
        CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
        add_subdirectory(plugins/plugin_network_stats)
        list(APPEND _ds_gum_plugins plugin_network_stats)
    endif()
    # Windows-only packages: their whole implementation (and therefore every export the
    # module registers) lives inside `#ifdef _WIN32`, so off Windows the module would
    # reference symbols it never defines. The platform is expressed by what is built,
    # not by a manifest gate.
    #   network.sim / sim.lagcomp   - Win engine addresses (ReliabilityLayer, entity walk)
    #   render.vbpool/angle/shadow  - ANGLE stage (3rd/angle/win64) + GLES headers
    if (WIN32)
        add_subdirectory(plugins/plugin_fps_render)
        add_subdirectory(plugins/plugin_network_tick)
        add_subdirectory(plugins/plugin_network_rpc)
        add_subdirectory(plugins/plugin_network_entity)
        add_subdirectory(plugins/plugin_network_sim)
        add_subdirectory(plugins/plugin_sim_lagcomp)
        add_subdirectory(plugins/plugin_render_vbpool)
        add_subdirectory(plugins/plugin_render_angle)
        add_subdirectory(plugins/plugin_render_shadow)
        list(APPEND _ds_gum_plugins plugin_fps_render plugin_network_tick plugin_network_rpc
                plugin_network_sim plugin_sim_lagcomp plugin_render_vbpool plugin_render_angle
                plugin_render_shadow)
    endif()
    foreach(_ds_gum_plugin IN LISTS _ds_gum_plugins)
        target_link_libraries(${_ds_gum_plugin} PRIVATE Frida::Gum)
    endforeach()
    unset(_ds_gum_plugins)
else()
    message(WARNING
        "Skipping gum-using dynamic plugins (network.rpc / network.stats / debug.profiler / fps.render / network.tick, plus the Windows-only network.sim / sim.lagcomp / render.*): "
        "shared gum stage not available (need 3rd/frida-gum/<plat> lib + Frida::Gum). "
        "Run tools/setup_frida_gum.py, then reconfigure.")
endif()
unset(_ds_gum_stage_ok)

# ---------------------------------------------------------------------------
# Shared runtimes → Mod/deps (sibling of Mod/plugins; NOT under bin64/<plat>/)
# ---------------------------------------------------------------------------
# Package: deps/
# Game bin64 never receives these (shell-only GAME_INSTALL_PREFIX rules).
#
# Debug install is first-class for local debugging: `cmake --install --config Debug`
# must stage debug vcpkg runtimes (spdlogd/fmtd/zlibd1/…) into the same Mod/deps
# next to release names. Seeds use $<TARGET_FILE:…> so GET_RUNTIME_DEPENDENCIES
# walks the installed config; search dirs include vcpkg debug/bin.
#
# Use install(CODE)+file(GET_RUNTIME_DEPENDENCIES) so PE/ELF imports that
# CMake TARGET_RUNTIME_DLLS misses (e.g. zlib1.dll via FindZLIB) still stage.
# function_relocation installs to the same Mod/deps.
# Exclude package-owned modules (Injector, plugins, lua51*) and OS/system libs.

set(_ds_mod_deps_search_dirs "")
if (DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
    if (WIN32)
        list(APPEND _ds_mod_deps_search_dirs
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin"
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/debug/bin"
        )
    else()
        list(APPEND _ds_mod_deps_search_dirs
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/lib"
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/debug/lib"
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin"
            "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/debug/bin"
        )
    endif()
endif()
if (DEFINED FRIDA_GUM_LIBRARY_DIR)
    list(APPEND _ds_mod_deps_search_dirs "${FRIDA_GUM_LIBRARY_DIR}")
endif()
if (DEFINED FRIDA_GUM_RUNTIME)
    get_filename_component(_ds_frida_gum_bin "${FRIDA_GUM_RUNTIME}" DIRECTORY)
    list(APPEND _ds_mod_deps_search_dirs "${_ds_frida_gum_bin}")
elseif (DEFINED _FRIDA_GUM_ROOT)
    list(APPEND _ds_mod_deps_search_dirs "${_FRIDA_GUM_ROOT}/bin")
endif()
set(_ds_mod_deps_search_dirs_code "")
foreach(_ds_dir IN LISTS _ds_mod_deps_search_dirs)
    string(APPEND _ds_mod_deps_search_dirs_code " \"${_ds_dir}\"")
endforeach()
string(STRIP "${_ds_mod_deps_search_dirs_code}" _ds_mod_deps_search_dirs_code)

if (WIN32)
    # Prefer [.] and character classes over backslash escapes — safer inside install(CODE).
    set(_ds_mod_deps_pre_exclude
        "api-ms-.*"
        "ext-ms-.*"
        "hvsifiletrust.*"
        "pdmutilities.*"
    )
    set(_ds_mod_deps_post_exclude
        ".*[/\\\\][Ss]ystem32[/\\\\].*"
        ".*[/\\\\][Ss]ysWOW64[/\\\\].*"
        ".*[/\\\\]Windows[/\\\\]WinSxS[/\\\\].*"
        ".*[/\\\\]MSVC[/\\\\].*"
        "ucrtbase.*[.]dll"
        "vcruntime.*[.]dll"
        "msvcp.*[.]dll"
        "concrt.*[.]dll"
        "msvc.*[.]dll"
        ".*[/\\\\]Injector[.]dll"
        ".*[/\\\\]Winmm[.]dll"
        ".*[/\\\\]plugin_.*[.]dll"
        ".*[/\\\\]lua51.*[.]dll"
        ".*[/\\\\]steam_api64[.]dll"
        ".*[/\\\\]steam_api[.]dll"
        ".*[/\\\\]vulkan-1[.]dll"
        ".*[/\\\\]d3d9[.]dll"
        ".*[/\\\\]d3d11[.]dll"
        ".*[/\\\\]dxgi[.]dll"
    )
else()
    # Use [.] / [+] not backslash escapes — install(CODE) multi-layer quoting
    # turns "\\." into invalid CMake escapes and breaks GET_RUNTIME_DEPENDENCIES
    # ("file Paths to dependencies are not supported").
    set(_ds_mod_deps_pre_exclude
        "^/lib"
        "^/usr/lib"
        "^/lib64"
        "^/usr/lib64"
    )
    set(_ds_mod_deps_post_exclude
        ".*/ld-linux.*[.]so.*"
        ".*/libc[.]so.*"
        ".*/libm[.]so.*"
        ".*/libdl[.]so.*"
        ".*/libpthread[.]so.*"
        ".*/librt[.]so.*"
        ".*/libresolv[.]so.*"
        ".*/libgcc_s[.]so.*"
        ".*/libstdc[+][+][.]so.*"
        ".*/libsteam_api[.]so.*"
        ".*/libInjector[.]so.*"
        ".*/plugin_.*[.]so.*"
        ".*/liblua51.*[.]so.*"
    )
endif()
# Embed list into install(CODE) as separate quoted items (no "\\;" join).
set(_ds_mod_deps_pre_exclude_code "")
foreach(_ds_re IN LISTS _ds_mod_deps_pre_exclude)
    string(APPEND _ds_mod_deps_pre_exclude_code " \"${_ds_re}\"")
endforeach()
set(_ds_mod_deps_post_exclude_code "")
foreach(_ds_re IN LISTS _ds_mod_deps_post_exclude)
    string(APPEND _ds_mod_deps_post_exclude_code " \"${_ds_re}\"")
endforeach()
string(STRIP "${_ds_mod_deps_pre_exclude_code}" _ds_mod_deps_pre_exclude_code)
string(STRIP "${_ds_mod_deps_post_exclude_code}" _ds_mod_deps_post_exclude_code)

# Seeds: Injector + AlwaysOn / hard-import plugin MODULEs + optional reloc SHARED.
# Prefer seeding plugin targets (not just imported Tracy/SLikeNet) so
# GET_RUNTIME_DEPENDENCIES walks their PE imports (TracyClient, zip, …).
# Injector alone is insufficient: DISABLE_TRACY_FUTURE can drop Tracy from L0
# while plugin_debug_profiler still hard-imports TracyClient.dll.
set(_ds_mod_deps_seed_targets Injector)
foreach(_ds_seed_plugin IN ITEMS
        plugin_core_vm
        plugin_debug_profiler
        plugin_fps_render
        plugin_network_tick
        plugin_network_rpc
        plugin_render_angle
        plugin_dummy)
    if (TARGET ${_ds_seed_plugin})
        list(APPEND _ds_mod_deps_seed_targets ${_ds_seed_plugin})
    endif()
endforeach()
if (TARGET function_relocation)
    get_target_property(_ds_fr_type function_relocation TYPE)
    if (_ds_fr_type STREQUAL "SHARED_LIBRARY")
        list(APPEND _ds_mod_deps_seed_targets function_relocation)
    endif()
endif()
set(_ds_mod_deps_seed_genex "")
foreach(_ds_seed_tgt IN LISTS _ds_mod_deps_seed_targets)
    string(APPEND _ds_mod_deps_seed_genex " \"$<TARGET_FILE:${_ds_seed_tgt}>\"")
endforeach()
string(STRIP "${_ds_mod_deps_seed_genex}" _ds_mod_deps_seed_genex)

# Also search next to function_relocation (Linux Debug tree is not under Injector/).
set(_ds_mod_deps_extra_dir_genex "")
if (TARGET function_relocation)
    set(_ds_mod_deps_extra_dir_genex "\"$<TARGET_FILE_DIR:function_relocation>\"")
endif()

install(CODE "
    if(POLICY CMP0207)
        cmake_policy(SET CMP0207 NEW)
    endif()
    set(_ds_seeds ${_ds_mod_deps_seed_genex})
    set(_ds_dirs ${_ds_mod_deps_search_dirs_code})
    list(APPEND _ds_dirs \"\$<TARGET_FILE_DIR:Injector>\")
    list(APPEND _ds_dirs ${_ds_mod_deps_extra_dir_genex})
    list(REMOVE_DUPLICATES _ds_dirs)
    set(_ds_out \"\${CMAKE_INSTALL_PREFIX}/deps\")
    file(MAKE_DIRECTORY \"\${_ds_out}\")
    set(_ds_pre_exclude ${_ds_mod_deps_pre_exclude_code})
    set(_ds_post_exclude ${_ds_mod_deps_post_exclude_code})
    file(GET_RUNTIME_DEPENDENCIES
        LIBRARIES \${_ds_seeds}
        DIRECTORIES \${_ds_dirs}
        RESOLVED_DEPENDENCIES_VAR _ds_resolved
        UNRESOLVED_DEPENDENCIES_VAR _ds_unresolved
        CONFLICTING_DEPENDENCIES_PREFIX _ds_conflict
        PRE_EXCLUDE_REGEXES \${_ds_pre_exclude}
        POST_EXCLUDE_REGEXES \${_ds_post_exclude}
    )
    foreach(_ds_name IN LISTS _ds_conflict_FILENAMES)
        set(_ds_pick \"\")
        foreach(_ds_path IN LISTS _ds_conflict_\${_ds_name})
            if(_ds_path MATCHES \"vcpkg_installed\")
                set(_ds_pick \"\${_ds_path}\")
                break()
            endif()
            if(NOT _ds_pick)
                set(_ds_pick \"\${_ds_path}\")
            endif()
        endforeach()
        if(_ds_pick)
            list(APPEND _ds_resolved \"\${_ds_pick}\")
        endif()
    endforeach()
    list(REMOVE_DUPLICATES _ds_resolved)
    foreach(_ds_dep IN LISTS _ds_resolved)
        get_filename_component(_ds_name \"\${_ds_dep}\" NAME)
        if(_ds_name MATCHES \"^(Injector|libInjector|plugin_.*|lua51.*|Winmm)([.](dll|so|dylib)).*\")
            continue()
        endif()
        file(INSTALL \"\${_ds_dep}\" DESTINATION \"\${_ds_out}\" FOLLOW_SYMLINK_CHAIN)
    endforeach()
    if(_ds_unresolved)
        message(STATUS \"ds_mod_deps: unresolved (non-fatal): \${_ds_unresolved}\")
    endif()
" COMPONENT deps)

# Windows build-tree smoke: stage into $<TARGET_FILE_DIR:Injector>/deps without
# cmake --install. Mirrors package layout for local DS_LUAJIT_PLUGIN_DIR runs.
if (WIN32)
    set(_ds_stage_script "${CMAKE_CURRENT_BINARY_DIR}/stage_mod_deps.cmake")
    file(WRITE "${_ds_stage_script}" [=[
if(POLICY CMP0207)
  cmake_policy(SET CMP0207 NEW)
endif()
if(NOT DEFINED DS_SEEDS OR NOT DEFINED DS_OUT OR NOT DEFINED DS_DIRS)
  message(FATAL_ERROR "stage_mod_deps.cmake: DS_SEEDS, DS_OUT, DS_DIRS required")
endif()
file(MAKE_DIRECTORY "${DS_OUT}")
file(GET_RUNTIME_DEPENDENCIES
  LIBRARIES ${DS_SEEDS}
  DIRECTORIES ${DS_DIRS}
  RESOLVED_DEPENDENCIES_VAR _resolved
  UNRESOLVED_DEPENDENCIES_VAR _unresolved
  CONFLICTING_DEPENDENCIES_PREFIX _conflict
  PRE_EXCLUDE_REGEXES
    "api-ms-.*"
    "ext-ms-.*"
  POST_EXCLUDE_REGEXES
    ".*[\\\\/][Ss]ystem32[\\\\/].*"
    ".*[\\\\/][Ss]ysWOW64[\\\\/].*"
    ".*[\\\\/]Windows[\\\\/]WinSxS[\\\\/].*"
    ".*[\\\\/]MSVC[\\\\/].*"
    "ucrtbase.*\\.dll"
    "vcruntime.*\\.dll"
    "msvcp.*\\.dll"
    "concrt.*\\.dll"
    "msvc.*\\.dll"
    ".*[\\\\/]steam_api64\\.dll"
    ".*[\\\\/]steam_api\\.dll"
    ".*[\\\\/]vulkan-1\\.dll"
    ".*[\\\\/]d3d9\\.dll"
    ".*[\\\\/]d3d11\\.dll"
    ".*[\\\\/]dxgi\\.dll"
)
# Conflicts: applocal next to Injector vs vcpkg_installed — prefer vcpkg.
foreach(_name IN LISTS _conflict_FILENAMES)
  set(_pick "")
  foreach(_path IN LISTS _conflict_${_name})
    if(_path MATCHES "vcpkg_installed")
      set(_pick "${_path}")
      break()
    endif()
    if(NOT _pick)
      set(_pick "${_path}")
    endif()
  endforeach()
  if(_pick)
    list(APPEND _resolved "${_pick}")
  endif()
endforeach()
list(REMOVE_DUPLICATES _resolved)
foreach(_dep IN LISTS _resolved)
  get_filename_component(_name "${_dep}" NAME)
  if(_name MATCHES "^(Injector|Winmm|plugin_.*|lua51.*)\\.dll$")
    continue()
  endif()
  execute_process(COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${_dep}" "${DS_OUT}/${_name}")
endforeach()
]=])
    # Reuse install seed target list for build-tree stage (same import graph).
    set(_ds_stage_mod_deps_depends ${_ds_mod_deps_seed_targets})
    set(_ds_stage_seeds "")
    foreach(_ds_seed_tgt IN LISTS _ds_mod_deps_seed_targets)
        if (_ds_stage_seeds)
            set(_ds_stage_seeds "${_ds_stage_seeds};$<TARGET_FILE:${_ds_seed_tgt}>")
        else()
            set(_ds_stage_seeds "$<TARGET_FILE:${_ds_seed_tgt}>")
        endif()
    endforeach()
    add_custom_target(stage_mod_deps ALL
        COMMAND ${CMAKE_COMMAND}
            -D "DS_SEEDS=${_ds_stage_seeds}"
            -D "DS_OUT=$<TARGET_FILE_DIR:Injector>/deps"
            -D "DS_DIRS=${_ds_mod_deps_search_dirs};$<TARGET_FILE_DIR:Injector>"
            -P "${_ds_stage_script}"
        DEPENDS ${_ds_stage_mod_deps_depends}
        COMMENT "Stage shared runtimes into build-tree deps/"
        VERBATIM
    )
endif()






