cmake_minimum_required(VERSION 3.15)

cmake_policy(SET CMP0091 NEW)
# file(GET_RUNTIME_DEPENDENCIES): normalize paths before regex match (CMake 4.3+)
if(POLICY CMP0207)
    cmake_policy(SET CMP0207 NEW)
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# vcpkg spawns `z-upload-metrics` as a detached child that inherits the two
# `vcpkg-running.lock` descriptors. When that upload hangs (offline or blocked
# telemetry) the lock is never released and every later vcpkg invocation --
# including the manifest install that `cmake --build --target install` triggers
# -- dies with "vcpkg filesystem lock". Opt out of telemetry so no uploader is
# ever spawned. Set before project() so the vcpkg toolchain sees it.
if(NOT DEFINED ENV{VCPKG_DISABLE_METRICS})
    set(ENV{VCPKG_DISABLE_METRICS} "1")
endif()

set(GAME_NAME "Don't Starve Together")
if (WIN32)
    set(GAME_DIR "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Don't Starve Together")
elseif (UNIX AND NOT APPLE)
    set(GAME_DIR "/root/server_dst")
elseif (APPLE)
    set(GAME_DIR "/Users/fesil/Library/Application Support/Steam/steamapps/common/Don't Starve Together/dontstarve_steam.app/Contents")
endif ()
include(cmake/GameDir.cmake OPTIONAL)
enable_testing()
set(FRIDA_GUM_VERSION "17.32.1")
set(VCPKG_INSTALL_OPTION "${VCPKG_INSTALL_OPTION} --x-abi-tools-use-exact-versions")

file(REAL_PATH ${GAME_DIR} GAME_DIR)

set(PYTHON_EXECUTABLE_NAME "python3")
set(VCPKG_OVERLAY_TRIPLETS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/custom-triplets")
if (WIN32)
    set(PLATFORM_NAME "windows")
    set(PYTHON_EXECUTABLE_NAME "python")
    set(VCPKG_TARGET_TRIPLET "x64-windows-custom")
elseif (UNIX AND NOT APPLE)
    set(PLATFORM_NAME "linux")
    set(VCPKG_TARGET_TRIPLET "x64-linux-custom")
elseif (UNIX AND APPLE)
    set(PLATFORM_NAME "osx")
    set(VCPKG_TARGET_TRIPLET "x64-osx-custom")
else ()
    message(FATAL_ERROR "Not supported platform")
endif ()

project(DontStarveLuaJIT VERSION 3.7.1)

if(WIN32)
    if(MSVC AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        enable_language(ASM_MASM)
    else()
        enable_language(ASM)
    endif()
endif()

# LuaJIT's LUA_REGISTRYINDEX2 is an alias for LUA_REGISTRYINDEX by default (the
# VM header default is 0). The DS product enables the separate second registry;
# pass -DLJ_DS_REGISTRY2=OFF for the alias-only build.
option(LJ_DS_REGISTRY2 "Use the separate DS second registry" ON)
if(LJ_DS_REGISTRY2)
    add_compile_definitions(LJ_DS_REGISTRY2=1)
else()
    add_compile_definitions(LJ_DS_REGISTRY2=0)
endif()

message(STATUS "CMAKE_TOOLCHAIN_FILE=${CMAKE_TOOLCHAIN_FILE}")
message(STATUS "VCPKG_TARGET_TRIPLET=${VCPKG_TARGET_TRIPLET}")
message(STATUS "VCPKG_INSTALLED_DIR=${VCPKG_INSTALLED_DIR}")


# Third-party shared runtimes are staged only under Mod/deps (bootstrap +
# PluginPath AddDllDirectory). Disable vcpkg applocal so link does not dump
# spdlog/fmt/zip/… next to Injector.dll or plugin_*.dll under plugins/.
set(VCPKG_APPLOCAL_DEPS OFF CACHE BOOL
    "Copy vcpkg DLLs next to targets (OFF: stage via Mod/deps only)" FORCE)
option(DISABLE_TRACY_FUTURE "disable tray future" ON)

# Package root = Mod/. All install destinations are relative to this prefix.
#   .                      → Injector.* + optional signatures_*.json
#   plugins/               → plugin_*.dll
#   deps/                  → third-party + lua51*
#   bin64/<platform>/      → thin shell only (Winmm / InjectorStub)
# Never use absolute DESTINATION with unset vars (install(CODE [[]]) won't expand them → /deps).
set(CMAKE_INSTALL_PREFIX ${CMAKE_CURRENT_SOURCE_DIR}/Mod CACHE PATH "Mod package root" FORCE)
set(TARGET_MOD_DIR ${CMAKE_INSTALL_PREFIX})
set(DS_MOD_ROOT_ABS ${CMAKE_INSTALL_PREFIX})
if (CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(DS_INSTALL_SHELL_DIR "bin64/${PLATFORM_NAME}")
else ()
    set(DS_INSTALL_SHELL_DIR "bin/${PLATFORM_NAME}")
endif ()
if (UNIX AND APPLE)
    set(GAME_INSTALL_PREFIX ${GAME_DIR}/MacOs)
else ()
    if (CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(GAME_INSTALL_PREFIX ${GAME_DIR}/bin64)
    else ()
        set(GAME_INSTALL_PREFIX ${GAME_DIR}/bin)
    endif ()
endif ()
# Keep a cache-visible alias for scripts that still mention platform package dir.
set(DS_INSTALL_SHELL_ABS "${CMAKE_INSTALL_PREFIX}/${DS_INSTALL_SHELL_DIR}")
if (UNIX AND NOT APPLE)
    set(CMAKE_INSTALL_LIBDIR "lib64")
elseif (UNIX AND APPLE)
    set(CMAKE_INSTALL_LIBDIR "../Library")
endif ()
if ($ENV{GITHUB_ACTIONS})
    set(GAME_DIR OFF)
endif ()

if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-z,defs")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-Bsymbolic-functions")
    set(CMAKE_MODULE_LINKER_FLAGS "${CMAKE_MODULE_LINKER_FLAGS} -Wl,-Bsymbolic-functions")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-z,defs")
elseif (APPLE)
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-undefined,error")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-undefined,error")
endif()

# --- LuaJIT variant registry (early setup) ---
# Include the descriptor module and register the LuaJIT variants before any
# consumer (modinfo command, add_subdirectory, etc.) references their target
# names. Registration is descriptor-only: it records target/output/include
# names but does NOT require the targets to exist yet.
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/LuajitVariants.cmake)

luajit_register_variant(
    NAME default
    TARGET luajit-5.1
    EXECUTABLE luajit
    INCLUDE_DIR
        ${CMAKE_CURRENT_SOURCE_DIR}/3rd/luajit/src
        ${CMAKE_CURRENT_BINARY_DIR}/3rd/luajit/variants/default
    OUTPUT_NAME lua51DS
)

luajit_register_variant(
    NAME gengc
    TARGET luajit-5.1-gengc
    EXECUTABLE luajit-gengc
    INCLUDE_DIR
        ${CMAKE_CURRENT_SOURCE_DIR}/3rd/luajit/src
        ${CMAKE_CURRENT_BINARY_DIR}/3rd/luajit/variants/arenagc
    OUTPUT_NAME lua51DS_gengc
)

# Derive compatibility variables from the registry so downstream consumers
# no longer depend on raw target-name literals.  These are available from
# this point onward — before add_subdirectory("3rd/luajit") — because the
# descriptor is just metadata.
luajit_get_variant_property(LUAJIT_INCLUDE_DIR default INCLUDE_DIR)
luajit_get_variant_property(LUAJIT_LIBRARIES  default TARGET)
luajit_get_variant_property(LUAJIT_EXECUTABLE_TARGET default EXECUTABLE)

add_custom_command(OUTPUT ${CMAKE_CURRENT_SOURCE_DIR}/src/missfunc.h
        COMMAND ${PYTHON_EXECUTABLE_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/tools/missfunc.py"
        DEPENDS src/missfunc.txt
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

add_custom_target(create_missfuncs DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/missfunc.h)

set(lua51_root ${CMAKE_CURRENT_SOURCE_DIR}/src/lua51)
set(Lua51_output_dir ${lua51_root}/$<IF:$<CONFIG:Debug>,debug,release>/)

add_custom_command(OUTPUT ${Lua51_output_dir}/lua51.dll ${Lua51_output_dir}/lua51.lib
        COMMAND ${lua51_root}/build_lua51.bat Build $<$<CONFIG:Debug>:debug>
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

add_custom_target(build_lua51 DEPENDS ${Lua51_output_dir}/lua51${CMAKE_SHARED_LIBRARY_SUFFIX})

option(DS_PUC_ONLY "Build the DST host without LuaJIT runtime targets" OFF)
if (NOT DS_PUC_ONLY)
    # The LuaJIT subproject uses TARGET_MOD_DIR for its Lua support files.
    set(TARGET_MOD_DIR "plugins/plugin_core_vm")
    add_subdirectory("3rd/luajit")
    set(TARGET_MOD_DIR "${CMAKE_INSTALL_PREFIX}")
    # CMake 3.28 added access to test properties across directory scopes.
    # The offline preset excludes game_required so older CMake also runs these.
    if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.28)
        function(ds_label_luajit_tests directory)
            get_property(tests DIRECTORY "${directory}" PROPERTY TESTS)
            foreach(test IN LISTS tests)
                set_property(TEST "${test}" DIRECTORY "${directory}" APPEND PROPERTY LABELS offline offline_vm)
            endforeach()
            get_property(subdirs DIRECTORY "${directory}" PROPERTY SUBDIRECTORIES)
            foreach(subdir IN LISTS subdirs)
                ds_label_luajit_tests("${subdir}")
            endforeach()
        endfunction()
        ds_label_luajit_tests("3rd/luajit")
    endif()
else ()
    # The bridge still compiles the dynamic Lua API declarations in PUC-only builds.
    # Generate that header without creating any LuaJIT library or executable targets.
    set(_ds_jit_source "${CMAKE_CURRENT_SOURCE_DIR}/3rd/luajit/src")
    set(_ds_jit_headers "${CMAKE_CURRENT_BINARY_DIR}/puc-only-headers")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${_ds_jit_source}/luajit_rolling.h")
    file(READ "${_ds_jit_source}/luajit_rolling.h" _ds_jit_header)
    string(REGEX REPLACE "#error[^\n]*\n" "" _ds_jit_header "${_ds_jit_header}")
    file(GENERATE OUTPUT "${_ds_jit_headers}/luajit.h" CONTENT "${_ds_jit_header}")
    set(LUAJIT_INCLUDE_DIR "${_ds_jit_source};${_ds_jit_headers}")
endif ()

# Host tool for codegen: default-variant CLI.
# luajit-arenagc currently AVs on tools/modinfo2cpp.lua (Windows c0000005 /
# ninja code 3221225477) even with -joff. Default luajit.exe runs the same
# script successfully. Do not prefer arenagc as a build-time interpreter.
set(LUAJIT_HOST_EXECUTABLE_TARGET ${LUAJIT_EXECUTABLE_TARGET})

# Source manifests of the built-in packages (external/workshop packages are never
# part of this glob). CONFIGURE_DEPENDS: adding or removing a manifest re-runs the
# configure step so the bake + the reserved identity list stay in sync.
file(GLOB DS_PLUGIN_MODINFO_LUA CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_*/modinfo.lua")

add_custom_command(OUTPUT ${CMAKE_CURRENT_SOURCE_DIR}/src/modinfo.hpp
        COMMAND $<TARGET_FILE:lua>
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/bake_plugin_options.lua" --write
        COMMAND $<TARGET_FILE:lua>
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/modinfo2cpp.lua"
        DEPENDS lua
            ${CMAKE_CURRENT_SOURCE_DIR}/Mod/modinfo.lua
            ${CMAKE_CURRENT_SOURCE_DIR}/tools/modinfo2cpp.lua
            ${CMAKE_CURRENT_SOURCE_DIR}/tools/bake_plugin_options.lua
            ${DS_PLUGIN_MODINFO_LUA}
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

add_custom_target(create_modinfo_hpp DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/modinfo.hpp)

# Bridge the reverted inner arenagc targets to the public gengc contract.
if(TARGET luajit-5.1-arenagc)
    set_target_properties(luajit-5.1-arenagc PROPERTIES
        OUTPUT_NAME lua51DS_gengc)
    if(NOT TARGET luajit-5.1-gengc)
        add_custom_target(luajit-5.1-gengc
            DEPENDS luajit-5.1-arenagc)
    endif()

    file(GENERATE
        OUTPUT "${CMAKE_BINARY_DIR}/$<CONFIG>/luajit_gengc_target_file_name.txt"
        CONTENT "$<TARGET_FILE_NAME:luajit-5.1-arenagc>\n")
endif()

if(TARGET luajit-arenagc AND NOT TARGET luajit-gengc)
    add_custom_target(luajit-gengc
        DEPENDS luajit-arenagc)
endif()

# Post-add_subdirectory assertions: verify the registered target and
# executable names actually exist.  This catches descriptor/target drift
# early instead of letting downstream consumers fail with obscure errors.
if(NOT DS_PUC_ONLY AND NOT TARGET luajit-5.1)
    message(FATAL_ERROR
        "LuaJIT variant 'default': registered TARGET 'luajit-5.1' "
        "does not exist after add_subdirectory(\"3rd/luajit\")")
endif()
if(NOT DS_PUC_ONLY AND NOT TARGET luajit)
    message(FATAL_ERROR
        "LuaJIT variant 'default': registered EXECUTABLE 'luajit' "
        "does not exist after add_subdirectory(\"3rd/luajit\")")
endif()
if(NOT DS_PUC_ONLY AND NOT TARGET luajit-5.1-gengc)
    message(FATAL_ERROR
        "LuaJIT variant 'gengc': registered TARGET 'luajit-5.1-gengc' "
        "does not exist after add_subdirectory(\"3rd/luajit\")")
endif()
if(NOT DS_PUC_ONLY AND NOT TARGET luajit-gengc)
    message(FATAL_ERROR
        "LuaJIT variant 'gengc': registered EXECUTABLE 'luajit-gengc' "
        "does not exist after add_subdirectory(\"3rd/luajit\")")
endif()

# Generate the variant contract file consumed by the characterization test
# (tests/luajit_variant_registry_test.cmake).
if (NOT DS_PUC_ONLY)
    luajit_generate_variant_contract(${CMAKE_BINARY_DIR}/luajit_variant_contract.txt)
endif ()

if (CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(LUA_LIBRARIES_PREFIX_PATH ${CMAKE_CURRENT_SOURCE_DIR}/src/x64)
else ()
    set(LUA_LIBRARIES_PREFIX_PATH ${CMAKE_CURRENT_SOURCE_DIR}/src)
endif ()

function(setup_frida_gum version)
    message(STATUS "Setting up shared Frida-Gum version ${version}...")
    set(_setup_args "-v=${version}")

    # Platform stage dir (mirrors tools/setup_frida_gum.py map_plat).
    if (WIN32)
        set(_ds_gum_plat "win64")
    elseif (APPLE)
        set(_ds_gum_plat "osx")
    else()
        set(_ds_gum_plat "linux64")
    endif()
    set(_ds_gum_stage "${CMAKE_CURRENT_SOURCE_DIR}/3rd/frida-gum/${_ds_gum_plat}")
    set(_ds_gum_legacy "${CMAKE_CURRENT_SOURCE_DIR}/3rd/frida-gum/_legacy_${_ds_gum_plat}")
    set(_ds_gum_input "${CMAKE_CURRENT_SOURCE_DIR}/3rd/frida-gum-build/input")

    set(_ds_gum_force_meson FALSE)
    if (DEFINED ENV{DS_FRIDA_GUM_FORCE_MESON} AND NOT "$ENV{DS_FRIDA_GUM_FORCE_MESON}" STREQUAL "")
        set(_ds_gum_force_meson TRUE)
    endif()

    set(_ds_gum_skip FALSE)
    if (DEFINED ENV{DS_FRIDA_GUM_SKIP_MESON} AND NOT "$ENV{DS_FRIDA_GUM_SKIP_MESON}" STREQUAL "")
        set(_ds_gum_skip TRUE)
    endif()

    set(_ds_gum_extra_skip_args "")

    # Auto skip when meson-prefix/devkits, a stage marker, or durable static
    # inputs are present. Full meson only when forced or when no skip inputs exist.
    # meson-prefix/devkits (amalgamated frida-gum.h from --with-devkits=gum) wins
    # over a stale stage marker / frida-gum-build/input/ copy.
    if (NOT _ds_gum_force_meson)
        file(GLOB_RECURSE _ds_gum_devkit_headers
            LIST_DIRECTORIES FALSE
            "${CMAKE_CURRENT_SOURCE_DIR}/3rd/frida-gum-build/meson-prefix/frida-gum.h")
        set(_ds_gum_devkit_header "")
        set(_ds_gum_devkit_lib "")
        foreach (_h IN LISTS _ds_gum_devkit_headers)
            if (_h MATCHES "[/\\\\]devkits[/\\\\]gum[/\\\\]frida-gum[.]h$")
                get_filename_component(_ds_gum_devkit_dir "${_h}" DIRECTORY)
                if (EXISTS "${_ds_gum_devkit_dir}/libfrida-gum.a")
                    set(_ds_gum_devkit_header "${_h}")
                    set(_ds_gum_devkit_lib "${_ds_gum_devkit_dir}/libfrida-gum.a")
                    break()
                elseif (EXISTS "${_ds_gum_devkit_dir}/frida-gum.lib")
                    set(_ds_gum_devkit_header "${_h}")
                    set(_ds_gum_devkit_lib "${_ds_gum_devkit_dir}/frida-gum.lib")
                    break()
                endif()
            endif()
        endforeach()

        if (_ds_gum_devkit_header AND _ds_gum_devkit_lib)
            set(_ds_gum_skip TRUE)
            list(APPEND _ds_gum_extra_skip_args
                "--static-lib=${_ds_gum_devkit_lib}"
                "--header=${_ds_gum_devkit_header}")
            message(STATUS "Frida-Gum: using meson-prefix/devkits amalgamated header (${_ds_gum_devkit_header})")
        elseif (EXISTS "${_ds_gum_stage}/version-${version}.txt")
            set(_ds_gum_skip TRUE)
            message(STATUS "Frida-Gum: stage marker present; using --skip-meson (set DS_FRIDA_GUM_FORCE_MESON=1 to rebuild via meson)")
        elseif (
            (EXISTS "${_ds_gum_legacy}/frida-gum.lib" OR EXISTS "${_ds_gum_legacy}/libfrida-gum.a")
            AND (EXISTS "${_ds_gum_legacy}/frida-gum.h" OR EXISTS "${_ds_gum_legacy}/include/frida-gum.h")
        )
            set(_ds_gum_skip TRUE)
            message(STATUS "Frida-Gum: durable legacy static archive found; using --skip-meson")
        elseif (
            (EXISTS "${_ds_gum_input}/frida-gum.lib" OR EXISTS "${_ds_gum_input}/libfrida-gum.a")
            AND EXISTS "${_ds_gum_input}/frida-gum.h"
        )
            set(_ds_gum_skip TRUE)
            message(STATUS "Frida-Gum: frida-gum-build/input static archive found; using --skip-meson")
        elseif (
            (EXISTS "${_ds_gum_stage}/frida-gum.lib" OR EXISTS "${_ds_gum_stage}/libfrida-gum.a")
            AND (EXISTS "${_ds_gum_stage}/frida-gum.h")
        )
            # Pre-restage flat legacy under stage root (static, not import lib).
            set(_ds_gum_skip TRUE)
            message(STATUS "Frida-Gum: flat stage static archive found; using --skip-meson")
        endif()
    else()
        message(STATUS "Frida-Gum: DS_FRIDA_GUM_FORCE_MESON set; full meson path")
    endif()

    if (_ds_gum_skip AND NOT _ds_gum_force_meson)
        list(APPEND _setup_args "--skip-meson" ${_ds_gum_extra_skip_args})
    endif()

    execute_process(
        COMMAND ${PYTHON_EXECUTABLE_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/tools/setup_frida_gum.py" ${_setup_args}
        RESULT_VARIABLE setup_result
        OUTPUT_VARIABLE setup_stdout
        ERROR_VARIABLE setup_stderr
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    )
    if (setup_stdout)
        message("${setup_stdout}")
    endif()
    if (setup_stderr)
        message(STATUS "${setup_stderr}")
    endif()
    if (NOT setup_result EQUAL 0)
        message(FATAL_ERROR
            "Failed to set up Frida-Gum. Run: ${PYTHON_EXECUTABLE_NAME} tools/setup_frida_gum.py -v ${version}\n"
            "Or stage with --skip-meson using a durable static archive + header "
            "(3rd/frida-gum/_legacy_<plat>/ or --static-lib), then reconfigure.\n"
            "Set DS_FRIDA_GUM_FORCE_MESON=1 to force a full meson build.")
    else()
        message(STATUS "Frida-Gum setup completed.")
    endif()
endfunction()

function(setup_angle)
    if (NOT WIN32)
        return()
    endif ()
    message(STATUS "Setting up prebuilt ANGLE...")
    set(_angle_setup_args "")
    if ((DEFINED ENV{GITHUB_ACTIONS} AND NOT "$ENV{GITHUB_ACTIONS}" STREQUAL "")
            OR (DEFINED ENV{CI} AND NOT "$ENV{CI}" STREQUAL ""))
        list(APPEND _angle_setup_args "--release-only")
    endif ()
    execute_process(
            COMMAND ${PYTHON_EXECUTABLE_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/tools/setup_angle.py" ${_angle_setup_args}
            RESULT_VARIABLE angle_setup_result
            OUTPUT_VARIABLE angle_setup_stdout
            ERROR_VARIABLE angle_setup_stderr
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    )
    if (angle_setup_stdout)
        message("${angle_setup_stdout}")
    endif ()
    if (angle_setup_stderr)
        message(STATUS "${angle_setup_stderr}")
    endif ()
    if (NOT angle_setup_result EQUAL 0)
        message(FATAL_ERROR
                "Failed to set up ANGLE. Run: ${PYTHON_EXECUTABLE_NAME} tools/setup_angle.py\n"
                "Or stage from an existing install with --from-prefix.")
    else ()
        message(STATUS "ANGLE setup completed.")
    endif ()
endfunction()
setup_angle()
setup_frida_gum(${FRIDA_GUM_VERSION})


set(LUA_INCLUDE_DIR ${lua51_root}/src)
if (MSVC)
    set(LUA_LIBRARIES_PATH ${CMAKE_INSTALL_PREFIX}/deps/${CMAKE_SHARED_LIBRARY_PREFIX}lua51${CMAKE_SHARED_LIBRARY_SUFFIX})
    set(LUA_EXECUTABLE_PATH ${CMAKE_INSTALL_PREFIX}/deps/lua51)
elseif (APPLE)
    set(LUA_EXECUTABLE_PATH ${CMAKE_INSTALL_PREFIX}/deps/lua51)
    set(LUA_LIBRARIES_PATH ${CMAKE_INSTALL_PREFIX}/deps/${CMAKE_SHARED_LIBRARY_PREFIX}lua51${CMAKE_SHARED_LIBRARY_SUFFIX})
else ()
    set(LUA_LIBRARIES_PATH ${CMAKE_INSTALL_PREFIX}/deps/${CMAKE_SHARED_LIBRARY_PREFIX}lua51${CMAKE_SHARED_LIBRARY_SUFFIX})
    set(LUA_EXECUTABLE_PATH ${CMAKE_INSTALL_PREFIX}/deps/lua51)
endif ()
set(LUA_CONFIG_LIBRARIES_PATH ${LUA_LIBRARIES_PREFIX_PATH}/$<IF:$<CONFIG:Debug>,debug,release>/lua51.dll)

if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(DS_LUA51_TRAINING_LIBRARY "${PROJECT_SOURCE_DIR}/Mod/bin64/linux/lib64/liblua51.so"
        CACHE FILEPATH "Source Lua 5.1 training library staged into Mod/deps")
    if (EXISTS "${DS_LUA51_TRAINING_LIBRARY}" AND NOT DS_LUA51_TRAINING_LIBRARY STREQUAL LUA_LIBRARIES_PATH)
        add_custom_target(stage_lua51_training
            COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_INSTALL_PREFIX}/deps"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different "${DS_LUA51_TRAINING_LIBRARY}" "${LUA_LIBRARIES_PATH}"
            VERBATIM)
        install(FILES "${DS_LUA51_TRAINING_LIBRARY}" DESTINATION deps COMPONENT deps)
    endif()
endif()
set(LUA_LIBRARIES lua51)

list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/cmake)
find_package(Steam REQUIRED)
find_package(Frida-gum REQUIRED)
find_package(keystone REQUIRED)

set(DONTSTARVEINJECTOR_ROOT ${PROJECT_SOURCE_DIR}/src/DontStarveInjector)
set(DONTSTARVEINJECTOR_UTIL_DIR ${DONTSTARVEINJECTOR_ROOT}/util)

# Vendored third-party: fast_assert (ASSERT/DEBUG_ASSERT/ASSUME/PANIC/UNREACHABLE).
# One static library owns the switchable handler for the whole process.
add_subdirectory("3rd/fast_assert")

add_subdirectory("3rd/lua51original")

find_package(nlohmann_json CONFIG REQUIRED)

add_subdirectory("src/FunctionRelocation")

# Linux x86_64 and Windows x64 MSVC Jolt 5.7 adapter (Bullet 2.82
# compatibility bridge). Built as libdj_backend.so / dj_backend.dll and
# co-located with plugin_physics_jolt in plugins/plugin_physics_jolt/; loaded
# at runtime from there by plugin_physics_jolt, never linked by the Injector
# or any other plugin.
if((UNIX AND NOT APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
        OR (WIN32 AND MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8))
    if(NOT DS_JOLT_SOURCE_DIR)
        set(DS_JOLT_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/3rd/JoltPhysics"
            CACHE PATH "Local JoltPhysics v5.7.0 checkout" FORCE)
    endif()
    add_subdirectory("3rd/jolt_adapter" "${CMAKE_BINARY_DIR}/3rd/jolt_adapter")
    if(NOT WIN32)
        set_target_properties(dj_backend PROPERTIES
            INSTALL_RPATH "$ORIGIN"
            BUILD_RPATH "$ORIGIN")
    endif()
endif()
set(FUNCTION_RELOCATION_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src/FunctionRelocation)

# Native SDK v6 host integration. Contracts, generated headers and the v6
# loader route are enabled on every 64-bit target platform; only the resident
# ELF backend (native_sdk_elf) is Linux-specific.
set(DS_NATIVE_SDK_HOST_ENABLED OFF)
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    function(ds_sdk_clang_root_valid root out)
        set(_valid FALSE)
        if(EXISTS "${root}/include/clang-c/Index.h")
            find_program(_ds_clang_driver NAMES clang clang.exe PATHS "${root}/bin" NO_DEFAULT_PATH NO_CACHE)
            find_library(_ds_clang_library NAMES clang libclang PATHS "${root}/lib" NO_DEFAULT_PATH NO_CACHE)
            if(_ds_clang_driver AND _ds_clang_library)
                set(_valid TRUE)
            endif()
            unset(_ds_clang_driver)
            unset(_ds_clang_library)
        endif()
        set(${out} ${_valid} PARENT_SCOPE)
    endfunction()

    if(NOT DST_SDK_CLANG_ROOT AND NOT "$ENV{DST_SDK_CLANG_ROOT}" STREQUAL "")
        set(DST_SDK_CLANG_ROOT "$ENV{DST_SDK_CLANG_ROOT}" CACHE PATH "LLVM root for Native SDK Clang analysis" FORCE)
    endif()
    if(NOT DST_SDK_CLANG_ROOT)
        set(_ds_clang_candidates "")
        if(WIN32)
            if(DEFINED ENV{LLVM_ROOT} AND NOT "$ENV{LLVM_ROOT}" STREQUAL "")
                list(APPEND _ds_clang_candidates "$ENV{LLVM_ROOT}")
            endif()
            if(DEFINED ENV{ProgramFiles})
                list(APPEND _ds_clang_candidates "$ENV{ProgramFiles}/LLVM")
            endif()
            list(APPEND _ds_clang_candidates "C:/Program Files/LLVM")
        elseif(APPLE)
            list(APPEND _ds_clang_candidates
                "/opt/homebrew/opt/llvm" "/usr/local/opt/llvm" "/usr/local" "/usr")
        else()
            file(GLOB _ds_llvm_roots LIST_DIRECTORIES true "/usr/lib/llvm-*")
            list(SORT _ds_llvm_roots COMPARE NATURAL ORDER DESCENDING)
            list(APPEND _ds_clang_candidates ${_ds_llvm_roots} "/usr/local" "/usr")
            unset(_ds_llvm_roots)
        endif()
        foreach(_ds_candidate IN LISTS _ds_clang_candidates)
            ds_sdk_clang_root_valid("${_ds_candidate}" _ds_valid)
            if(_ds_valid)
                set(DST_SDK_CLANG_ROOT "${_ds_candidate}" CACHE PATH "LLVM root for Native SDK Clang analysis" FORCE)
                message(STATUS "Native SDK Clang root auto-detected: ${DST_SDK_CLANG_ROOT}")
                break()
            endif()
        endforeach()
        unset(_ds_candidate)
        unset(_ds_valid)
        unset(_ds_clang_candidates)
    endif()
    if(NOT DST_SDK_CLANG_ROOT)
        message(FATAL_ERROR
            "Native SDK contracts require DST_SDK_CLANG_ROOT (libclang + clang driver); "
            "set -DDST_SDK_CLANG_ROOT=/path/to/llvm")
    endif()
    set(DST_SDK_BUILD_TOOLS ON CACHE BOOL "Build the Native SDK compiler" FORCE)
    set(DST_SDK_GUM_IMPORTS ON CACHE BOOL "Build Native SDK Gum import inspection" FORCE)
    if(UNIX AND NOT APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
        set(DST_SDK_GUM_ELF ON CACHE BOOL "Build Native SDK ELF backend" FORCE)
    endif()
    # 3rd/native-sdk registers its own CTest suite when BUILD_TESTING is on;
    # keep the SDK unit suite runnable standalone and out of the product
    # test matrix.
    set(_ds_build_testing_was "${BUILD_TESTING}")
    set(_ds_native_build_shared_libs "${BUILD_SHARED_LIBS}")
    set(BUILD_TESTING OFF)
    set(BUILD_SHARED_LIBS OFF)
    add_subdirectory("3rd/native-sdk")
    set(BUILD_SHARED_LIBS "${_ds_native_build_shared_libs}")
    set(BUILD_TESTING "${_ds_build_testing_was}")
    unset(_ds_native_build_shared_libs)
    unset(_ds_build_testing_was)
    # Keep SDK framework/runtime internals out of libInjector's dynamic symbol
    # table; LookupService alone opts in with visibility("default").
    foreach(_ds_sdk_tgt IN ITEMS native_sdk_framework native_sdk_runtime native_sdk_documents
                                 native_sdk_gum_imports native_sdk_elf native_sdk_gum_image)
        if(TARGET ${_ds_sdk_tgt})
            set_target_properties(${_ds_sdk_tgt} PROPERTIES POSITION_INDEPENDENT_CODE ON)
            if(NOT MSVC)
                set_target_properties(${_ds_sdk_tgt} PROPERTIES
                    CXX_VISIBILITY_PRESET hidden
                    VISIBILITY_INLINES_HIDDEN ON)
            endif()
        endif()
    endforeach()
    unset(_ds_sdk_tgt)
    add_subdirectory("sdk")
    set(DS_NATIVE_SDK_HOST_ENABLED ON CACHE INTERNAL "Native SDK host integration enabled")
endif()

# Shared, global-state-free signature-provider machinery (generic scan/select/
# verify, fixed cache reader/writer, stateless create/update/check runner).
# The Injector links it for SignatureManager; plugins link it for their own
# provider TUs; tools link it plus an explicit provider table.
add_subdirectory("src/SignatureProvider")

add_subdirectory("src/DontStarveInjector")

# Independent SDK provider modules are co-located beside their owning business
# plugin in plugins/<plugin_name>/ (declared through plugin.json
# native.providers). A provider whose owning plugin is not built on this
# platform stays buildable on demand for offline tests but never enters ALL or
# the installed package; there is no Mod/sdk directory.
set(_ds_sdk_provider_owners
    sdk_core_vm           plugin_core_vm
    sdk_fps_render         plugin_fps_render
    sdk_network_rpc        plugin_network_rpc
    sdk_network_sim        plugin_network_sim
    sdk_network_stats      plugin_network_stats
    sdk_network_tick       plugin_network_tick
    sdk_sim_lagcomp        plugin_sim_lagcomp
    sdk_physics_jolt       plugin_physics_jolt)
list(LENGTH _ds_sdk_provider_owners _ds_provider_owner_count)
math(EXPR _ds_provider_pair_last "${_ds_provider_owner_count} - 2")
foreach(_ds_pair_index RANGE 0 ${_ds_provider_pair_last} 2)
    math(EXPR _ds_pair_next "${_ds_pair_index} + 1")
    list(GET _ds_sdk_provider_owners ${_ds_pair_index} _ds_provider_tgt)
    list(GET _ds_sdk_provider_owners ${_ds_pair_next} _ds_owner_plugin)
    if(NOT TARGET ${_ds_provider_tgt})
        continue()
    endif()
    if(TARGET ${_ds_owner_plugin})
        set(_ds_provider_out_dir "$<TARGET_FILE_DIR:Injector>/plugins/${_ds_owner_plugin}")
        set_target_properties(${_ds_provider_tgt} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${_ds_provider_out_dir}"
            LIBRARY_OUTPUT_DIRECTORY "${_ds_provider_out_dir}"
            ARCHIVE_OUTPUT_DIRECTORY "${_ds_provider_out_dir}"
            RUNTIME_OUTPUT_DIRECTORY_DEBUG "${_ds_provider_out_dir}"
            RUNTIME_OUTPUT_DIRECTORY_RELEASE "${_ds_provider_out_dir}"
            RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${_ds_provider_out_dir}"
            RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${_ds_provider_out_dir}"
            LIBRARY_OUTPUT_DIRECTORY_DEBUG "${_ds_provider_out_dir}"
            LIBRARY_OUTPUT_DIRECTORY_RELEASE "${_ds_provider_out_dir}"
            LIBRARY_OUTPUT_DIRECTORY_RELWITHDEBINFO "${_ds_provider_out_dir}"
            LIBRARY_OUTPUT_DIRECTORY_MINSIZEREL "${_ds_provider_out_dir}"
            ARCHIVE_OUTPUT_DIRECTORY_DEBUG "${_ds_provider_out_dir}"
            ARCHIVE_OUTPUT_DIRECTORY_RELEASE "${_ds_provider_out_dir}"
            ARCHIVE_OUTPUT_DIRECTORY_RELWITHDEBINFO "${_ds_provider_out_dir}"
            ARCHIVE_OUTPUT_DIRECTORY_MINSIZEREL "${_ds_provider_out_dir}"
            INSTALL_RPATH "$ORIGIN/../..:$ORIGIN/../../deps:$ORIGIN"
            BUILD_RPATH "$ORIGIN/../..:$ORIGIN/../../deps:$ORIGIN")
        add_dependencies(${_ds_owner_plugin} ${_ds_provider_tgt})
        install(TARGETS ${_ds_provider_tgt}
            LIBRARY DESTINATION plugins/${_ds_owner_plugin}
            RUNTIME DESTINATION plugins/${_ds_owner_plugin}
            COMPONENT plugins)
    else()
        set_target_properties(${_ds_provider_tgt} PROPERTIES EXCLUDE_FROM_ALL TRUE)
    endif()
endforeach()
unset(_ds_provider_pair_last)
unset(_ds_pair_index)
unset(_ds_pair_next)
unset(_ds_provider_tgt)
unset(_ds_owner_plugin)
unset(_ds_provider_out_dir)
unset(_ds_sdk_provider_owners)
unset(_ds_provider_owner_count)

# dj_backend and shared Jolt are private to plugin_physics_jolt: co-located
# in plugins/plugin_physics_jolt/ (never deps/). A static Jolt is linked into
# dj_backend and produces no separate runtime.
if(TARGET plugin_physics_jolt AND TARGET dj_backend)
    set(_ds_jolt_plugin_out_dir "$<TARGET_FILE_DIR:Injector>/plugins/plugin_physics_jolt")
    set_target_properties(dj_backend PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${_ds_jolt_plugin_out_dir}"
        LIBRARY_OUTPUT_DIRECTORY "${_ds_jolt_plugin_out_dir}"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "${_ds_jolt_plugin_out_dir}"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${_ds_jolt_plugin_out_dir}"
        RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${_ds_jolt_plugin_out_dir}"
        RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${_ds_jolt_plugin_out_dir}"
        LIBRARY_OUTPUT_DIRECTORY_DEBUG "${_ds_jolt_plugin_out_dir}"
        LIBRARY_OUTPUT_DIRECTORY_RELEASE "${_ds_jolt_plugin_out_dir}"
        LIBRARY_OUTPUT_DIRECTORY_RELWITHDEBINFO "${_ds_jolt_plugin_out_dir}"
        LIBRARY_OUTPUT_DIRECTORY_MINSIZEREL "${_ds_jolt_plugin_out_dir}")
    add_dependencies(plugin_physics_jolt dj_backend)
    install(TARGETS dj_backend
        LIBRARY DESTINATION plugins/plugin_physics_jolt
        RUNTIME DESTINATION plugins/plugin_physics_jolt
        COMPONENT plugins)
    if(TARGET Jolt)
        get_target_property(_ds_jolt_type Jolt TYPE)
        if(_ds_jolt_type MATCHES "^(SHARED_LIBRARY|MODULE_LIBRARY)$")
            set_target_properties(Jolt PROPERTIES
                RUNTIME_OUTPUT_DIRECTORY "${_ds_jolt_plugin_out_dir}"
                LIBRARY_OUTPUT_DIRECTORY "${_ds_jolt_plugin_out_dir}"
                RUNTIME_OUTPUT_DIRECTORY_DEBUG "${_ds_jolt_plugin_out_dir}"
                RUNTIME_OUTPUT_DIRECTORY_RELEASE "${_ds_jolt_plugin_out_dir}"
                RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${_ds_jolt_plugin_out_dir}"
                RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${_ds_jolt_plugin_out_dir}"
                LIBRARY_OUTPUT_DIRECTORY_DEBUG "${_ds_jolt_plugin_out_dir}"
                LIBRARY_OUTPUT_DIRECTORY_RELEASE "${_ds_jolt_plugin_out_dir}"
                LIBRARY_OUTPUT_DIRECTORY_RELWITHDEBINFO "${_ds_jolt_plugin_out_dir}"
                LIBRARY_OUTPUT_DIRECTORY_MINSIZEREL "${_ds_jolt_plugin_out_dir}")
            if(NOT WIN32)
                set_target_properties(Jolt PROPERTIES
                    INSTALL_RPATH "$ORIGIN"
                    BUILD_RPATH "$ORIGIN")
            endif()
            install(TARGETS Jolt
                LIBRARY DESTINATION plugins/plugin_physics_jolt
                RUNTIME DESTINATION plugins/plugin_physics_jolt
                COMPONENT plugins)
        endif()
        unset(_ds_jolt_type)
    endif()
    unset(_ds_jolt_plugin_out_dir)
endif()

# core.vm assets:
#   Mod/deps/              → lua51* VMs + third-party shared runtimes
#   Mod/signatures_*.json  → optional signature DBs at mod root (all platforms)
# (sibling of plugins/; loadlib resolves deps; SignatureJson resolves mod root).
# Missing signatures are OK: SignatureUpdater::create_or_update regenerates them
# at runtime / via tools/Creater signature_updater (CI may pre-generate later).
set(DS_CORE_VM_DEPS_DEST "deps")  # under DS_MOD_ROOT_ABS
if (TARGET liblua)
    # lua51Original already installed by 3rd/lua51original; ensure dest matches.
endif()
# LuaJIT variants (lua51DS / gengc) — install runtime artifacts into Mod/deps.
if (TARGET libluajit OR TARGET luajit)
    # Targets vary by luajit CMake; install known output names from build tree.
endif()
# Signatures: optional Mod/signatures_{client,server}.json → install to mod root.
# No bin64/<plat>/ or deps/ fallbacks (Windows/Linux/macOS same).
set(_ds_sig_client "${CMAKE_SOURCE_DIR}/Mod/signatures_client.json")
set(_ds_sig_server "${CMAKE_SOURCE_DIR}/Mod/signatures_server.json")
if (EXISTS "${_ds_sig_client}")
    install(FILES "${_ds_sig_client}" DESTINATION . COMPONENT plugins)
else()
    message(STATUS "Mod/signatures_client.json missing — runtime/CI will regenerate via SignatureUpdater")
endif()
if (EXISTS "${_ds_sig_server}")
    install(FILES "${_ds_sig_server}" DESTINATION . COMPONENT plugins)
else()
    message(STATUS "Mod/signatures_server.json missing — runtime/CI will regenerate via SignatureUpdater")
endif()

# Fixed-signature caches (plugin providers). Same placement rule as the Lua DBs
# above: mod root, optional, and only the files that exist are installed.
set(_ds_fixed_client "${CMAKE_SOURCE_DIR}/Mod/plugin_signatures_client.json")
set(_ds_fixed_server "${CMAKE_SOURCE_DIR}/Mod/plugin_signatures_server.json")
if (EXISTS "${_ds_fixed_client}")
    install(FILES "${_ds_fixed_client}" DESTINATION . COMPONENT plugins)
else()
    message(STATUS "Mod/plugin_signatures_client.json missing — generate it with the create_signatures target")
endif()
if (EXISTS "${_ds_fixed_server}")
    install(FILES "${_ds_fixed_server}" DESTINATION . COMPONENT plugins)
else()
    message(STATUS "Mod/plugin_signatures_server.json missing — generate it with the create_signatures target")
endif()

# Install lua VM shared libs into Mod/deps when targets exist.
foreach(_ds_lua_tgt IN ITEMS liblua lua51DS lua51DS_gengc lua51DS_arenagc)
    if (TARGET ${_ds_lua_tgt})
        install(TARGETS ${_ds_lua_tgt}
            RUNTIME DESTINATION deps COMPONENT plugins
            LIBRARY DESTINATION deps COMPONENT plugins)
    endif()
endforeach()
# Training / stock lua51.dll + multi-config LuaJIT VMs → Mod/deps only.
# IMPORTANT: only stage the *active* install config's VMs into Mod/deps.
# Iterating Debug after RelWithDebInfo previously overwrote release lua51DS.dll
# with a Debug-CRT binary (ucrtbased) → LoadLibrary 0x7E under normal game launch.
if (WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/src/lua51")
    set(_ds_install_vm_names lua51Original.dll)
    if (NOT DS_PUC_ONLY)
        list(APPEND _ds_install_vm_names lua51DS.dll lua51DS_gengc.dll)
    endif ()
    install(CODE "
      set(_ds_deps \"\${CMAKE_INSTALL_PREFIX}/deps\")
      file(MAKE_DIRECTORY \"\${_ds_deps}\")
      # Active multi-config name (Debug / Release / RelWithDebInfo / …)
      set(_ds_cfg \"\${CMAKE_INSTALL_CONFIG_NAME}\")
      if(NOT _ds_cfg)
        set(_ds_cfg RelWithDebInfo)
      endif()
      # Map multi-config → src/lua51 batch folders (debug|release).
      # Prefer matching config, then the other batch, then already-staged Mod/deps.
      set(_ds_lua51_cfg \"release\")
      if(_ds_cfg MATCHES \"^[Dd][Ee][Bb][Uu][Gg]$\")
        set(_ds_lua51_cfg debug)
      endif()
      set(_ds_lua51_src \"\")
      foreach(_cand IN ITEMS
          \"${CMAKE_SOURCE_DIR}/src/lua51/\${_ds_lua51_cfg}/lua51.dll\"
          \"${CMAKE_SOURCE_DIR}/src/lua51/release/lua51.dll\"
          \"${CMAKE_SOURCE_DIR}/src/lua51/debug/lua51.dll\"
          \"${CMAKE_SOURCE_DIR}/Mod/deps/lua51.dll\")
        if(EXISTS \"\${_cand}\")
          set(_ds_lua51_src \"\${_cand}\")
          break()
        endif()
      endforeach()
      if(_ds_lua51_src)
        file(INSTALL \"\${_ds_lua51_src}\" DESTINATION \"\${_ds_deps}\")
        message(STATUS \"ds_mod_deps: installed lua51.dll from \${_ds_lua51_src}\")
      else()
        message(FATAL_ERROR \"ds_mod_deps: lua51.dll not found under src/lua51/{debug,release} or Mod/deps. Build it first (target build_lua51 / src/lua51/build_lua51.bat).\")
      endif()
      # LuaJIT / original VMs for the active config only (no cross-config overwrite).
      foreach(_name IN ITEMS ${_ds_install_vm_names})
        set(_ds_picked \"\")
        foreach(_root IN ITEMS
            \"${CMAKE_BINARY_DIR}/3rd/luajit/\${_ds_cfg}\"
            \"${CMAKE_BINARY_DIR}/3rd/lua51original/\${_ds_cfg}\")
          if(EXISTS \"\${_root}/\${_name}\")
            set(_ds_picked \"\${_root}/\${_name}\")
            break()
          endif()
        endforeach()
        if(_ds_picked)
          file(INSTALL \"\${_ds_picked}\" DESTINATION \"\${_ds_deps}\")
        endif()
      endforeach()
    " COMPONENT plugins)
endif()


if (MSVC)
    add_subdirectory("tools/Checker")
endif ()
add_subdirectory("tools/Creater")
add_subdirectory("tools/PersistentString")
add_subdirectory("tests")

if (WIN32)
    add_custom_target(generate_angle_iat_apis
            COMMAND $<TARGET_FILE:angle_iat_api_generator>
            DEPENDS angle_iat_api_generator
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
            COMMENT "Generate ANGLE IAT API dependency list from game executables"
    )
endif ()

#install(FILES ${LUA_CONFIG_LIBRARIES_PATH} DESTINATION ${CMAKE_INSTALL_PREFIX}
#install(FILES ${LUA_LIBRARIES_PATH} DESTINATION ${CMAKE_INSTALL_PREFIX})
# Package staging (CMAKE_INSTALL_PREFIX = Mod/):
#   .                 → Injector.* + optional signatures_*.json
#   plugins/          → plugin_*.dll
#   deps/             → third-party + lua51*
#   bin64/<plat>/     → thin shell only (Winmm / InjectorStub)
# Live game install: ONLY the inject shell (Winmm / POSIX InjectorStub).
#
# Dual libInjector destinations (shell kept; real never mirrored to game):
#   real → package root libInjector.so|.dylib
#   Linux stub → package lib64/libInjector.so  (game PRELOAD path)
#   macOS stub → package shell/libInjector.dylib
if (DS_DEPLOY_AFTER_INSTALL AND GAME_DIR)
    if (WIN32)
        # Explicit shell only — never mirror the whole package into game bin64.
        # Winmm target is defined under src/DontStarveInjector/loader (WIN32).
        install(FILES $<TARGET_FILE:Winmm>
                DESTINATION ${GAME_INSTALL_PREFIX}
                COMPONENT injector_shell)
    elseif (TARGET InjectorStub)
        # Install the already-built stub into the live game tree only.
        # Package-side stub install remains on the InjectorStub target rules
        # (lib64/ or shell/) under CMAKE_INSTALL_PREFIX for mod packaging.
        if (UNIX AND NOT APPLE)
            install(FILES $<TARGET_FILE:InjectorStub>
                    DESTINATION ${GAME_INSTALL_PREFIX}/lib64
                    COMPONENT injector_shell
                    RENAME libInjector.so)
        elseif (APPLE)
            install(FILES $<TARGET_FILE:InjectorStub>
                    DESTINATION ${GAME_INSTALL_PREFIX}
                    COMPONENT injector_shell
                    RENAME libInjector.dylib)
        endif ()
    endif ()
endif ()
set(BUILD_CMD ${PYTHON_EXECUTABLE_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/tools/update_version.py")
execute_process(COMMAND ${CMAKE_COMMAND} -E env MOD_VERSION=${CMAKE_PROJECT_VERSION} ${BUILD_CMD}
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

add_custom_target(make_karta_luamodule
        COMMAND ${PYTHON_EXECUTABLE_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/tools/make_karta.py"
        DEPENDS ${LUA_LIBRARIES_PATH}
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

add_custom_target(unzip_script_data
        COMMAND ${PYTHON_EXECUTABLE_NAME} "${CMAKE_CURRENT_SOURCE_DIR}/tools/unzip_script_data.py"
        DEPENDS ${LUA_LIBRARIES_PATH}
        WORKING_DIRECTORY ${GAME_DIR}
)

# --- Deploy the installed package into the live mod folder -------------------
# The dev tree used to reach the game through a junction
# (…\workshop\content\322330\3444078585 -> repo Mod/). Workshop content is
# rewritten by Steam and rides the "<name>.pkg" layout (tools/pack_payload.py),
# so a junction lets packaging mutate the sources and lets the runtime
# materializer revert a fresh developer build. `cmake --install` therefore
# copies the staged package into the mod folder the game actually loads.
# tools/deploy_mod.py owns the rules (target resolution, .pkg twins, Winmm shell)
# so the git hook (tools/pre_push.py) and a manual install behave identically.
# Disable with -DDS_DEPLOY_AFTER_INSTALL=OFF.
option(DS_DEPLOY_AFTER_INSTALL "Copy the installed Mod package into the game's mod directory" ON)
set(DS_DEPLOY_MOD_DIR "" CACHE PATH
        "Deploy target (default: Workshop item <app>/3444078585, else <game>/mods/<folder>)")
set(DS_DEPLOY_MOD_FOLDER "DontStarveLuaJit2" CACHE STRING
        "mods/<folder> used when the Workshop item folder is absent")

if (DS_DEPLOY_AFTER_INSTALL AND GAME_DIR)
    set(_ds_deploy_target_arg "")
    if (DS_DEPLOY_MOD_DIR)
        set(_ds_deploy_target_arg "                            --target \"${DS_DEPLOY_MOD_DIR}\"\n")
    endif ()
    install(CODE "
      message(STATUS \"ds_deploy: copying \${CMAKE_INSTALL_PREFIX} into the game mod directory\")
      execute_process(
                    COMMAND \"${PYTHON_EXECUTABLE_NAME}\"
                            \"${CMAKE_CURRENT_SOURCE_DIR}/tools/deploy_mod.py\"
                            --source \"\${CMAKE_INSTALL_PREFIX}\"
                            --game-dir \"${GAME_DIR}\"
                            --mod-folder \"${DS_DEPLOY_MOD_FOLDER}\"
${_ds_deploy_target_arg}                    RESULT_VARIABLE _ds_deploy_rc)
      if (NOT _ds_deploy_rc EQUAL 0)
        message(WARNING
                \"ds_deploy: deployment failed (exit \${_ds_deploy_rc}); the package is still installed in \${CMAKE_INSTALL_PREFIX}. Close the game (mapped modules cannot be replaced) or run: python tools/deploy_mod.py\")
      endif ()
    ")
endif ()
