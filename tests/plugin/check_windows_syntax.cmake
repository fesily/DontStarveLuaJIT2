cmake_minimum_required(VERSION 3.21)
if(NOT NATIVE_SDK OR NOT PROJECT_ROOT OR NOT DST_WIN_OUT OR NOT WORK_DIR OR NOT MINGW_ROOT OR NOT CLANGXX)
    message(FATAL_ERROR "usage: -DNATIVE_SDK=... -DPROJECT_ROOT=... -DDST_WIN_OUT=... -DWORK_DIR=... -DMINGW_ROOT=... -DCLANGXX=...")
endif()
if(NOT EXISTS "${DST_WIN_OUT}/DstSdk.hpp" OR NOT EXISTS "${DST_WIN_OUT}/DstSdkDigest.hpp" OR NOT EXISTS "${DST_WIN_OUT}/NativeModule.hpp")
    message(FATAL_ERROR "missing Windows generated DstSDK headers in ${DST_WIN_OUT}")
endif()

file(REMOVE_RECURSE "${WORK_DIR}")
file(MAKE_DIRECTORY "${WORK_DIR}/ext" "${WORK_DIR}/win-include" "${WORK_DIR}/frida-shim")

set(_contracts
    "CoreVmSdk|sdk/providers/CoreVmSdk.hpp|DS_CORE_VM_SDK_DIGEST"
    "NetworkStatsSdk|sdk/providers/NetworkStatsSdk.hpp|DS_NETWORK_STATS_SDK_DIGEST"
    "FpsRenderSdk|sdk/providers/FpsRenderSdk.hpp|DS_FPS_RENDER_SDK_DIGEST"
    "NetworkRpcSdk|sdk/providers/NetworkRpcSdk.hpp|DS_NETWORK_RPC_SDK_DIGEST"
    "NetworkSimSdk|sdk/providers/NetworkSimSdk.hpp|DS_NETWORK_SIM_SDK_DIGEST"
    "NetworkTickSdk|sdk/providers/NetworkTickSdk.hpp|DS_NETWORK_TICK_SDK_DIGEST"
    "SimLagCompSdk|sdk/providers/SimLagCompSdk.hpp|DS_SIM_LAG_COMP_SDK_DIGEST"
    "PhysicsJoltSdk|sdk/providers/PhysicsJoltSdk.hpp|DS_PHYSICS_JOLT_SDK_DIGEST"
    "InjectorHost|sdk/injector_host/injector_host.hpp|DS_INJECTOR_HOST_CONTRACT_DIGEST")
set(_ext_include_args "")
foreach(entry IN LISTS _contracts)
    string(REPLACE "|" ";" parts "${entry}")
    list(GET parts 0 name)
    list(GET parts 1 header)
    list(GET parts 2 macro)
    set(out "${WORK_DIR}/ext/${name}")
    file(MAKE_DIRECTORY "${out}")
    execute_process(
        COMMAND "${NATIVE_SDK}" --extension "${name}" "${PROJECT_ROOT}/${header}"
            --target x86_64-pc-windows-msvc --emit-cpp "${out}"
        RESULT_VARIABLE rc OUTPUT_VARIABLE out_text ERROR_VARIABLE err_text)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "native-sdk --extension ${name} failed:\n${out_text}\n${err_text}")
    endif()
    execute_process(
        COMMAND "${CMAKE_COMMAND}"
            "-DINPUT=${out}" "-DOUTPUT=${out}" "-DEXTENSION=${name}"
            "-DDIGEST_HEADER=${name}Digest.hpp" "-DDIGEST_MACRO=${macro}"
            -P "${PROJECT_ROOT}/3rd/native-sdk/cmake/GenerateModule.cmake"
        RESULT_VARIABLE rc OUTPUT_VARIABLE out_text ERROR_VARIABLE err_text)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "GenerateModule failed for ${name}:\n${out_text}\n${err_text}")
    endif()
    list(APPEND _ext_include_args "-I${out}")
endforeach()

set(_windows_h "${MINGW_ROOT}/usr/x86_64-w64-mingw32/include/windows.h")
if(NOT EXISTS "${_windows_h}")
    message(FATAL_ERROR "MinGW windows.h not found: ${_windows_h}")
endif()
execute_process(COMMAND "${CMAKE_COMMAND}" -E copy_if_different
    "${_windows_h}" "${WORK_DIR}/win-include/Windows.h" RESULT_VARIABLE rc)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "cannot stage Windows.h overlay")
endif()
file(GLOB _mingw_gcc_candidates LIST_DIRECTORIES true
    "${MINGW_ROOT}/usr/lib/gcc/x86_64-w64-mingw32/*")
set(_mingw_gcc "")
foreach(candidate IN LISTS _mingw_gcc_candidates)
    if(EXISTS "${candidate}/include/c++/x86_64-w64-mingw32")
        set(_mingw_gcc "${candidate}")
        break()
    endif()
endforeach()
if(_mingw_gcc STREQUAL "")
    message(FATAL_ERROR "MinGW C++ headers not found under ${MINGW_ROOT}")
endif()
set(_frida_src "${PROJECT_ROOT}/3rd/frida-gum/linux64/include/frida-gum.h")
file(READ "${_frida_src}" _frida_text)
string(REPLACE "# define G_NORETURN [[noreturn]]"
               "# define G_NORETURN __attribute__ ((__noreturn__))" _frida_text "${_frida_text}")
string(REPLACE "typedef unsigned long guint64;" "typedef unsigned long long guint64;"
               _frida_text "${_frida_text}")
string(REPLACE "typedef signed long gintptr;\ntypedef unsigned long guintptr;"
               "typedef long long gintptr;\ntypedef unsigned long long guintptr;"
               _frida_text "${_frida_text}")
file(WRITE "${WORK_DIR}/frida-shim/frida-gum.h" "${_frida_text}")

set(_sysincludes
    "-nostdinc++"
    "-isystem" "${WORK_DIR}/win-include"
    "-isystem" "${_mingw_gcc}/include/c++"
    "-isystem" "${_mingw_gcc}/include/c++/x86_64-w64-mingw32"
    "-isystem" "${_mingw_gcc}/include/c++/backward"
    "-isystem" "${MINGW_ROOT}/usr/x86_64-w64-mingw32/include"
    "-isystem" "${_mingw_gcc}/include")
set(_common_args
    "--target=x86_64-w64-windows-gnu"
    "-fms-extensions"
    "-std=c++23"
    "-D_MSC_VER=1938"
    "-D_M_X64=100"
    "-D_WIN64"
    "-D__cpp_concepts=202002L"
    "-Wno-builtin-macro-redefined"
    "-DG_OS_WIN32=1"
    "-fsyntax-only"
    ${_sysincludes}
    ${_ext_include_args}
    "-I${DST_WIN_OUT}"
    "-I${WORK_DIR}/frida-shim"
    "-I${PROJECT_ROOT}/sdk"
    "-I${PROJECT_ROOT}/sdk/dst"
    "-I${PROJECT_ROOT}/sdk/injector_host"
    "-I${PROJECT_ROOT}/sdk/providers"
    "-I${PROJECT_ROOT}/sdk/providers/network_stats"
    "-I${PROJECT_ROOT}/sdk/providers/physics_jolt"
    "-I${PROJECT_ROOT}/src/FunctionRelocation"
    "-I${PROJECT_ROOT}/3rd/native-sdk/common/include"
    "-I${PROJECT_ROOT}/3rd/native-sdk/runtime"
    "-I${PROJECT_ROOT}/3rd/native-sdk/framework/include"
    "-I${PROJECT_ROOT}/3rd/native-sdk/platform/elf"
    "-I${PROJECT_ROOT}/3rd/native-sdk/platform/gum"
    "-I${PROJECT_ROOT}/src/DontStarveInjector"
    "-I${PROJECT_ROOT}/src/DontStarveInjector/core"
    "-I${PROJECT_ROOT}/3rd/luajit/src")

set(_provider_build_macros
    "core_vm|NATIVE_SDK_BUILDING_COREVMSDK"
    "network_stats|NATIVE_SDK_BUILDING_NETWORKSTATSSDK"
    "fps_render|NATIVE_SDK_BUILDING_FPSRENDERSDK"
    "network_rpc|NATIVE_SDK_BUILDING_NETWORKRPCSDK"
    "network_sim|NATIVE_SDK_BUILDING_NETWORKSIMSDK"
    "network_tick|NATIVE_SDK_BUILDING_NETWORKTICKSDK"
    "sim_lagcomp|NATIVE_SDK_BUILDING_SIMLAGCOMPSDK"
    "physics_jolt|NATIVE_SDK_BUILDING_PHYSICSJOLTSDK")
foreach(entry IN LISTS _provider_build_macros)
    string(REPLACE "|" ";" parts "${entry}")
    list(GET parts 0 provider)
    list(GET parts 1 build_macro)
    execute_process(
        COMMAND "${CLANGXX}" ${_common_args} "-D${build_macro}=1"
            "${PROJECT_ROOT}/sdk/providers/${provider}/provider.cpp"
        RESULT_VARIABLE rc OUTPUT_VARIABLE out_text ERROR_VARIABLE err_text)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "Windows provider syntax failed for ${provider}:\n${out_text}\n${err_text}")
    endif()
    message(STATUS "Windows provider syntax OK: ${provider}")
endforeach()
# The Jolt bridge contains the platform-guarded Bullet ABI/view logic. Syntax
# check it with the Windows-target (MSVC ABI) definition selected by _WIN32, not
# just provider.cpp, so Windows-only branches stay compilable on Linux CI.
execute_process(
    COMMAND "${CLANGXX}" ${_common_args} "-DNATIVE_SDK_BUILDING_PHYSICSJOLTSDK=1"
        "${PROJECT_ROOT}/sdk/providers/physics_jolt/Bridge.cpp"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out_text ERROR_VARIABLE err_text)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "Windows physics_jolt Bridge.cpp syntax failed:\n${out_text}\n${err_text}")
endif()
message(STATUS "Windows physics_jolt Bridge.cpp syntax OK")
execute_process(
    COMMAND "${CLANGXX}" ${_common_args}
        "-DDS_NATIVE_SDK_HOST_ENABLED=1" "-DDS_INJECTOR_BUILD=1"
        "-DNATIVE_SDK_BUILDING_INJECTORHOST=1" "-DNATIVE_SDK_BUILDING_NATIVE_SDK=1"
        "${PROJECT_ROOT}/src/DontStarveInjector/core/NativeModuleHost.cpp"
        "${PROJECT_ROOT}/src/DontStarveInjector/core/NativeElfLoader.cpp"
    RESULT_VARIABLE rc OUTPUT_VARIABLE out_text ERROR_VARIABLE err_text)
if(NOT rc EQUAL 0)
    message(FATAL_ERROR "Windows host/ELF syntax failed:\n${out_text}\n${err_text}")
endif()
message(STATUS "Windows host/ELF syntax OK; all 8 providers, physics_jolt Bridge and Windows generated contracts verified")
