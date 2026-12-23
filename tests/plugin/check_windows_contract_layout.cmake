cmake_minimum_required(VERSION 3.21)
if(NOT NATIVE_SDK OR NOT DST_WIN_OUT OR NOT PROJECT_ROOT OR NOT WORK_DIR)
    message(FATAL_ERROR "usage: -DNATIVE_SDK=... -DDST_WIN_OUT=... -DPROJECT_ROOT=... -DWORK_DIR=...")
endif()
file(REMOVE_RECURSE "${WORK_DIR}")
file(MAKE_DIRECTORY "${WORK_DIR}")
set(_contracts
    "InjectorHost|${PROJECT_ROOT}/sdk/injector_host/injector_host.hpp"
    "CoreVmSdk|${PROJECT_ROOT}/sdk/providers/CoreVmSdk.hpp"
    "NetworkStatsSdk|${PROJECT_ROOT}/sdk/providers/NetworkStatsSdk.hpp"
    "NetworkRpcSdk|${PROJECT_ROOT}/sdk/providers/NetworkRpcSdk.hpp"
    "NetworkSimSdk|${PROJECT_ROOT}/sdk/providers/NetworkSimSdk.hpp"
    "NetworkTickSdk|${PROJECT_ROOT}/sdk/providers/NetworkTickSdk.hpp"
    "FpsRenderSdk|${PROJECT_ROOT}/sdk/providers/FpsRenderSdk.hpp"
    "SimLagCompSdk|${PROJECT_ROOT}/sdk/providers/SimLagCompSdk.hpp")
function(check_def contract def imports_header)
    if(NOT EXISTS "${def}")
        message(FATAL_ERROR "missing ${contract}.def")
    endif()
    file(READ "${def}" def_text)
    if(NOT def_text MATCHES "LIBRARY ${contract}\\.dll")
        message(FATAL_ERROR "${contract}.def lacks LIBRARY ${contract}.dll")
    endif()
    file(STRINGS "${imports_header}" lines REGEX "^[ \t]*\\{\"[^\"]+\", \"[^\"]+\"\\}")
    if(NOT lines)
        message(FATAL_ERROR "${contract} imports header has no entries")
    endif()
    foreach(line IN LISTS lines)
        string(REGEX MATCH "\", \"([^\"]+)\"\\}" match "${line}")
        if(NOT match)
            message(FATAL_ERROR "cannot parse import entry: ${line}")
        endif()
        set(symbol "${CMAKE_MATCH_1}")
        string(FIND "${def_text}" "${symbol}" found)
        if(found EQUAL -1)
            message(FATAL_ERROR "${contract}.def missing export ${symbol}")
        endif()
    endforeach()
endfunction()

# Base contract uses the cross-platform win target output.
check_def(DstSDK "${DST_WIN_OUT}/DstSDK.def" "${DST_WIN_OUT}/DstImports.hpp")
set(_all_defs "${DST_WIN_OUT}/DstSDK.def")
set(_all_imports "${DST_WIN_OUT}/DstImports.hpp")

foreach(entry IN LISTS _contracts)
    string(FIND "${entry}" "|" split)
    string(SUBSTRING "${entry}" 0 ${split} name)
    math(EXPR start "${split} + 1")
    string(SUBSTRING "${entry}" ${start} -1 header)
    set(out "${WORK_DIR}/${name}")
    file(MAKE_DIRECTORY "${out}")
    execute_process(COMMAND "${NATIVE_SDK}" --extension "${name}" "${header}"
        --target x86_64-pc-windows-msvc --emit-cpp "${out}"
        RESULT_VARIABLE rc OUTPUT_VARIABLE stdout ERROR_VARIABLE stderr)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "native-sdk extension ${name} failed: ${stderr}")
    endif()
    check_def("${name}" "${out}/${name}.def" "${out}/${name}Imports.hpp")
    list(APPEND _all_defs "${out}/${name}.def")
    list(APPEND _all_imports "${out}/${name}Imports.hpp")
endforeach()

foreach(def IN LISTS _all_defs)
    file(READ "${def}" def_text)
    string(REGEX MATCH "LIBRARY ([A-Za-z0-9_]+)\\.dll" lib_match "${def_text}")
    set(contract "${CMAKE_MATCH_1}")
    if(contract STREQUAL "")
        message(FATAL_ERROR "cannot parse LIBRARY from ${def}")
    endif()
    set(stub_def "${WORK_DIR}/${contract}.stub.def")
    execute_process(COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${def}" "-DOUTPUT=${stub_def}" "-DCONTRACT=${contract}"
        -P "${PROJECT_ROOT}/cmake/GenerateSdkContractStubDef.cmake"
        RESULT_VARIABLE rc ERROR_VARIABLE stderr)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "stub def generation failed for ${contract}: ${stderr}")
    endif()
    file(READ "${stub_def}" stub_text)
    if(NOT stub_text MATCHES "LIBRARY ${contract}\\.dll" OR
       NOT stub_text MATCHES "ds_sdk_contract_stub")
        message(FATAL_ERROR "invalid stub def for ${contract}")
    endif()
    if(DLLTOOL)
        execute_process(COMMAND "${DLLTOOL}" -m i386:x86-64 -d "${def}"
            -l "${WORK_DIR}/${contract}.lib" RESULT_VARIABLE rc ERROR_VARIABLE stderr)
        if(NOT rc EQUAL 0)
            message(FATAL_ERROR "llvm-dlltool failed for ${contract}: ${stderr}")
        endif()
    endif()
endforeach()
message(STATUS "Windows per-contract definitions and import libraries verified")
