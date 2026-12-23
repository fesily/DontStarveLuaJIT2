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
file(READ "${DST_WIN_OUT}/DstSdk.hpp" dst_win_header)
file(READ "${DST_WIN_OUT}/DstImports.hpp" dst_win_imports)
set(_address_imports
    "CoreVm::lua_module|CoreVm_lua_module"
    "CoreVm::register_debug_getsize|CoreVm_register_debug_getsize"
    "CoreVm::execution_error|CoreVm_execution_error"
    "CoreVm::build_type|CoreVm_build_type"
    "CoreVm::macos_version|CoreVm_macos_version"
    "FrameProfiler::Push|FrameProfilerPush"
    "FrameProfiler::PushSingleton|FrameProfilerPushSingleton"
    "FrameProfiler::Pop|FrameProfilerPop"
    "cNetworkClientObject2::UpdateNetStats|UpdateNetStats"
    "FpsRender::notebook_mode|FpsRender_notebook_mode"
    "FpsRender::notebook_config|FpsRender_notebook_config"
    "RPC4::Signal|RPC4_Signal"
    "NetworkComponent::Serialize|NetworkComponent_Serialize"
    "ReliabilityLayer::InitializeVariables|ReliabilityLayer_InitializeVariables"
    "ReliabilityLayer::SendBitStream|ReliabilityLayer_SendBitStream"
    "HWBuffer::Init|HWBuffer_Init"
    "Batcher::Flush|Batcher_Flush"
    "NetworkTick::reset_value|NetworkTick_reset_value"
    "NetworkTick::client_tick_time|NetworkTick_client_tick_time"
    "NetworkTick::update_fps|NetworkTick_update_fps")
foreach(entry IN LISTS _address_imports)
    string(FIND "${entry}" "|" split)
    string(SUBSTRING "${entry}" 0 ${split} key)
    math(EXPR start "${split} + 1")
    string(SUBSTRING "${entry}" ${start} -1 alias)
    string(FIND "${dst_win_header}" "NATIVE_SDK_DATA const FunctionAddress ${alias};" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "Windows DstSdk.hpp lacks address data slot ${alias} for ${key}")
    endif()
    string(FIND "${dst_win_imports}" "\"${key}\"" found_key)
    if(found_key EQUAL -1)
        message(FATAL_ERROR "Windows DstImports.hpp lacks address import key ${key}")
    endif()
endforeach()
set(_forbidden_normal_declarations
    "void lua_module()"
    "void register_debug_getsize()"
    "void execution_error()"
    "char const* build_type(void*)"
    "char const* macos_version()"
    "void Push()"
    "void PushSingleton()"
    "void Pop()"
    "void UpdateNetStats()"
    "void notebook_mode()"
    "void notebook_config()"
    "void Serialize()"
    "void Signal()"
    "void InitializeVariables()"
    "void SendBitStream("
    "void Init("
    "void Flush("
    "void reset_value()"
    "void client_tick_time()"
    "void update_fps()")
foreach(decl IN LISTS _forbidden_normal_declarations)
    string(FIND "${dst_win_header}" "${decl}" found_decl)
    if(NOT found_decl EQUAL -1)
        message(FATAL_ERROR "Windows DstSdk.hpp kept normal function declaration: ${decl}")
    endif()
endforeach()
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
    set(stub_cpp "${WORK_DIR}/${contract}.stub.cpp")
    set(stub_asm "${WORK_DIR}/${contract}.stub.S")
    execute_process(COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${def}" "-DOUTPUT=${stub_def}" "-DSOURCE=${stub_cpp}"
        "-DASM_SOURCE=${stub_asm}" "-DASM_FORMAT=gnu"
        "-DCONTRACT=${contract}"
        -P "${PROJECT_ROOT}/cmake/GenerateSdkContractStubDef.cmake"
        RESULT_VARIABLE rc ERROR_VARIABLE stderr)
    if(NOT rc EQUAL 0)
        message(FATAL_ERROR "stub generation failed for ${contract}: ${stderr}")
    endif()
    file(READ "${stub_def}" stub_text)
    file(READ "${stub_cpp}" stub_cpp_text)
    file(READ "${stub_asm}" stub_asm_text)
    file(STRINGS "${def}" def_lines)
    set(has_data FALSE)
    foreach(def_line IN LISTS def_lines)
        string(STRIP "${def_line}" def_entry)
        if(def_entry MATCHES "^(.+)[ \\t]+DATA$")
            set(has_data TRUE)
        endif()
    endforeach()
    if(NOT stub_text MATCHES "LIBRARY ${contract}\\.dll" OR
       NOT stub_text MATCHES "ds_sdk_stub_bind" OR
       NOT stub_text MATCHES "ds_sdk_stub_0")
        message(FATAL_ERROR "invalid trap stub def for ${contract}")
    endif()
    if(NOT stub_cpp_text MATCHES "ds_sdk_contract_unbound_trap" OR
       NOT stub_cpp_text MATCHES "ds_sdk_stub_targets" OR
       NOT stub_cpp_text MATCHES "ds_sdk_stub_bind" OR
       stub_cpp_text MATCHES "0xFF, 0x25")
        message(FATAL_ERROR "invalid trap stub source for ${contract}")
    endif()
    if(has_data AND NOT stub_cpp_text MATCHES "DS_SDK_STUB_RDATA")
        message(FATAL_ERROR "stub source lacks .rdata DATA sentinels for ${contract}")
    endif()
    if(NOT stub_asm_text MATCHES "jmp \\*ds_sdk_stub_targets\\+" OR
       NOT stub_asm_text MATCHES "\\.text")
        message(FATAL_ERROR "invalid .data-backed thunk assembly for ${contract}")
    endif()
    file(STRINGS "${stub_def}" stub_lines)
    foreach(def_line IN LISTS def_lines)
        string(STRIP "${def_line}" def_entry)
        if(def_entry MATCHES "^(.+)[ \\t]+DATA$")
            set(data_symbol "${CMAKE_MATCH_1}")
            string(STRIP "${data_symbol}" data_symbol)
            set(data_found FALSE)
            foreach(stub_line IN LISTS stub_lines)
                string(STRIP "${stub_line}" stub_entry)
                string(FIND "${stub_entry}" "${data_symbol}=ds_sdk_data_" data_pos)
                string(FIND "${stub_entry}" " DATA" data_kw)
                if(data_pos EQUAL 0 AND NOT data_kw EQUAL -1)
                    set(data_found TRUE)
                endif()
            endforeach()
            if(NOT data_found)
                message(FATAL_ERROR "DATA export lost DATA sentinel semantics for ${contract}: ${data_symbol}")
            endif()
        endif()
    endforeach()
    file(READ "${PROJECT_ROOT}/cmake/SdkContractStubSupport.hpp" support_text)
    if(support_text MATCHES "VirtualProtect")
        message(FATAL_ERROR "Windows stub support must not VirtualProtect executable pages")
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
