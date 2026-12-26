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
    "SimLagCompSdk|${PROJECT_ROOT}/sdk/providers/SimLagCompSdk.hpp"
    "PhysicsJoltSdk|${PROJECT_ROOT}/sdk/providers/PhysicsJoltSdk.hpp")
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
file(STRINGS "${DST_WIN_OUT}/DstSDK.def" dst_def_lines)

# Imported function declarations carry __declspec(dllimport) on Windows unless
# the contract/implementation itself is being built.
foreach(required
    "#if defined(_WIN32) && !defined(NATIVE_SDK_BUILDING_DSTSDK) && !defined(NATIVE_SDK_BUILDING_NATIVE_SDK) && !defined(NATIVE_SDK_LOCAL_EXPORTS)"
    "#define NATIVE_SDK_FUNC __declspec(dllimport)"
    "#undef NATIVE_SDK_FUNC"
    "static NATIVE_SDK_FUNC void Flush(void*);"
    "static NATIVE_SDK_FUNC void Pop();"
    "static NATIVE_SDK_FUNC void Push();"
    "static NATIVE_SDK_FUNC void PushSingleton();"
    "static NATIVE_SDK_FUNC void Init(void*, void const*);"
    "static NATIVE_SDK_FUNC void Serialize();"
    "static NATIVE_SDK_FUNC void Signal();"
    "static NATIVE_SDK_FUNC void InitializeVariables();"
    "static NATIVE_SDK_FUNC void SendBitStream(void*, void*, void*, void*, void*, unsigned long long);"
    "static NATIVE_SDK_FUNC void UpdateNetStats();"
    "NATIVE_SDK_FUNC char const* GetBranch();"
    "NATIVE_SDK_FUNC char const* GetRevisionString();"
    "NATIVE_SDK_FUNC void lua_setexecutionerror();"
    "NATIVE_SDK_FUNC void lua_module();"
    "NATIVE_SDK_FUNC void register_debug_getsize();"
    "NATIVE_SDK_FUNC void notebook_config();"
    "NATIVE_SDK_FUNC void notebook_mode();"
    "NATIVE_SDK_FUNC void client_tick_time();"
    "NATIVE_SDK_FUNC void reset_value();"
    "NATIVE_SDK_FUNC void update_fps();"
    "NATIVE_SDK_FUNC bool LookupService(")
    string(FIND "${dst_win_header}" "${required}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "Windows DstSdk.hpp lacks NATIVE_SDK_FUNC declaration: ${required}")
    endif()
endforeach()

# eUsageType enumerator values must match the verified game enum mapping.
foreach(required IN ITEMS
    "STATIC_DRAW = 9,"
    "STREAM_DRAW = 10,"
    "DYNAMIC_DRAW = 12,"
    "STATIC_READ = 17,"
    "STREAM_READ = 18,"
    "DYNAMIC_READ = 20,"
    "STATIC_COPY = 33,"
    "STREAM_COPY = 34,"
    "DYNAMIC_COPY = 36,")
    string(FIND "${dst_win_header}" "${required}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "Windows DstSdk.hpp has wrong eUsageType enumerator: ${required}")
    endif()
endforeach()

# cEntity world position offsets are 0x200/0x204/0x208 on Windows.
foreach(required IN ITEMS
    "static_assert(offsetof(cEntity, worldPosX) == 512);"
    "static_assert(offsetof(cEntity, worldPosY) == 516);"
    "static_assert(offsetof(cEntity, worldPosZ) == 520);")
    string(FIND "${dst_win_header}" "${required}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "Windows DstSdk.hpp has wrong cEntity offset: ${required}")
    endif()
endforeach()

# Remaining address/inline-data anchors stay NATIVE_SDK_DATA slots.
foreach(alias IN ITEMS HwBufferDestroy NetworkComponentReplica3Ctor NetworkComponentReplica3Dtor ReliabilityLayerDtor)
    string(FIND "${dst_win_header}" "NATIVE_SDK_DATA const FunctionAddress ${alias};" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "Windows DstSdk.hpp lacks address data slot ${alias}")
    endif()
endforeach()
string(FIND "${dst_win_header}" "static NATIVE_SDK_DATA HWBufferVTable vtable;" found)
if(found EQUAL -1)
    message(FATAL_ERROR "Windows DstSdk.hpp lacks NATIVE_SDK_DATA HWBuffer::vtable")
endif()

# The 20 restored functions are function exports, not DATA address slots.
set(_legacy_address_symbols
    CoreVm_lua_module CoreVm_register_debug_getsize lua_setexecutionerror AppVersion_GetBranch
    AppVersion_GetRevisionString FrameProfilerPush FrameProfilerPushSingleton FrameProfilerPop UpdateNetStats
    FpsRender_notebook_mode FpsRender_notebook_config RakNet_RPC4_Signal cNetworkComponent_Serialize
    RakNet_ReliabilityLayer_InitializeVariables RakNet_ReliabilityLayer_SendBitStream HWBuffer_Init Batcher_Flush
    NetworkTick_reset_value NetworkTick_client_tick_time NetworkTick_update_fps)
foreach(alias IN LISTS _legacy_address_symbols)
    string(FIND "${dst_win_header}" "FunctionAddress ${alias};" found_header)
    string(FIND "${dst_win_imports}" "${alias}@symbols" found_imports)
    if(NOT found_header EQUAL -1 OR NOT found_imports EQUAL -1)
        message(FATAL_ERROR "Windows contract kept legacy address slot ${alias}")
    endif()
endforeach()
set(_function_exports 0)
set(_data_exports 0)
foreach(def_line IN LISTS dst_def_lines)
    string(STRIP "${def_line}" def_entry)
    if(def_entry STREQUAL "" OR def_entry STREQUAL "EXPORTS" OR def_entry MATCHES "^LIBRARY[ \t]+" OR def_entry MATCHES "^;")
        continue()
    endif()
    if(def_entry MATCHES "[ \t]+DATA$")
        math(EXPR _data_exports "${_data_exports} + 1")
    else()
        math(EXPR _function_exports "${_function_exports} + 1")
    endif()
endforeach()
# 21 baseline exports + 8 Bullet 2.82 Jolt anchor bindings in DstSdk.bro
# (btDiscreteDynamicsWorld method anchors + btPersistentManifold refresh).
if(NOT _function_exports EQUAL 29 OR NOT _data_exports EQUAL 5)
    message(FATAL_ERROR "Unexpected DstSDK export split: functions=${_function_exports} data=${_data_exports}")
endif()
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
