cmake_minimum_required(VERSION 3.21)
set(src "${CMAKE_CURRENT_LIST_DIR}")
set(gen "${OUT}/generated")
set(prefix "${OUT}/contract-package")
execute_process(COMMAND "${SDK}" --emit-cpp "${gen}" --target x86_64-pc-windows-msvc
    "${src}/Simulation.bro" "${src}/Codegen.bro" COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${CMAKE_COMMAND}" "-DINPUT=${gen}" "-DPREFIX=${prefix}"
    "-DDLLTOOL=${llvm-dlltool}" -P "${src}/../cmake/PackageWindows.cmake" COMMAND_ERROR_IS_FATAL ANY)
file(GLOB_RECURSE packaged RELATIVE "${prefix}" "${prefix}/*")
set(expected_files cmake/DstSDKConfig.cmake cmake/DstSDKContract.cpp cmake/DstSDKModule.cmake cmake/NativeModule.cpp include/DstSdk.hpp include/NativeModule.hpp
    lib/windows-x64/DstSDK.def lib/windows-x64/DstSDK.lib)
if(NOT packaged STREQUAL expected_files)
    message(FATAL_ERROR "Unexpected SDK package contents: ${packaged}")
endif()
file(READ "${gen}/DstSdk.hpp" windows_header)
foreach(required
    "#define NATIVE_SDK_FUNC __declspec(dllimport)"
    "#undef NATIVE_SDK_FUNC"
    "NATIVE_SDK_FUNC Simulation* GetSimulation();"
    "NATIVE_SDK_FUNC bool HasSimulation() const;"
    "static NATIVE_SDK_FUNC void Inspect(Entity const*);"
    "NATIVE_SDK_FUNC bool IsPaused() const;"
    "NATIVE_SDK_FUNC void Update(double);"
    "NATIVE_SDK_FUNC void Update(float);"
    "NATIVE_SDK_FUNC int Add(int, int);"
    "NATIVE_SDK_FUNC int LocalOnly();"
    "NATIVE_SDK_FUNC void LogEvent(char const*, ...);"
    "NATIVE_SDK_FUNC bool LookupService(")
    string(FIND "${windows_header}" "${required}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "Windows DstSdk.hpp lacks NATIVE_SDK_FUNC declaration: ${required}")
    endif()
endforeach()

function(build_fixtures dir)
    execute_process(COMMAND "${CMAKE_COMMAND}" -G Ninja -S "${src}/windows" -B "${OUT}/${dir}"
        "-DDstSDK_DIR=${prefix}/cmake" ${ARGN}
        -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=AMD64
        "-DCMAKE_CXX_COMPILER=${clang-cl}" -DCMAKE_CXX_COMPILER_TARGET=x86_64-pc-windows-msvc
        "-DCMAKE_LINKER=${lld-link}" "-DCMAKE_AR=${llvm-lib}" "-DCMAKE_RC_COMPILER=${llvm-rc}"
        -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCMAKE_BUILD_TYPE=Release
        COMMAND_ERROR_IS_FATAL ANY)
    execute_process(COMMAND "${CMAKE_COMMAND}" --build "${OUT}/${dir}" COMMAND_ERROR_IS_FATAL ANY)
endfunction()
build_fixtures(consumers-only -DPHYSICAL_FIXTURES=OFF)
build_fixtures(consumer -DPHYSICAL_FIXTURES=ON "-Dllvm_nm=${llvm-nm}" "-DDLLTOOL=${llvm-dlltool}")
foreach(target IN ITEMS plugin all_calls virtual_plugin)
    file(COPY_FILE "${OUT}/consumers-only/${target}.dll" "${OUT}/consumer/${target}.dll" ONLY_IF_DIFFERENT)
endforeach()

file(STRINGS "${gen}/DstSDK.def" exports REGEX "^    \\?")
list(LENGTH exports count)
if(NOT count EQUAL 10)
    message(FATAL_ERROR "Expected ten SDK exports: ${exports}")
endif()
set(provider "${OUT}/consumer/DstSDK.dll")
execute_process(COMMAND "${llvm-readobj}" --coff-exports "${provider}"
    OUTPUT_VARIABLE details COMMAND_ERROR_IS_FATAL ANY)
string(REGEX MATCHALL "Name: [^ \r\n]+" provided "${details}")
list(TRANSFORM provided REPLACE "^Name: " "")
list(SORT provided)
foreach(target IN ITEMS plugin all_calls)
    set(dll "${OUT}/consumers-only/${target}.dll")
    execute_process(COMMAND "${llvm-readobj}" --coff-imports "${dll}"
        OUTPUT_VARIABLE imports COMMAND_ERROR_IS_FATAL ANY)
    string(REGEX MATCHALL "Name: [^ \r\n]+" providers "${imports}")
    if(NOT providers STREQUAL "Name: DstSDK.dll")
        message(FATAL_ERROR "Unexpected provider: ${imports}")
    endif()
    string(REGEX MATCHALL "Symbol: [^ \r\n]+" actual "${imports}")
    list(TRANSFORM actual REPLACE "^Symbol: " "")
    set(expected "${exports}")
    list(TRANSFORM expected STRIP)
    if(target STREQUAL "plugin")
        list(FILTER expected INCLUDE REGEX "^\\?(Add|HasSimulation|Inspect)@")
        list(SORT expected)
        if(NOT provided STREQUAL expected)
            message(FATAL_ERROR "Unexpected provider exports: ${details}")
        endif()
    endif()
    list(SORT expected)
    list(SORT actual)
    if(NOT actual STREQUAL expected)
        message(FATAL_ERROR "${target}: expected ${expected}, got ${actual}")
    endif()
    if(GUM_READER)
        set(missing "${expected}")
        list(REMOVE_ITEM missing ${provided})
        execute_process(COMMAND "${GUM_READER}" "${dll}" "${provider}" ${expected} --missing ${missing}
            COMMAND_ERROR_IS_FATAL ANY)
    endif()
endforeach()
set(core "${OUT}/consumer/dst-sdk-core.dll")
set(virtual_plugin "${OUT}/consumers-only/virtual_plugin.dll")
include("${src}/CheckDescriptor.cmake")
check_descriptor("${llvm-readobj}" "${gen}" "${core}" .natsdk 01010100 example.core 1.2.0)
check_descriptor("${llvm-readobj}" "${gen}" "${virtual_plugin}" .natsdk 01010100 virtual_plugin 0.0.0)
foreach(symbol IN ITEMS LocalOnly Add)
    set(name "${exports}")
    list(TRANSFORM name STRIP)
    list(FILTER name INCLUDE REGEX "^\\?${symbol}@")
    list(LENGTH name count)
    if(NOT count EQUAL 1)
        message(FATAL_ERROR "Expected one ${symbol} in the SDK contract")
    endif()
    set(${symbol}_name "${name}")
endforeach()
function(check_single_import file provider_name expected)
    execute_process(COMMAND "${llvm-readobj}" --coff-imports "${file}" OUTPUT_VARIABLE details COMMAND_ERROR_IS_FATAL ANY)
    string(REGEX MATCHALL "Name: [^ \r\n]+" modules "${details}")
    string(REGEX MATCHALL "Symbol: [^ \r\n]+" symbols "${details}")
    if(NOT modules STREQUAL "Name: ${provider_name}" OR NOT symbols STREQUAL "Symbol: ${expected}")
        message(FATAL_ERROR "Unexpected imports for ${file}: ${details}")
    endif()
endfunction()
check_single_import("${virtual_plugin}" DstSDK.dll "${LocalOnly_name}")
execute_process(COMMAND "${llvm-readobj}" --coff-exports "${virtual_plugin}" OUTPUT_VARIABLE details COMMAND_ERROR_IS_FATAL ANY)
string(REGEX MATCHALL "Name: [^ \r\n]+" entries "${details}")
if(NOT entries STREQUAL "Name: NativeModuleInitialize;Name: NativeModuleShutdown;Name: plugin_tick")
    message(FATAL_ERROR "Unexpected SDK module exports: ${details}")
endif()
check_single_import("${core}" DstSDK.dll "${Add_name}")
check_single_import("${OUT}/consumer/physical_plugin.dll" dst-sdk-core.dll "${LocalOnly_name}")
execute_process(COMMAND "${llvm-readobj}" --coff-exports "${core}" OUTPUT_VARIABLE details COMMAND_ERROR_IS_FATAL ANY)
string(REGEX MATCHALL "Name: [^ \r\n]+" symbols "${details}")
if(NOT symbols STREQUAL "Name: ${LocalOnly_name}")
    message(FATAL_ERROR "Unexpected physical module exports: ${details}")
endif()
if(GUM_READER)
    file(SHA256 "${gen}/DstSdk.hpp" declarations)
    file(SHA256 "${gen}/DstImports.hpp" imports)
    string(SHA256 digest "${declarations}:${imports}")
    execute_process(COMMAND "${GUM_READER}" "${provider}" "expected one SDK descriptor v6 section" --reject
        COMMAND_ERROR_IS_FATAL ANY)
    execute_process(COMMAND "${GUM_READER}" "${virtual_plugin}" "${core}" --virtual "${LocalOnly_name}" "${Add_name}" "${digest}"
        COMMAND_ERROR_IS_FATAL ANY)
    execute_process(COMMAND "${llvm-dlltool}" -m i386:x86-64 -d "${gen}/DstSDK.def" -D Other.dll
        -l "${OUT}/other.lib" COMMAND_ERROR_IS_FATAL ANY)
    execute_process(COMMAND "${clang-cl}" --target=x86_64-pc-windows-msvc /c /GS- /std:c++20
        "/I${prefix}/include" "/Fo${OUT}/other.obj" -- "${src}/ImportPlugin.cpp" COMMAND_ERROR_IS_FATAL ANY)
    execute_process(COMMAND "${lld-link}" /dll /nodefaultlib /noentry /export:plugin_tick
        "${OUT}/other.obj" "${OUT}/other.lib" "/out:${OUT}/wrong.dll" COMMAND_ERROR_IS_FATAL ANY)
    execute_process(COMMAND "${GUM_READER}" "${OUT}/wrong.dll" "${provider}" --wrong-provider
        COMMAND_ERROR_IS_FATAL ANY)
endif()
