cmake_minimum_required(VERSION 3.21)
set(src "${CMAKE_CURRENT_LIST_DIR}/extension")
set(gen "${OUT}/generated")
set(prefix "${OUT}/package")
set(triple x86_64-pc-windows-msvc)
execute_process(COMMAND "${SDK}" --extension profiler "${src}/profiler.hpp" --target "${triple}" --emit-cpp "${gen}"
    COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${CMAKE_COMMAND}" "-DINPUT=${gen}" "-DPREFIX=${prefix}" -DEXTENSION=profiler
    "-DDLLTOOL=${llvm-dlltool}" -P "${src}/../../cmake/PackageWindows.cmake" COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${SDK}" --emit-cpp "${OUT}/engine" --target "${triple}"
    "${src}/../Simulation.bro" "${src}/../Codegen.bro" COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${CMAKE_COMMAND}" "-DINPUT=${OUT}/engine" "-DPREFIX=${OUT}/engine-package"
    "-DDLLTOOL=${llvm-dlltool}" -P "${src}/../../cmake/PackageWindows.cmake" COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${CMAKE_COMMAND}" -G Ninja -S "${src}" -B "${OUT}/build"
    "-DDstSDK_DIR=${OUT}/engine-package/cmake"
    "-Dprofiler_DIR=${prefix}/cmake" "-Dllvm_nm=${llvm-nm}"
    -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=AMD64
    "-DCMAKE_CXX_COMPILER=${clang-cl}" "-DCMAKE_CXX_COMPILER_TARGET=${triple}"
    "-DCMAKE_LINKER=${lld-link}" "-DCMAKE_AR=${llvm-lib}" "-DCMAKE_RC_COMPILER=${llvm-rc}"
    -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCMAKE_BUILD_TYPE=Release COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${CMAKE_COMMAND}" --build "${OUT}/build" COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${llvm-readobj}" --coff-imports "${OUT}/build/client.dll"
    OUTPUT_VARIABLE imports COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${llvm-readobj}" --coff-exports "${OUT}/build/metrics.dll"
    OUTPUT_VARIABLE exports COMMAND_ERROR_IS_FATAL ANY)
string(REGEX MATCHALL "Name: [^ \r\n]+" dlls "${imports}")
file(STRINGS "${gen}/profiler.def" names REGEX "^    \\?")
list(LENGTH names count)
if(NOT dlls STREQUAL "Name: profiler.dll" OR NOT count EQUAL 4)
    message(FATAL_ERROR "Expected four imports from the logical extension: ${imports}")
endif()
execute_process(COMMAND "${llvm-readobj}" --coff-imports "${OUT}/build/optional_client.dll"
    OUTPUT_VARIABLE optional_imports COMMAND_ERROR_IS_FATAL ANY)
file(STRINGS "${OUT}/engine/DstSDK.def" lookup REGEX "^    \\?LookupService@")
string(STRIP "${lookup}" lookup)
string(REGEX MATCHALL "Name: [^ \r\n]+" sources "${optional_imports}")
string(REGEX MATCHALL "Symbol: [^ \r\n]+" symbols "${optional_imports}")
if(NOT sources STREQUAL "Name: DstSDK.dll" OR NOT symbols STREQUAL "Symbol: ${lookup}")
    message(FATAL_ERROR "Expected only the Loader query import: ${optional_imports}")
endif()
include("${CMAKE_CURRENT_LIST_DIR}/CheckDescriptor.cmake")
check_descriptor("${llvm-readobj}" "${OUT}/engine" "${OUT}/build/optional_client.dll" .natsdk 01010100 optional_client 0.0.0)
list(TRANSFORM names STRIP)
foreach(name IN LISTS names)
    string(FIND "${imports}" "Symbol: ${name} " imported)
    string(FIND "${exports}" "Name: ${name}\n" exported)
    if(imported LESS 0 OR exported LESS 0)
        message(FATAL_ERROR "Missing compiler symbol ${name}: ${imports} ${exports}")
    endif()
endforeach()
execute_process(COMMAND "${llvm-readobj}" --coff-imports "${OUT}/build/mixed.dll"
    OUTPUT_VARIABLE mixed COMMAND_ERROR_IS_FATAL ANY)
string(REGEX MATCHALL "Name: [^ \r\n]+" dlls "${mixed}")
list(SORT dlls)
if(NOT dlls STREQUAL "Name: DstSDK.dll;Name: profiler.dll")
    message(FATAL_ERROR "Unexpected mixed imports: ${mixed}")
endif()
if(GUM_READER)
    file(SHA256 "${gen}/profiler.hpp" declarations)
    file(SHA256 "${gen}/profilerImports.hpp" imports_hash)
    string(SHA256 digest "${declarations}:${imports_hash}")
    execute_process(COMMAND "${GUM_READER}" "${OUT}/build/client.dll" "${OUT}/build/metrics.dll"
        --extension "${digest}" - - ${names} COMMAND_ERROR_IS_FATAL ANY)
    file(SHA256 "${OUT}/engine/DstSdk.hpp" declarations)
    file(SHA256 "${OUT}/engine/DstImports.hpp" imports_hash)
    string(SHA256 engine_digest "${declarations}:${imports_hash}")
    file(STRINGS "${OUT}/engine/DstSDK.def" add REGEX "^    \\?Add@")
    string(STRIP "${add}" add)
    execute_process(COMMAND "${GUM_READER}" "${OUT}/build/mixed.dll" "${OUT}/build/combined.dll"
        --extension "${digest}" "${engine_digest}" "${add}" ${names} COMMAND_ERROR_IS_FATAL ANY)
endif()
