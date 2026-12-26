cmake_minimum_required(VERSION 3.21)
project(NativeSdk LANGUAGES CXX)

option(DST_SDK_BUILD_TOOLS "Build the SDK compiler and its tests" ON)

find_package(nlohmann_json 3.11 CONFIG QUIET)
if(NOT TARGET nlohmann_json::nlohmann_json)
    include(FetchContent)
    if(POLICY CMP0135)
        cmake_policy(SET CMP0135 NEW)
    endif()
    FetchContent_Declare(nlohmann_json
        URL https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz
        URL_HASH SHA256=42f6e95cad6ec532fd372391373363b62a14af6d771056dbfc86160e6dfff7aa)
    FetchContent_MakeAvailable(nlohmann_json)
endif()

add_library(native_sdk_types INTERFACE)
target_compile_features(native_sdk_types INTERFACE cxx_std_20)
target_include_directories(native_sdk_types INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/common/include")

add_library(native_sdk_documents common/json/SymbolDocument.cpp)
target_compile_features(native_sdk_documents PUBLIC cxx_std_20)
target_link_libraries(native_sdk_documents PUBLIC nlohmann_json::nlohmann_json)
target_include_directories(native_sdk_documents PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/common/json")

add_library(native_sdk_runtime runtime/Resolution.cpp runtime/BindingRuntime.cpp runtime/LinkPlan.cpp runtime/SymbolDatabase.cpp)
set_target_properties(native_sdk_documents native_sdk_runtime PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(native_sdk_runtime PUBLIC native_sdk_types PRIVATE native_sdk_documents)
target_include_directories(native_sdk_runtime PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/runtime")

option(DST_SDK_GUM_IMPORTS "Inspect plugin imports offline through shared Frida Gum" OFF)
option(DST_SDK_GUM_ELF "Build the Frida Gum ELF module backend" OFF)
set(DST_SDK_GUM_ROOT "" CACHE PATH "Staged shared Gum directory containing include/ and lib/")
if(DST_SDK_GUM_IMPORTS OR DST_SDK_GUM_ELF)
    if(NOT TARGET Frida::Gum)
        find_path(gum_include frida-gum.h PATHS "${DST_SDK_GUM_ROOT}/include" NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH NO_CACHE REQUIRED)
        find_library(gum_library frida-gum PATHS "${DST_SDK_GUM_ROOT}/lib" NO_DEFAULT_PATH NO_CMAKE_FIND_ROOT_PATH NO_CACHE REQUIRED)
        add_library(Frida::Gum UNKNOWN IMPORTED)
        set_target_properties(Frida::Gum PROPERTIES IMPORTED_LOCATION "${gum_library}" INTERFACE_INCLUDE_DIRECTORIES "${gum_include}")
        if(ANDROID)
            target_link_libraries(Frida::Gum INTERFACE log m)
        endif()
    endif()
    add_library(native_sdk_gum_image INTERFACE)
    target_include_directories(native_sdk_gum_image INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/platform/gum")
    target_link_libraries(native_sdk_gum_image INTERFACE Frida::Gum)
endif()
if(DST_SDK_GUM_IMPORTS)
    add_library(native_sdk_gum_imports STATIC platform/gum/GumImports.cpp)
    target_include_directories(native_sdk_gum_imports PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/platform/gum"
        PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/runtime")
    target_link_libraries(native_sdk_gum_imports PUBLIC native_sdk_types PRIVATE native_sdk_gum_image)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/framework/CMakeLists.txt")
    add_subdirectory(framework EXCLUDE_FROM_ALL)
endif()
if(DST_SDK_GUM_ELF)
    add_subdirectory(platform/elf)
endif()

if(NOT DST_SDK_BUILD_TOOLS)
    return()
endif()

set(BROMA_DIR "${CMAKE_CURRENT_SOURCE_DIR}/compiler/broma")
add_subdirectory("${BROMA_DIR}" broma EXCLUDE_FROM_ALL)
add_library(native_sdk_ir compiler/SdkIR.cpp compiler/BromaImport.cpp compiler/Bindings.cpp compiler/CppGenerator.cpp
    compiler/VTableBackend.cpp)
target_include_directories(native_sdk_ir PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/compiler")
target_link_libraries(native_sdk_ir PUBLIC native_sdk_types PRIVATE Broma)

add_executable(native-sdk inspect.cpp)
target_link_libraries(native-sdk PRIVATE native_sdk_ir)
include(cmake/NativeSdk.cmake)

set(DST_SDK_CLANG_ROOT "" CACHE PATH "Optional LLVM installation with clang-c/Index.h and libclang")
if(DST_SDK_CLANG_ROOT)
    find_path(clang_include clang-c/Index.h PATHS "${DST_SDK_CLANG_ROOT}/include" NO_DEFAULT_PATH NO_CACHE REQUIRED)
    find_library(clang_library NAMES clang libclang PATHS "${DST_SDK_CLANG_ROOT}/lib" NO_DEFAULT_PATH NO_CACHE REQUIRED)
    find_program(clang_driver clang PATHS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH NO_CACHE REQUIRED)
    execute_process(COMMAND "${clang_driver}" -print-resource-dir OUTPUT_VARIABLE clang_resources
                    OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
    file(TO_CMAKE_PATH "${clang_resources}" clang_resources)
    add_library(native_sdk_libclang INTERFACE)
    target_compile_definitions(native_sdk_libclang INTERFACE DST_CLANG_RESOURCES="${clang_resources}")
    target_include_directories(native_sdk_libclang INTERFACE "${clang_include}")
    target_link_libraries(native_sdk_libclang INTERFACE "${clang_library}")
    add_library(native_sdk_clang compiler/ClangTarget.cpp compiler/ClangAnalysis.cpp)
    target_link_libraries(native_sdk_clang PUBLIC native_sdk_ir PRIVATE native_sdk_libclang)
    target_link_libraries(native-sdk PRIVATE native_sdk_clang)
    target_compile_definitions(native-sdk PRIVATE DST_SDK_CLANG)
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(native-sdk-test tests/IRTest.cpp)
    target_link_libraries(native-sdk-test PRIVATE native_sdk_ir)
    add_test(NAME sdk-ir COMMAND native-sdk-test "${CMAKE_CURRENT_SOURCE_DIR}/tests" "${BROMA_DIR}/test")
    set(fixtures "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    add_subdirectory(tests/product)
    if(TARGET native_sdk_framework)
        add_executable(native-sdk-framework-test tests/FrameworkTest.cpp)
        target_link_libraries(native-sdk-framework-test PRIVATE native_sdk_framework)
        add_test(NAME sdk-framework COMMAND native-sdk-framework-test)
        native_sdk_add_loader(native-sdk-loader-fixture ENTRY tests/LoaderEntry.cpp BACKEND tests/LoaderBackend.cpp)
        add_executable(native-sdk-loader-driver-test tests/LoaderTest.cpp)
        target_link_libraries(native-sdk-loader-driver-test PRIVATE native-sdk-loader-fixture)
        add_test(NAME sdk-loader-driver COMMAND native-sdk-loader-driver-test)
        add_executable(native-sdk-admission-test tests/AdmissionTest.cpp)
        target_link_libraries(native-sdk-admission-test PRIVATE native_sdk_framework)
        add_test(NAME sdk-module-admission COMMAND native-sdk-admission-test)
        add_executable(native-sdk-session-test tests/SessionTest.cpp)
        target_link_libraries(native-sdk-session-test PRIVATE native_sdk_framework)
        add_test(NAME sdk-module-session COMMAND native-sdk-session-test)
        add_executable(native-sdk-lifecycle-test tests/LifecycleTest.cpp)
        target_link_libraries(native-sdk-lifecycle-test PRIVATE native_sdk_framework)
        add_test(NAME sdk-module-lifecycle COMMAND native-sdk-lifecycle-test)
        foreach(test IN ITEMS admission session lifecycle)
            target_include_directories(native-sdk-${test}-test PRIVATE framework/internal)
        endforeach()
        if(NOT CMAKE_CROSSCOMPILING)
            add_test(NAME sdk-module-host-standalone COMMAND "${CMAKE_CTEST_COMMAND}"
                --build-and-test "${fixtures}/host" "${CMAKE_CURRENT_BINARY_DIR}/standalone-host"
                --build-target host-consumer
                --build-generator "${CMAKE_GENERATOR}" --build-config "$<CONFIG>"
                --build-options -DBUILD_TESTING=OFF -DDST_SDK_BUILD_TOOLS=OFF
                    "-DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}" "-DCMAKE_CXX_FLAGS=${CMAKE_CXX_FLAGS}"
                    "-DCMAKE_OSX_ARCHITECTURES=${CMAKE_OSX_ARCHITECTURES}"
                    "-Dnlohmann_json_DIR=${nlohmann_json_DIR}"
                    "-DFETCHCONTENT_SOURCE_DIR_NLOHMANN_JSON=${nlohmann_json_SOURCE_DIR}"
                --test-command host-consumer)
        endif()
    endif()
    if(DST_SDK_GUM_IMPORTS)
        add_executable(native-sdk-pe-reader tests/PeReader.cpp)
        target_link_libraries(native-sdk-pe-reader PRIVATE native_sdk_framework native_sdk_gum_imports Frida::Gum)
    endif()
    if(DST_SDK_CLANG_ROOT)
        find_program(sdk_ninja ninja NO_CACHE)
        set(windows_tools)
        foreach(tool IN ITEMS llvm-dlltool clang-cl lld-link llvm-lib llvm-rc llvm-readobj llvm-nm)
            find_program(sdk_${tool} "${tool}" PATHS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH NO_CACHE)
            if(NOT sdk_${tool})
                set(windows_tools)
                break()
            endif()
            list(APPEND windows_tools "-D${tool}=${sdk_${tool}}")
        endforeach()
        if(sdk_ninja AND windows_tools)
            set(DST_SDK_PE_READER "" CACHE FILEPATH "Optional separately built native-sdk-pe-reader for cross-architecture tests")
            set(pe_reader "${DST_SDK_PE_READER}")
            if(TARGET native-sdk-pe-reader)
                set(pe_reader "$<TARGET_FILE:native-sdk-pe-reader>")
            endif()
            add_test(NAME sdk-windows-package COMMAND "${CMAKE_COMMAND}"
                "-DSDK=$<TARGET_FILE:native-sdk>" "-DOUT=${CMAKE_CURRENT_BINARY_DIR}/windows-package"
                ${windows_tools} "-DGUM_READER=${pe_reader}"
                -P "${fixtures}/CheckWindows.cmake")
            add_test(NAME sdk-extension-package COMMAND "${CMAKE_COMMAND}"
                "-DSDK=$<TARGET_FILE:native-sdk>" "-DOUT=${CMAKE_CURRENT_BINARY_DIR}/extension-package"
                ${windows_tools} "-DGUM_READER=${pe_reader}" -P "${fixtures}/CheckExtension.cmake")
            if(CMAKE_HOST_WIN32 AND CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64)$")
                find_package(Python3 REQUIRED COMPONENTS Interpreter)
                add_test(NAME sdk-windows-loader COMMAND "${Python3_EXECUTABLE}"
                    "${fixtures}/windows/check_loader.py" "${CMAKE_CURRENT_BINARY_DIR}/windows-package/consumer")
                set_tests_properties(sdk-windows-package PROPERTIES FIXTURES_SETUP windows_dlls)
                set_tests_properties(sdk-windows-loader PROPERTIES FIXTURES_REQUIRED windows_dlls)
            endif()
        endif()
        find_program(llvm_nm llvm-nm PATHS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH NO_CACHE)
        if(llvm_nm)
            foreach(triple IN ITEMS x86_64-pc-windows-msvc x86_64-unknown-linux-gnu)
                add_test(NAME sdk-native-${triple} COMMAND "${CMAKE_COMMAND}"
                    "-DSDK=$<TARGET_FILE:native-sdk>" "-DCLANG=${clang_driver}" "-DNM=${llvm_nm}"
                    "-DTRIPLE=${triple}" "-DOUT=${CMAKE_CURRENT_BINARY_DIR}/${triple}" "-DREADER=${sdk_llvm-readobj}"
                    "-DGUM_READER=${pe_reader}" "-DLLD=${DST_SDK_CLANG_ROOT}/bin/ld.lld"
                    -P "${fixtures}/CheckNative.cmake")
            endforeach()
        endif()
    endif()
    if(TARGET native_sdk_clang)
        add_executable(native-sdk-analysis-test tests/ClangAnalysisTest.cpp)
        target_link_libraries(native-sdk-analysis-test PRIVATE native_sdk_clang)
        add_test(NAME sdk-clang-analysis COMMAND native-sdk-analysis-test)
        set(extension_out "${CMAKE_CURRENT_BINARY_DIR}/extension-contract")
        add_custom_command(OUTPUT "${extension_out}/profiler.hpp" "${extension_out}/profilerImports.hpp"
                                  "${extension_out}/profilerBindings.hpp"
            COMMAND native-sdk --extension profiler "${fixtures}/extension/profiler.hpp"
                --target x86_64-unknown-linux-gnu --emit-cpp "${extension_out}"
            DEPENDS native-sdk "${fixtures}/extension/profiler.hpp" VERBATIM)
        add_executable(native-sdk-extension-test tests/ExtensionTest.cpp "${extension_out}/profilerBindings.hpp")
        target_include_directories(native-sdk-extension-test PRIVATE "${extension_out}")
        target_link_libraries(native-sdk-extension-test PRIVATE native_sdk_runtime native_sdk_clang)
        add_test(NAME sdk-extension-contract COMMAND native-sdk-extension-test)
    endif()
    add_executable(native-sdk-resolution-test tests/ResolutionTest.cpp)
    target_link_libraries(native-sdk-resolution-test PRIVATE native_sdk_ir native_sdk_runtime)
    add_test(NAME sdk-resolution COMMAND native-sdk-resolution-test "${fixtures}")
    add_test(NAME sdk-lookup COMMAND native-sdk --lookup "Simulation::Update(float)"
             "${fixtures}/Simulation.bro" "${fixtures}/Bindings.bro")
    set_tests_properties(sdk-lookup PROPERTIES PASS_REGULAR_EXPRESSION "win=0x0")
    add_test(NAME sdk-conflict COMMAND native-sdk "${fixtures}/Conflict.bro" "${fixtures}/Simulation.bro")
    set_tests_properties(sdk-conflict PROPERTIES WILL_FAIL TRUE)
    add_test(NAME sdk-bind COMMAND native-sdk --bind win "${fixtures}/Simulation.win.bro"
             --lookup "Simulation::Update(float)" "${fixtures}/Simulation.bro")
    set_tests_properties(sdk-bind PROPERTIES PASS_REGULAR_EXPRESSION "where\\(VerifyUpdate\\)")

    set(generated "${CMAKE_CURRENT_BINARY_DIR}/generated")
    set(inputs "${fixtures}/Simulation.bro" "${fixtures}/Codegen.bro")
    add_custom_command(
        OUTPUT "${generated}/DstSdk.hpp" "${generated}/DstBindings.hpp" "${generated}/DstImports.hpp"
        COMMAND native-sdk --emit-cpp "${generated}" ${inputs} --bind win "${fixtures}/Simulation.win.bro"
                --bind win "${fixtures}/Codegen.win.bro"
        DEPENDS native-sdk ${inputs} "${fixtures}/Simulation.win.bro" "${fixtures}/Codegen.win.bro"
        VERBATIM)
    add_custom_target(native-sdk-fixtures DEPENDS "${generated}/DstSdk.hpp" "${generated}/DstBindings.hpp" "${generated}/DstImports.hpp")
    if((APPLE OR CMAKE_SYSTEM_NAME STREQUAL "Linux") AND NOT CMAKE_CROSSCOMPILING
       AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        add_library(native-sdk-provider SHARED tests/ImportProvider.cpp)
        add_library(native-sdk-plugin MODULE tests/ImportPlugin.cpp)
        add_executable(native-sdk-import-host tests/ImportHost.cpp)
        foreach(target IN ITEMS native-sdk-provider native-sdk-plugin native-sdk-import-host)
            add_dependencies(${target} native-sdk-fixtures)
            target_include_directories(${target} PRIVATE "${generated}")
            target_compile_features(${target} PRIVATE cxx_std_20)
        endforeach()
        target_compile_definitions(native-sdk-provider PUBLIC DST_SDK_DIRECT_IMPORTS)
        target_link_libraries(native-sdk-plugin PRIVATE native-sdk-provider)
        target_link_libraries(native-sdk-import-host PRIVATE native_sdk_runtime ${CMAKE_DL_LIBS})
        if(DST_SDK_GUM_IMPORTS)
            target_link_libraries(native-sdk-import-host PRIVATE native_sdk_gum_imports Frida::Gum)
            target_compile_definitions(native-sdk-import-host PRIVATE DST_SDK_GUM_IMPORTS)
            add_test(NAME sdk-gum-imports COMMAND native-sdk-import-host $<TARGET_FILE:native-sdk-plugin>)
            add_library(native-sdk-derived SHARED tests/DerivedProvider.cpp)
            add_dependencies(native-sdk-derived native-sdk-fixtures)
            target_include_directories(native-sdk-derived PUBLIC "${generated}")
            target_compile_features(native-sdk-derived PUBLIC cxx_std_20)
            target_link_libraries(native-sdk-derived PUBLIC native-sdk-provider)
            add_executable(native-sdk-dependency-test tests/DependencyTest.cpp)
            add_dependencies(native-sdk-dependency-test native-sdk-fixtures)
            target_link_libraries(native-sdk-dependency-test PRIVATE native-sdk-derived native_sdk_runtime native_sdk_gum_imports Frida::Gum)
            add_test(NAME sdk-gum-dependencies COMMAND native-sdk-dependency-test
                $<TARGET_FILE:native-sdk-derived> $<TARGET_FILE:native-sdk-provider>)
        endif()
        add_test(NAME sdk-direct-imports COMMAND "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
            "-DPLUGIN=$<TARGET_FILE:native-sdk-plugin>" "-DHOST=$<TARGET_FILE:native-sdk-import-host>"
            -P "${fixtures}/CheckImports.cmake")
        if(DST_SDK_CLANG_ROOT AND TARGET native-sdk-lifecycle-test)
            add_subdirectory(tests/loader)
        endif()
    endif()
    add_executable(native-sdk-consumer tests/GeneratedConsumer.cpp)
    add_executable(native-sdk-runtime-test tests/RuntimeTest.cpp)
    add_executable(native-sdk-provider-test tests/ProviderTest.cpp)
    add_executable(native-sdk-database-test tests/DatabaseTest.cpp)
    foreach(consumer IN ITEMS native-sdk-consumer native-sdk-runtime-test native-sdk-provider-test native-sdk-database-test)
        add_dependencies(${consumer} native-sdk-fixtures)
        target_include_directories(${consumer} PRIVATE "${generated}")
        target_link_libraries(${consumer} PRIVATE native_sdk_runtime)
    endforeach()
    add_test(NAME sdk-generated-consumer COMMAND native-sdk-consumer)
    add_test(NAME sdk-binding-runtime COMMAND native-sdk-runtime-test)
    add_test(NAME sdk-provider-selection COMMAND native-sdk-provider-test)
    if(NOT CMAKE_CROSSCOMPILING)
        add_test(NAME sdk-runtime-standalone COMMAND "${CMAKE_CTEST_COMMAND}"
            --build-and-test "${fixtures}/standalone" "${CMAKE_CURRENT_BINARY_DIR}/standalone"
            --build-generator "${CMAKE_GENERATOR}" --build-config "$<CONFIG>"
            --build-options "-DGENERATED=${generated}" "-DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
                "-DCMAKE_CXX_FLAGS=${CMAKE_CXX_FLAGS}" "-Dnlohmann_json_DIR=${nlohmann_json_DIR}"
                "-DFETCHCONTENT_SOURCE_DIR_NLOHMANN_JSON=${nlohmann_json_SOURCE_DIR}"
            --test-command standalone-consumer)
    endif()
    add_test(NAME sdk-symbol-database COMMAND native-sdk-database-test "${CMAKE_CURRENT_BINARY_DIR}/test.symbols.json")
endif()
