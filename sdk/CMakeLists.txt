cmake_minimum_required(VERSION 3.21)
project(DstSdk LANGUAGES CXX)

option(DST_SDK_BUILD_TOOLS "Build the compiler, offline knowledge tools and their tests" ON)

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

add_library(dst_sdk_types INTERFACE)
target_compile_features(dst_sdk_types INTERFACE cxx_std_20)
target_include_directories(dst_sdk_types INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/common/include")

add_library(dst_sdk_documents common/json/SymbolDocument.cpp)
target_compile_features(dst_sdk_documents PUBLIC cxx_std_20)
target_link_libraries(dst_sdk_documents PUBLIC nlohmann_json::nlohmann_json)
target_include_directories(dst_sdk_documents PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/common/json")

add_library(dst_sdk_runtime runtime/Resolution.cpp runtime/BindingRuntime.cpp runtime/LinkPlan.cpp runtime/SymbolDatabase.cpp)
target_link_libraries(dst_sdk_runtime PUBLIC dst_sdk_types PRIVATE dst_sdk_documents)
target_include_directories(dst_sdk_runtime PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/runtime")

option(DST_SDK_GUM_IMPORTS "Inspect plugin imports offline through shared Frida Gum" OFF)
set(DST_SDK_GUM_ROOT "" CACHE PATH "Staged shared Gum directory containing include/ and lib/")
if(DST_SDK_GUM_IMPORTS)
    if(NOT TARGET Frida::Gum)
        find_path(gum_include frida-gum.h PATHS "${DST_SDK_GUM_ROOT}/include" NO_DEFAULT_PATH NO_CACHE REQUIRED)
        find_library(gum_library frida-gum PATHS "${DST_SDK_GUM_ROOT}/lib" NO_DEFAULT_PATH NO_CACHE REQUIRED)
        add_library(Frida::Gum UNKNOWN IMPORTED)
        set_target_properties(Frida::Gum PROPERTIES IMPORTED_LOCATION "${gum_library}" INTERFACE_INCLUDE_DIRECTORIES "${gum_include}")
    endif()
    add_library(dst_sdk_gum_imports STATIC runtime/GumImports.cpp)
    target_compile_features(dst_sdk_gum_imports PUBLIC cxx_std_20)
    target_include_directories(dst_sdk_gum_imports PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/runtime")
    target_link_libraries(dst_sdk_gum_imports PRIVATE Frida::Gum)
endif()

if(NOT DST_SDK_BUILD_TOOLS)
    return()
endif()

set(BROMA_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../3rd/Broma")
add_subdirectory("${BROMA_DIR}" broma EXCLUDE_FROM_ALL)
add_library(dst_sdk_ir compiler/SdkIR.cpp compiler/BromaImport.cpp compiler/Bindings.cpp compiler/CppGenerator.cpp)
target_include_directories(dst_sdk_ir PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/compiler")
target_link_libraries(dst_sdk_ir PUBLIC dst_sdk_types PRIVATE Broma)

set(knowledge "${CMAKE_CURRENT_SOURCE_DIR}/../tools/dst_knowledge")
add_library(dst_sdk_knowledge "${knowledge}/Knowledge.cpp" "${knowledge}/TypeKnowledge.cpp"
    "${knowledge}/KnowledgeArchive.cpp" "${knowledge}/KnowledgeDiff.cpp")
target_include_directories(dst_sdk_knowledge PUBLIC "${knowledge}")
target_link_libraries(dst_sdk_knowledge PUBLIC dst_sdk_ir PRIVATE dst_sdk_documents)

add_executable(dst-sdk inspect.cpp "${knowledge}/ArchiveCommand.cpp")
target_link_libraries(dst-sdk PRIVATE dst_sdk_knowledge)

set(DST_SDK_CLANG_ROOT "" CACHE PATH "Optional LLVM installation with clang-c/Index.h and libclang")
option(DST_SDK_LAYOUT "Enable compiler layout inspection with clang-cpp and LLVM" OFF)
if(DST_SDK_LAYOUT AND NOT DST_SDK_CLANG_ROOT)
    message(FATAL_ERROR "DST_SDK_LAYOUT requires DST_SDK_CLANG_ROOT")
endif()
if(DST_SDK_CLANG_ROOT)
    find_path(clang_include clang-c/Index.h PATHS "${DST_SDK_CLANG_ROOT}/include" NO_DEFAULT_PATH NO_CACHE REQUIRED)
    find_library(clang_library NAMES clang libclang PATHS "${DST_SDK_CLANG_ROOT}/lib" NO_DEFAULT_PATH NO_CACHE REQUIRED)
    find_program(clang_driver clang PATHS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH NO_CACHE REQUIRED)
    execute_process(COMMAND "${clang_driver}" -print-resource-dir OUTPUT_VARIABLE clang_resources
                    OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
    add_library(dst_sdk_clang "${knowledge}/ClangImport.cpp" compiler/ClangTarget.cpp)
    target_compile_definitions(dst_sdk_clang PRIVATE DST_CLANG_RESOURCES="${clang_resources}")
    target_include_directories(dst_sdk_clang PRIVATE "${clang_include}")
    target_link_libraries(dst_sdk_clang PUBLIC dst_sdk_knowledge PRIVATE "${clang_library}")
    target_link_libraries(dst-sdk PRIVATE dst_sdk_clang)
    target_compile_definitions(dst-sdk PRIVATE DST_SDK_CLANG)
    if(DST_SDK_LAYOUT)
        find_library(clang_cpp NAMES clang-cpp PATHS "${DST_SDK_CLANG_ROOT}/lib" NO_DEFAULT_PATH NO_CACHE REQUIRED)
        find_library(llvm_library NAMES LLVM PATHS "${DST_SDK_CLANG_ROOT}/lib" NO_DEFAULT_PATH NO_CACHE REQUIRED)
        target_sources(dst_sdk_clang PRIVATE "${knowledge}/ClangLayout.cpp")
        target_link_libraries(dst_sdk_clang PRIVATE "${clang_cpp}" "${llvm_library}")
        target_compile_definitions(dst-sdk PRIVATE DST_SDK_LAYOUT)
    endif()
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(dst-sdk-test tests/IRTest.cpp)
    target_link_libraries(dst-sdk-test PRIVATE dst_sdk_ir)
    add_test(NAME sdk-ir COMMAND dst-sdk-test "${CMAKE_CURRENT_SOURCE_DIR}/tests" "${BROMA_DIR}/test")
    set(fixtures "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    # Host-side lifecycle integration stays out of the standalone SDK runtime.
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../src/ModuleHost/CMakeLists.txt")
        if(NOT TARGET dst_module_host)
            add_subdirectory("../src/ModuleHost" module-host)
        endif()
        add_executable(dst-sdk-admission-test tests/AdmissionTest.cpp)
        target_link_libraries(dst-sdk-admission-test PRIVATE dst_module_host)
        add_test(NAME sdk-module-admission COMMAND dst-sdk-admission-test)
        add_executable(dst-sdk-session-test tests/SessionTest.cpp)
        target_link_libraries(dst-sdk-session-test PRIVATE dst_module_host)
        add_test(NAME sdk-module-session COMMAND dst-sdk-session-test)
        add_executable(dst-sdk-lifecycle-test tests/LifecycleTest.cpp)
        target_link_libraries(dst-sdk-lifecycle-test PRIVATE dst_module_host)
        add_test(NAME sdk-module-lifecycle COMMAND dst-sdk-lifecycle-test)
        if(NOT CMAKE_CROSSCOMPILING)
            add_test(NAME sdk-module-host-standalone COMMAND "${CMAKE_CTEST_COMMAND}"
                --build-and-test "${fixtures}/host" "${CMAKE_CURRENT_BINARY_DIR}/standalone-host"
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
        add_executable(dst-sdk-pe-reader tests/PeReader.cpp)
        target_link_libraries(dst-sdk-pe-reader PRIVATE dst_module_host Frida::Gum)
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
            set(DST_SDK_PE_READER "" CACHE FILEPATH "Optional separately built dst-sdk-pe-reader for cross-architecture tests")
            set(pe_reader "${DST_SDK_PE_READER}")
            if(TARGET dst-sdk-pe-reader)
                set(pe_reader "$<TARGET_FILE:dst-sdk-pe-reader>")
            endif()
            add_test(NAME sdk-windows-package COMMAND "${CMAKE_COMMAND}"
                "-DSDK=$<TARGET_FILE:dst-sdk>" "-DOUT=${CMAKE_CURRENT_BINARY_DIR}/windows-package"
                ${windows_tools} "-DGUM_READER=${pe_reader}"
                -P "${fixtures}/CheckWindows.cmake")
            add_test(NAME sdk-extension-package COMMAND "${CMAKE_COMMAND}"
                "-DSDK=$<TARGET_FILE:dst-sdk>" "-DOUT=${CMAKE_CURRENT_BINARY_DIR}/extension-package"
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
                    "-DSDK=$<TARGET_FILE:dst-sdk>" "-DCLANG=${clang_driver}" "-DNM=${llvm_nm}"
                    "-DTRIPLE=${triple}" "-DOUT=${CMAKE_CURRENT_BINARY_DIR}/${triple}" "-DREADER=${sdk_llvm-readobj}"
                    "-DGUM_READER=${pe_reader}" "-DLLD=${DST_SDK_CLANG_ROOT}/bin/ld.lld"
                    -P "${fixtures}/CheckNative.cmake")
            endforeach()
        endif()
    endif()
    add_executable(dst-sdk-archive-test tests/ArchiveTest.cpp)
    target_link_libraries(dst-sdk-archive-test PRIVATE dst_sdk_knowledge)
    add_test(NAME sdk-archive COMMAND dst-sdk-archive-test "${CMAKE_CURRENT_BINARY_DIR}/archive-test.json")
    add_executable(dst-sdk-diff-test tests/DiffTest.cpp)
    target_link_libraries(dst-sdk-diff-test PRIVATE dst_sdk_knowledge)
    set(diff_file "${CMAKE_CURRENT_BINARY_DIR}/diff-test.json")
    add_test(NAME sdk-diff COMMAND dst-sdk-diff-test "${diff_file}")
    set_tests_properties(sdk-diff PROPERTIES FIXTURES_SETUP diff_archive)
    add_test(NAME sdk-diff-cli COMMAND dst-sdk --archive diff "${diff_file}" old new --id fn)
    set_tests_properties(sdk-diff-cli PROPERTIES FIXTURES_REQUIRED diff_archive
        PASS_REGULAR_EXPRESSION "build-changed.*key-changed id=fn identity.*changed id=fn parameter.*review=adapter/abi.*differences=4 unchanged=1")
    if(DST_SDK_LAYOUT)
        add_executable(dst-sdk-layout-test tests/LayoutTest.cpp)
        target_link_libraries(dst-sdk-layout-test PRIVATE dst_sdk_clang)
        add_test(NAME sdk-layout COMMAND dst-sdk-layout-test "${fixtures}/Layout.hpp")
        add_test(NAME sdk-layout-query COMMAND dst-sdk --layout demo::Combined --clang-android64 "${fixtures}/Layout.hpp")
        set_tests_properties(sdk-layout-query PROPERTIES PASS_REGULAR_EXPRESSION "size=0x10 align=0x4.*0x4 base.*0x8 field values")
        add_test(NAME sdk-layout-incomplete COMMAND dst-sdk --layout demo::Opaque --clang-android64 "${fixtures}/Layout.hpp")
        set_tests_properties(sdk-layout-incomplete PROPERTIES WILL_FAIL TRUE)
    endif()
    if(TARGET dst_sdk_clang)
        set(extension_out "${CMAKE_CURRENT_BINARY_DIR}/extension-contract")
        add_custom_command(OUTPUT "${extension_out}/profiler.hpp" "${extension_out}/profilerImports.hpp"
                                  "${extension_out}/profilerBindings.hpp"
            COMMAND dst-sdk --extension profiler "${fixtures}/extension/profiler.hpp"
                --target x86_64-unknown-linux-gnu --emit-cpp "${extension_out}"
            DEPENDS dst-sdk "${fixtures}/extension/profiler.hpp" VERBATIM)
        add_executable(dst-sdk-extension-test tests/ExtensionTest.cpp "${extension_out}/profilerBindings.hpp")
        target_include_directories(dst-sdk-extension-test PRIVATE "${extension_out}")
        target_link_libraries(dst-sdk-extension-test PRIVATE dst_sdk_runtime dst_sdk_clang)
        add_test(NAME sdk-extension-contract COMMAND dst-sdk-extension-test)
        add_executable(dst-sdk-clang-test tests/ClangTest.cpp)
        target_link_libraries(dst-sdk-clang-test PRIVATE dst_sdk_clang)
        add_test(NAME sdk-clang-import COMMAND dst-sdk-clang-test "${fixtures}")
        add_test(NAME sdk-clang-report COMMAND dst-sdk --types --clang-android64 "${fixtures}/Simulation.hpp"
                 "${fixtures}/Simulation.bro")
        set_tests_properties(sdk-clang-report PROPERTIES PASS_REGULAR_EXPRESSION "shared=6 conflicts=0")
        add_test(NAME sdk-clang-conflict COMMAND dst-sdk --types --clang-android64 "${fixtures}/Simulation.hpp"
                 "${fixtures}/Conflict.bro")
        set_tests_properties(sdk-clang-conflict PROPERTIES WILL_FAIL TRUE)
    endif()
    add_executable(dst-sdk-type-test tests/TypeKnowledgeTest.cpp)
    target_link_libraries(dst-sdk-type-test PRIVATE dst_sdk_knowledge)
    add_test(NAME sdk-type-knowledge COMMAND dst-sdk-type-test "${fixtures}")
    add_test(NAME sdk-types COMMAND dst-sdk --types "${fixtures}/Simulation.bro" "${fixtures}/Bindings.bro")
    set_tests_properties(sdk-types PROPERTIES PASS_REGULAR_EXPRESSION "Simulation::Inspect\\(Entity const\\*\\) parameter\\[0\\]")
    add_executable(dst-sdk-knowledge-test tests/KnowledgeTest.cpp)
    target_link_libraries(dst-sdk-knowledge-test PRIVATE dst_sdk_knowledge)
    add_test(NAME sdk-knowledge COMMAND dst-sdk-knowledge-test "${fixtures}/Simulation.bro" "${CMAKE_CURRENT_BINARY_DIR}")
    add_executable(dst-sdk-resolution-test tests/ResolutionTest.cpp)
    target_link_libraries(dst-sdk-resolution-test PRIVATE dst_sdk_ir dst_sdk_runtime)
    add_test(NAME sdk-resolution COMMAND dst-sdk-resolution-test "${fixtures}")
    add_test(NAME sdk-lookup COMMAND dst-sdk --lookup "Simulation::Update(float)"
             "${fixtures}/Simulation.bro" "${fixtures}/Bindings.bro")
    set_tests_properties(sdk-lookup PROPERTIES PASS_REGULAR_EXPRESSION "win=0x0")
    add_test(NAME sdk-conflict COMMAND dst-sdk "${fixtures}/Conflict.bro" "${fixtures}/Simulation.bro")
    set_tests_properties(sdk-conflict PROPERTIES WILL_FAIL TRUE)
    add_test(NAME sdk-bind COMMAND dst-sdk --bind win "${fixtures}/Simulation.win.bro"
             --lookup "Simulation::Update(float)" "${fixtures}/Simulation.bro")
    set_tests_properties(sdk-bind PROPERTIES PASS_REGULAR_EXPRESSION "where\\(VerifyUpdate\\)")

    set(generated "${CMAKE_CURRENT_BINARY_DIR}/generated")
    set(inputs "${fixtures}/Simulation.bro" "${fixtures}/Codegen.bro")
    add_custom_command(
        OUTPUT "${generated}/DstSdk.hpp" "${generated}/DstBindings.hpp" "${generated}/DstImports.hpp"
        COMMAND dst-sdk --emit-cpp "${generated}" ${inputs} --bind win "${fixtures}/Simulation.win.bro"
                --bind win "${fixtures}/Codegen.win.bro"
        DEPENDS dst-sdk ${inputs} "${fixtures}/Simulation.win.bro" "${fixtures}/Codegen.win.bro"
        VERBATIM)
    add_custom_target(dst-sdk-fixtures DEPENDS "${generated}/DstSdk.hpp" "${generated}/DstBindings.hpp" "${generated}/DstImports.hpp")
    if((APPLE OR CMAKE_SYSTEM_NAME STREQUAL "Linux") AND NOT CMAKE_CROSSCOMPILING
       AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        add_library(dst-sdk-provider SHARED tests/ImportProvider.cpp)
        add_library(dst-sdk-plugin MODULE tests/ImportPlugin.cpp)
        add_executable(dst-sdk-import-host tests/ImportHost.cpp)
        foreach(target IN ITEMS dst-sdk-provider dst-sdk-plugin dst-sdk-import-host)
            add_dependencies(${target} dst-sdk-fixtures)
            target_include_directories(${target} PRIVATE "${generated}")
            target_compile_features(${target} PRIVATE cxx_std_20)
        endforeach()
        target_compile_definitions(dst-sdk-provider PUBLIC DST_SDK_DIRECT_IMPORTS)
        target_link_libraries(dst-sdk-plugin PRIVATE dst-sdk-provider)
        target_link_libraries(dst-sdk-import-host PRIVATE dst_sdk_runtime ${CMAKE_DL_LIBS})
        if(DST_SDK_GUM_IMPORTS)
            target_link_libraries(dst-sdk-import-host PRIVATE dst_sdk_gum_imports Frida::Gum)
            target_compile_definitions(dst-sdk-import-host PRIVATE DST_SDK_GUM_IMPORTS)
            add_test(NAME sdk-gum-imports COMMAND dst-sdk-import-host $<TARGET_FILE:dst-sdk-plugin>)
            add_library(dst-sdk-derived SHARED tests/DerivedProvider.cpp)
            add_dependencies(dst-sdk-derived dst-sdk-fixtures)
            target_include_directories(dst-sdk-derived PUBLIC "${generated}")
            target_compile_features(dst-sdk-derived PUBLIC cxx_std_20)
            target_link_libraries(dst-sdk-derived PUBLIC dst-sdk-provider)
            add_executable(dst-sdk-dependency-test tests/DependencyTest.cpp)
            add_dependencies(dst-sdk-dependency-test dst-sdk-fixtures)
            target_link_libraries(dst-sdk-dependency-test PRIVATE dst-sdk-derived dst_sdk_runtime dst_sdk_gum_imports Frida::Gum)
            add_test(NAME sdk-gum-dependencies COMMAND dst-sdk-dependency-test
                $<TARGET_FILE:dst-sdk-derived> $<TARGET_FILE:dst-sdk-provider>)
        endif()
        add_test(NAME sdk-direct-imports COMMAND "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
            "-DPLUGIN=$<TARGET_FILE:dst-sdk-plugin>" "-DHOST=$<TARGET_FILE:dst-sdk-import-host>"
            -P "${fixtures}/CheckImports.cmake")
        if(DST_SDK_CLANG_ROOT AND TARGET dst-sdk-lifecycle-test)
            add_subdirectory(tests/loader)
        endif()
    endif()
    add_executable(dst-sdk-consumer tests/GeneratedConsumer.cpp)
    add_executable(dst-sdk-runtime-test tests/RuntimeTest.cpp)
    add_executable(dst-sdk-provider-test tests/ProviderTest.cpp)
    add_executable(dst-sdk-database-test tests/DatabaseTest.cpp)
    foreach(consumer IN ITEMS dst-sdk-consumer dst-sdk-runtime-test dst-sdk-provider-test dst-sdk-database-test)
        add_dependencies(${consumer} dst-sdk-fixtures)
        target_include_directories(${consumer} PRIVATE "${generated}")
        target_link_libraries(${consumer} PRIVATE dst_sdk_runtime)
    endforeach()
    add_test(NAME sdk-generated-consumer COMMAND dst-sdk-consumer)
    add_test(NAME sdk-binding-runtime COMMAND dst-sdk-runtime-test)
    add_test(NAME sdk-provider-selection COMMAND dst-sdk-provider-test)
    if(NOT CMAKE_CROSSCOMPILING)
        add_test(NAME sdk-runtime-standalone COMMAND "${CMAKE_CTEST_COMMAND}"
            --build-and-test "${fixtures}/standalone" "${CMAKE_CURRENT_BINARY_DIR}/standalone"
            --build-generator "${CMAKE_GENERATOR}" --build-config "$<CONFIG>"
            --build-options "-DGENERATED=${generated}" "-DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
                "-DCMAKE_CXX_FLAGS=${CMAKE_CXX_FLAGS}" "-Dnlohmann_json_DIR=${nlohmann_json_DIR}"
                "-DFETCHCONTENT_SOURCE_DIR_NLOHMANN_JSON=${nlohmann_json_SOURCE_DIR}"
            --test-command standalone-consumer)
    endif()
    add_test(NAME sdk-symbol-database COMMAND dst-sdk-database-test "${CMAKE_CURRENT_BINARY_DIR}/test.symbols.json")
    find_package(Python3 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        file(SHA256 "${fixtures}/Simulation.bro" fixture_digest)
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${fixtures}/Simulation.bro")
        add_test(NAME sdk-export-symbols COMMAND "${Python3_EXECUTABLE}"
                 "${CMAKE_CURRENT_SOURCE_DIR}/../tools/symmatch/export_symbols.py"
                 --platform win --names "${fixtures}/Names.tsv" --module "${fixtures}/Simulation.bro"
                 --out "${generated}" --base 0x1000)
        set_tests_properties(sdk-export-symbols PROPERTIES FIXTURES_SETUP exported_symbols)
        add_test(NAME sdk-import-symbols COMMAND dst-sdk-database-test
                 "${generated}/Simulation.bro.symbols.json" "${fixture_digest}")
        set_tests_properties(sdk-import-symbols PROPERTIES FIXTURES_REQUIRED exported_symbols)
        add_test(NAME sdk-knowledge-report COMMAND dst-sdk --knowledge
                 "${generated}/Simulation.bro.symbols.json" "${fixtures}/Simulation.bro")
        set_tests_properties(sdk-knowledge-report PROPERTIES FIXTURES_REQUIRED exported_symbols
            PASS_REGULAR_EXPRESSION "unmatched observed: Unpublished\\(\\).*source=USER_DEFINED tags=test.*unique=2/4 unmatched=3 conflicts=0")
    endif()
endif()
