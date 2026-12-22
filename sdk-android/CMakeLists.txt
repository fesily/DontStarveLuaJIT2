cmake_minimum_required(VERSION 3.21)
project(DstSdkAndroid LANGUAGES CXX)

set(native_sdk "${CMAKE_CURRENT_SOURCE_DIR}/../3rd/native-sdk")

function(add_backend_tests out android_images)
    add_executable(android-backend-test tests/BackendTest.cpp loader/AndroidBackend.cpp)
    target_include_directories(android-backend-test PRIVATE "${out}" loader)
    target_link_libraries(android-backend-test PRIVATE native_sdk_elf)
    if(TARGET native_sdk_gum_imports)
        target_link_libraries(android-backend-test PRIVATE native_sdk_gum_imports)
        target_compile_definitions(android-backend-test PRIVATE DST_COMPARE_GUM_INSPECTION)
    endif()
    add_test(NAME sdk-android-fixture-plan COMMAND android-backend-test
        "${android_images}/libfixture_console.so")
    add_test(NAME sdk-android-native-provider COMMAND android-backend-test
        "${android_images}/libnative_consumer.so" native)
    add_executable(android-data-test tests/DataTest.cpp)
    target_include_directories(android-data-test PRIVATE "${android_images}/contracts")
    target_link_libraries(android-data-test PRIVATE native_sdk_elf)
    foreach(mode IN ITEMS data mixed)
        add_test(NAME sdk-android-${mode} COMMAND android-data-test "${android_images}/lib${mode}.so" ${mode})
    endforeach()
endfunction()

set(DST_ANDROID_TEST_ARTIFACTS "" CACHE PATH "Run Gum tests against a separate Android contracts build")
if(ANDROID OR DST_ANDROID_TEST_ARTIFACTS)
    if(ANDROID AND NOT CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
        message(FATAL_ERROR "The Mac.apk guest loader requires arm64-v8a")
    endif()
    set(DST_ANDROID_CONTRACTS "" CACHE PATH "Generated android-contracts directory")
    if(NOT ANDROID)
        set(DST_ANDROID_CONTRACTS "${DST_ANDROID_TEST_ARTIFACTS}/android-contracts")
        set(DST_SDK_GUM_IMPORTS ON)
    endif()
    foreach(header IN ITEMS DstSdk.hpp DstImports.hpp DstBindings.hpp AndroidContractDigest.hpp)
        if(NOT EXISTS "${DST_ANDROID_CONTRACTS}/${header}")
            message(FATAL_ERROR "Generate Android contracts first: missing ${header} in DST_ANDROID_CONTRACTS")
        endif()
    endforeach()
    set(DST_SDK_BUILD_TOOLS OFF)
    set(DST_SDK_GUM_ELF ON)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    add_subdirectory("${native_sdk}" sdk)
    if(NOT ANDROID)
        enable_testing()
        add_backend_tests("${DST_ANDROID_CONTRACTS}" "${DST_ANDROID_TEST_ARTIFACTS}/android-fixture")
        return()
    endif()
    native_sdk_add_loader(dst_sdk_android_loader ENTRY loader/SdkLoader.cpp
        BACKEND loader/AndroidBackend.cpp loader/AndroidResident.cpp)
    target_include_directories(dst_sdk_android_loader PRIVATE "${DST_ANDROID_CONTRACTS}")
    target_link_libraries(dst_sdk_android_loader PRIVATE native_sdk_elf ${CMAKE_DL_LIBS})
    return()
endif()

# The shared SDK is a dependency of this Android product, never the reverse.
option(DST_SDK_ANDROID_TESTS "Register the Android contract tests" ON)
function(add_sdk_tools)
    set(BUILD_TESTING OFF)
    add_subdirectory("${native_sdk}" sdk)
endfunction()
if(NOT TARGET native-sdk)
    add_sdk_tools()
endif()
if(NOT TARGET native-sdk)
    message(FATAL_ERROR "Android contract generation requires DST_SDK_BUILD_TOOLS")
endif()

native_sdk_define(NAME DstSDK NAMESPACE dst ABI 1)
set(declarations)
set(bindings)
foreach(module IN ITEMS bullet engine-core)
    list(APPEND declarations "${CMAKE_CURRENT_SOURCE_DIR}/declarations/${module}.bro")
    list(APPEND bindings "${CMAKE_CURRENT_SOURCE_DIR}/bindings/android64/${module}.bro")
endforeach()
set(native_options)
if(TARGET native_sdk_clang)
    set(native_options TRIPLE aarch64-linux-android21
        DIGEST_HEADER AndroidContractDigest.hpp DIGEST_MACRO DST_SDK_ANDROID_CONTRACT_DIGEST)
endif()
native_sdk_bindings(DstSDK PLATFORM android64 ${native_options}
    OUTPUT android-contracts BUILD_TARGET android-contracts
    DECLARATIONS ${declarations} BINDINGS ${bindings})
get_target_property(out DstSDK NATIVE_SDK_OUTPUT)

if(TARGET native_sdk_clang)
    set(module_header "${out}/NativeModule.hpp")
    find_program(android_clang NAMES clang++ HINTS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH REQUIRED)
    find_program(android_lld NAMES ld.lld HINTS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH REQUIRED)
    execute_process(COMMAND "${android_clang}" -print-resource-dir
        OUTPUT_VARIABLE android_resource OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
    set(android_images "${CMAKE_CURRENT_BINARY_DIR}/android-fixture")
    add_custom_command(OUTPUT "${android_images}/libfixture_console.so"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${android_images}"
        COMMAND "${android_clang}" --target=aarch64-linux-android21 -std=c++20 -fPIC -O2 -ffreestanding
            -nostdinc -isystem "${android_resource}/include"
            -fno-exceptions -fno-rtti -w -I "${out}" -I "${CMAKE_CURRENT_SOURCE_DIR}/hook" -c
            "${CMAKE_CURRENT_SOURCE_DIR}/../tests/android/fixture_console.cc"
            -o "${android_images}/fixture_console.o"
        COMMAND "${android_clang}" --target=aarch64-linux-android21 -std=c++20 -fPIC -O2 -ffreestanding
            -nostdinc -isystem "${android_resource}/include"
            -fno-exceptions -fno-rtti -w -I "${CMAKE_CURRENT_SOURCE_DIR}/hook" -c
            "${CMAKE_CURRENT_SOURCE_DIR}/hook/AndroidHook.cpp"
            -o "${android_images}/AndroidHook.o"
        # Only this test plugin needs writable GOT slots for post-map data imports.
        COMMAND "${android_lld}" -shared -z norelro -o "${android_images}/libfixture_console.so"
            "${android_images}/fixture_console.o" "${android_images}/AndroidHook.o"
        DEPENDS "${module_header}" "${out}/DstSdk.hpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/hook/AndroidHook.hpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/hook/AndroidHook.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/../tests/android/fixture_console.cc" VERBATIM)
    add_custom_target(android-fixture-console ALL DEPENDS "${android_images}/libfixture_console.so")
endif()

if(DST_SDK_ANDROID_TESTS)
    enable_testing()
    set(reference "${CMAKE_CURRENT_SOURCE_DIR}/../3rd/dst/game_decompiler/types_android_2.3.1.hpp")
    add_executable(android-contract-test tests/ContractTest.cpp)
    target_link_libraries(android-contract-test PRIVATE DstSDK native_sdk_runtime)
    add_test(NAME sdk-android-contracts COMMAND android-contract-test "${reference}")
    if(TARGET native_sdk_clang)
        if(NOT TARGET dst-knowledge)
            add_subdirectory("../tools/dst_knowledge" knowledge)
        endif()
        target_link_libraries(android-contract-test PRIVATE dst_sdk_knowledge)
        target_compile_definitions(android-contract-test PRIVATE CHECK_ANDROID_TYPES)
        add_test(NAME sdk-android-types COMMAND dst-knowledge --types --clang-android64 "${reference}" ${declarations})
        find_program(android_clang NAMES clang++ HINTS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH REQUIRED)
        add_test(NAME sdk-android-object COMMAND "${android_clang}" --target=aarch64-linux-android21
            -std=c++20 -ffreestanding -nostdinc -isystem "${android_resource}/include"
            -I "${out}" -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/Consumer.cpp"
            -o "${out}/Consumer.o")
    endif()
    set(binding_args)
    foreach(binding IN LISTS bindings)
        list(APPEND binding_args --bind android64 "${binding}")
    endforeach()
    add_test(NAME sdk-android-lookup COMMAND native-sdk --lookup "btRigidBody::setDamping(float,float)"
        ${declarations} ${binding_args})
    set_tests_properties(sdk-android-lookup PROPERTIES PASS_REGULAR_EXPRESSION
        "android64 = symbol\\(\"_ZN11btRigidBody10setDampingEff\"\\)")
    if(TARGET native_sdk_clang)
        find_program(android_nm NAMES llvm-nm HINTS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH REQUIRED)
        find_program(android_readelf NAMES llvm-readelf HINTS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH REQUIRED)
        add_test(NAME sdk-android-fixture-artifact COMMAND "${CMAKE_COMMAND}"
            "-DNM=${android_nm}" "-DREADELF=${android_readelf}" "-DGENERATED=${out}"
            "-DFIXTURE=${android_images}/libfixture_console.so"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/CheckFixture.cmake")
        if(UNIX)
            add_custom_command(OUTPUT "${android_images}/libnative_consumer.so"
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${android_images}"
                COMMAND "${android_clang}" --target=aarch64-linux-android21 -std=c++20 -fPIC -O2 -ffreestanding
                    -nostdinc -isystem "${android_resource}/include" -I "${out}" -c
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/NativeConsumer.cpp" -o "${android_images}/NativeConsumer.o"
                COMMAND "${android_lld}" -shared -o "${android_images}/libnative_consumer.so"
                    "${android_images}/NativeConsumer.o"
                DEPENDS "${module_header}" "${out}/DstSdk.hpp" tests/NativeConsumer.cpp VERBATIM)
            add_custom_target(android-native-consumer ALL DEPENDS "${android_images}/libnative_consumer.so")
            native_sdk_define(NAME DataSDK NAMESPACE fixture ABI 1)
            native_sdk_bindings(DataSDK PLATFORM android64 TRIPLE aarch64-linux-android21
                OUTPUT "${android_images}/contracts" DIGEST_HEADER DataDigest.hpp DIGEST_MACRO DATA_DIGEST
                CPP_DECLARATIONS tests/DataDeclarations.hpp
                CPP_MEMBERS cEntityManager tests/EntityManager.inc
                            "KleiMath::Vector2<float>" tests/Vector2.inc
                DECLARATIONS tests/Data.bro BINDINGS tests/Data.android64.bro)
            foreach(mode IN ITEMS data mixed)
                add_custom_command(OUTPUT "${android_images}/lib${mode}.so"
                    COMMAND "${android_clang}" --target=aarch64-linux-android21 -std=c++20 -fPIC -O2 -ffreestanding
                        -nostdinc -isystem "${android_resource}/include" -I "${android_images}/contracts"
                        "-DFIXTURE_${mode}" -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/DataConsumer.cpp"
                        -o "${android_images}/${mode}.o"
                    COMMAND "${android_lld}" -shared -z norelro -o "${android_images}/lib${mode}.so"
                        "${android_images}/${mode}.o"
                    DEPENDS "${android_images}/contracts/NativeModule.hpp" "${android_images}/contracts/DstSdk.hpp"
                        tests/DataConsumer.cpp VERBATIM)
                add_custom_target(android-${mode}-consumer ALL DEPENDS "${android_images}/lib${mode}.so")
            endforeach()
            if(TARGET native_sdk_elf)
                add_backend_tests("${out}" "${android_images}")
                add_dependencies(android-data-test DataSDK-contracts android-data-consumer android-mixed-consumer)
                add_dependencies(android-backend-test android-contracts android-fixture-console android-native-consumer)
            else()
                message(STATUS "Gum backend tests require DST_SDK_GUM_ELF or a separate DST_ANDROID_TEST_ARTIFACTS build")
            endif()
        endif()
    endif()
endif()
