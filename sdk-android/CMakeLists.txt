cmake_minimum_required(VERSION 3.21)
project(DstSdkAndroid LANGUAGES CXX)

# The shared SDK is a dependency of this Android product, never the reverse.
option(DST_SDK_ANDROID_TESTS "Register the Android contract tests" ON)
function(add_sdk_tools)
    set(BUILD_TESTING OFF)
    add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../sdk" sdk)
endfunction()
if(NOT TARGET dst-sdk)
    add_sdk_tools()
endif()
if(NOT TARGET dst-sdk)
    message(FATAL_ERROR "Android contract generation requires DST_SDK_BUILD_TOOLS")
endif()

set(out "${CMAKE_CURRENT_BINARY_DIR}/android-contracts")
set(headers "${out}/DstSdk.hpp" "${out}/DstBindings.hpp" "${out}/DstImports.hpp")
foreach(module IN ITEMS bullet engine-core)
    list(APPEND declarations "${CMAKE_CURRENT_SOURCE_DIR}/declarations/${module}.bro")
    set(binding "${CMAKE_CURRENT_SOURCE_DIR}/bindings/android64/${module}.bro")
    list(APPEND bindings "${binding}")
    list(APPEND binding_args --bind android64 "${binding}")
endforeach()
if(TARGET dst_sdk_clang)
    set(target_args --target aarch64-linux-android21)
endif()
add_custom_command(OUTPUT ${headers}
    COMMAND dst-sdk --emit-cpp "${out}" ${target_args} ${declarations} ${binding_args}
    DEPENDS dst-sdk ${declarations} ${bindings} VERBATIM)
add_custom_target(android-contracts ALL DEPENDS ${headers})

if(DST_SDK_ANDROID_TESTS)
    enable_testing()
    set(reference "${CMAKE_CURRENT_SOURCE_DIR}/../3rd/dst/game_decompiler/types_android_2.3.1.hpp")
    add_executable(android-contract-test tests/ContractTest.cpp)
    add_dependencies(android-contract-test android-contracts)
    target_include_directories(android-contract-test PRIVATE "${out}")
    target_link_libraries(android-contract-test PRIVATE dst_sdk_runtime)
    add_test(NAME sdk-android-contracts COMMAND android-contract-test "${reference}")
    if(TARGET dst_sdk_clang)
        target_link_libraries(android-contract-test PRIVATE dst_sdk_clang)
        target_compile_definitions(android-contract-test PRIVATE CHECK_ANDROID_TYPES)
        add_test(NAME sdk-android-types COMMAND dst-sdk --types --clang-android64 "${reference}" ${declarations})
        find_program(android_clang NAMES clang++ HINTS "${DST_SDK_CLANG_ROOT}/bin" NO_DEFAULT_PATH REQUIRED)
        add_test(NAME sdk-android-object COMMAND "${android_clang}" --target=aarch64-linux-android21
            -std=c++20 -ffreestanding -I "${out}" -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/Consumer.cpp"
            -o "${out}/Consumer.o")
    endif()
    add_test(NAME sdk-android-lookup COMMAND dst-sdk --lookup "btRigidBody::setDamping(float,float)"
        ${declarations} ${binding_args})
    set_tests_properties(sdk-android-lookup PROPERTIES PASS_REGULAR_EXPRESSION
        "android64 = symbol\\(\"_ZN11btRigidBody10setDampingEff\"\\)")
endif()
