# Native SDK (scheme A) offline end-to-end tests.
if(NOT UNIX OR APPLE OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    return()
endif()
if(NOT TARGET native_sdk_elf OR NOT TARGET native-sdk)
    return()
endif()

set(DS_NS_FIXTURE_SRC "${CMAKE_SOURCE_DIR}/tests/plugin_module_fixtures/native_sdk")
set(DS_NS_FIXTURE_DIR "${CMAKE_CURRENT_BINARY_DIR}/native_sdk_fixtures")

# --- Independent extension contract fixtures (native-sdk --extension) -------
function(ds_native_sdk_test_extension out_dir name header digest_header digest_macro)
    file(MAKE_DIRECTORY "${out_dir}")
    add_custom_command(OUTPUT
            "${out_dir}/${name}.hpp"
            "${out_dir}/${name}Imports.hpp"
            "${out_dir}/${name}Bindings.hpp"
        COMMAND $<TARGET_FILE:native-sdk> --extension ${name} "${header}"
            --target "${DS_NATIVE_SDK_TRIPLE}" --emit-cpp "${out_dir}"
        DEPENDS native-sdk "${header}" VERBATIM)
    add_custom_command(OUTPUT
            "${out_dir}/${name}Query.hpp"
            "${out_dir}/${digest_header}"
            "${out_dir}/NativeModule.hpp"
            "${out_dir}/NativeService.hpp"
        COMMAND "${CMAKE_COMMAND}"
            "-DINPUT=${out_dir}" "-DOUTPUT=${out_dir}"
            "-DEXTENSION=${name}"
            "-DDIGEST_HEADER=${digest_header}"
            "-DDIGEST_MACRO=${digest_macro}"
            -P "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/GenerateModule.cmake"
        DEPENDS
            "${out_dir}/${name}.hpp"
            "${out_dir}/${name}Imports.hpp"
            "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/GenerateModule.cmake"
            "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/NativeModule.hpp.in"
            "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/Query.hpp.in"
            "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include/NativeService.hpp"
        VERBATIM)
    add_custom_target("ds_native_sdk_${name}_contract" ALL DEPENDS
        "${out_dir}/${name}.hpp"
        "${out_dir}/${name}Imports.hpp"
        "${out_dir}/${name}Bindings.hpp"
        "${out_dir}/${name}Query.hpp"
        "${out_dir}/${digest_header}"
        "${out_dir}/NativeModule.hpp"
        "${out_dir}/NativeService.hpp")
endfunction()

set(DS_TEST_EXT_OUT "${CMAKE_BINARY_DIR}/generated/test-sdk-ext")
set(DS_TEST_AUX_OUT "${CMAKE_BINARY_DIR}/generated/test-sdk-aux")
ds_native_sdk_test_extension("${DS_TEST_EXT_OUT}" TestExt
    "${DS_NS_FIXTURE_SRC}/TestExt.hpp" TestExtDigest.hpp DS_TEST_EXT_DIGEST)
ds_native_sdk_test_extension("${DS_TEST_AUX_OUT}" TestAux
    "${DS_NS_FIXTURE_SRC}/TestAux.hpp" TestAuxDigest.hpp DS_TEST_AUX_DIGEST)
add_custom_target(ds_native_sdk_test_contracts ALL)
add_dependencies(ds_native_sdk_test_contracts ds_native_sdk_TestExt_contract ds_native_sdk_TestAux_contract)

# --- Alternate DstSDK binding rules: same declarations/imports, changed sig --
set(DS_DST_SDK_ALT_OUT "${CMAKE_BINARY_DIR}/generated/test-dst-sdk-alt")
file(MAKE_DIRECTORY "${DS_DST_SDK_ALT_OUT}")
add_custom_command(OUTPUT
        "${DS_DST_SDK_ALT_OUT}/DstSdk.hpp"
        "${DS_DST_SDK_ALT_OUT}/DstBindings.hpp"
        "${DS_DST_SDK_ALT_OUT}/DstImports.hpp"
    COMMAND $<TARGET_FILE:native-sdk> --emit-cpp "${DS_DST_SDK_ALT_OUT}"
        --product DstSDK dst 1 --target "${DS_NATIVE_SDK_TRIPLE}"
        "${CMAKE_SOURCE_DIR}/sdk/dst/DstSdk.bro"
        --bind linux "${DS_NS_FIXTURE_SRC}/DstSdk.alt.linux.bro"
    DEPENDS native-sdk "${CMAKE_SOURCE_DIR}/sdk/dst/DstSdk.bro"
        "${DS_NS_FIXTURE_SRC}/DstSdk.alt.linux.bro" VERBATIM)
add_custom_command(OUTPUT
        "${DS_DST_SDK_ALT_OUT}/DstSdkDigest.hpp"
        "${DS_DST_SDK_ALT_OUT}/NativeModule.hpp"
    COMMAND "${CMAKE_COMMAND}"
        "-DINPUT=${DS_DST_SDK_ALT_OUT}" "-DOUTPUT=${DS_DST_SDK_ALT_OUT}"
        -Drequired_product=DstSDK -Drequired_triple=${DS_NATIVE_SDK_TRIPLE}
        -DDIGEST_HEADER=DstSdkDigest.hpp -DDIGEST_MACRO=DST_SDK_CONTRACT_DIGEST
        -P "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/GenerateModule.cmake"
    DEPENDS
        "${DS_DST_SDK_ALT_OUT}/DstSdk.hpp"
        "${DS_DST_SDK_ALT_OUT}/DstImports.hpp"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/GenerateModule.cmake"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/NativeModule.hpp.in"
    VERBATIM)
add_custom_target(ds_dst_sdk_alt_contract ALL DEPENDS
    "${DS_DST_SDK_ALT_OUT}/DstSdk.hpp"
    "${DS_DST_SDK_ALT_OUT}/DstBindings.hpp"
    "${DS_DST_SDK_ALT_OUT}/DstImports.hpp"
    "${DS_DST_SDK_ALT_OUT}/DstSdkDigest.hpp"
    "${DS_DST_SDK_ALT_OUT}/NativeModule.hpp")

# --- Fake game image + business/SDK provider fixtures ------------------------
add_library(ds_native_sdk_game_fixture SHARED "${DS_NS_FIXTURE_SRC}/NativeSdkGame.cpp")
target_compile_features(ds_native_sdk_game_fixture PRIVATE cxx_std_17)
set_target_properties(ds_native_sdk_game_fixture PROPERTIES
    PREFIX "" OUTPUT_NAME "ds_native_sdk_game_fixture"
    LIBRARY_OUTPUT_DIRECTORY "${DS_NS_FIXTURE_DIR}"
    RUNTIME_OUTPUT_DIRECTORY "${DS_NS_FIXTURE_DIR}")
target_compile_options(ds_native_sdk_game_fixture PRIVATE -fPIC)
target_link_options(ds_native_sdk_game_fixture PRIVATE -Wl,-z,noexecstack)

function(ds_native_sdk_fixture_module target output_name source)
    add_library(${target} MODULE "${source}")
    target_compile_features(${target} PRIVATE cxx_std_23)
    target_compile_options(${target} PRIVATE -fno-exceptions -fno-rtti)
    set_target_properties(${target} PROPERTIES
        PREFIX "" OUTPUT_NAME "${output_name}"
        LIBRARY_OUTPUT_DIRECTORY "${DS_NS_FIXTURE_DIR}"
        RUNTIME_OUTPUT_DIRECTORY "${DS_NS_FIXTURE_DIR}")
endfunction()

ds_native_sdk_fixture_module(ds_native_sdk_base_consumer base_consumer
    "${DS_NS_FIXTURE_SRC}/base_consumer.cpp")
target_include_directories(ds_native_sdk_base_consumer PRIVATE "${DS_DST_SDK_OUTPUT}")
add_dependencies(ds_native_sdk_base_consumer DstSDK)

ds_native_sdk_fixture_module(ds_native_sdk_host_consumer host_consumer
    "${DS_NS_FIXTURE_SRC}/host_consumer.cpp")
target_include_directories(ds_native_sdk_host_consumer PRIVATE
    "${DS_DST_SDK_OUTPUT}" "${DS_INJECTOR_HOST_OUTPUT}"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_host_consumer DstSDK ds_injector_host_contract)

ds_native_sdk_fixture_module(ds_native_sdk_ext_provider ext_provider
    "${DS_NS_FIXTURE_SRC}/ext_provider.cpp")
target_include_directories(ds_native_sdk_ext_provider PRIVATE
    "${DS_TEST_EXT_OUT}" "${DS_TEST_AUX_OUT}"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_ext_provider ds_native_sdk_test_contracts)

ds_native_sdk_fixture_module(ds_native_sdk_ext_consumer ext_consumer
    "${DS_NS_FIXTURE_SRC}/ext_consumer.cpp")
target_include_directories(ds_native_sdk_ext_consumer PRIVATE
    "${DS_TEST_EXT_OUT}" "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_ext_consumer ds_native_sdk_test_contracts)

ds_native_sdk_fixture_module(ds_native_sdk_ext_aux_consumer ext_aux_consumer
    "${DS_NS_FIXTURE_SRC}/ext_aux_consumer.cpp")
target_include_directories(ds_native_sdk_ext_aux_consumer PRIVATE
    "${DS_TEST_AUX_OUT}" "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_ext_aux_consumer ds_native_sdk_test_contracts)

# --- Host test executable (base contract and alternate binding rules) --------
function(ds_native_sdk_test_target target generated_dst_dir)
    add_executable(${target}
        "${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_native_sdk_host.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/NativeModuleHost.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/NativeElfLoader.cpp")
    target_compile_features(${target} PRIVATE cxx_std_23)
    target_include_directories(${target} PRIVATE
        "${generated_dst_dir}"
        "${DS_INJECTOR_HOST_OUTPUT}"
        "${DS_TEST_EXT_OUT}"
        "${DS_TEST_AUX_OUT}"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/runtime"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/framework/include"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/platform/elf"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/platform/gum"
        "${PROJECT_SOURCE_DIR}/3rd/frida-gum/linux64/include")
    target_link_libraries(${target} PRIVATE
        native_sdk_framework native_sdk_runtime native_sdk_elf native_sdk_gum_imports
        Frida::Gum ${CMAKE_DL_LIBS})
    add_dependencies(${target}
        DstSDK ds_injector_host_contract ds_native_sdk_test_contracts
        ds_native_sdk_game_fixture ds_native_sdk_base_consumer
        ds_native_sdk_host_consumer ds_native_sdk_ext_provider
        ds_native_sdk_ext_consumer ds_native_sdk_ext_aux_consumer)
endfunction()

ds_native_sdk_test_target(test_native_sdk_host "${DS_DST_SDK_OUTPUT}")
target_compile_definitions(test_native_sdk_host PRIVATE DS_NATIVE_SDK_EXPECT_TICK=0x12345678LL)

ds_native_sdk_test_target(test_native_sdk_host_alt "${DS_DST_SDK_ALT_OUT}")
target_compile_definitions(test_native_sdk_host_alt PRIVATE DS_NATIVE_SDK_EXPECT_TICK=0x23456789LL)
add_dependencies(test_native_sdk_host_alt ds_dst_sdk_alt_contract)

set(_ds_native_sdk_test_args
    "$<TARGET_FILE:ds_native_sdk_game_fixture>"
    "$<TARGET_FILE:ds_native_sdk_base_consumer>"
    "$<TARGET_FILE:ds_native_sdk_host_consumer>"
    "$<TARGET_FILE:ds_native_sdk_ext_provider>"
    "$<TARGET_FILE:ds_native_sdk_ext_consumer>"
    "$<TARGET_FILE:ds_native_sdk_ext_aux_consumer>")

foreach(_mode IN ITEMS base attach host provider)
    ds_add_test(offline_plugins native_sdk_${_mode}
        COMMAND $<TARGET_FILE:test_native_sdk_host> ${_mode} ${_ds_native_sdk_test_args})
    set_tests_properties(native_sdk_${_mode} PROPERTIES LABELS "plugin")
endforeach()
ds_add_test(offline_plugins native_sdk_alt_binding
    COMMAND $<TARGET_FILE:test_native_sdk_host_alt> base ${_ds_native_sdk_test_args})
set_tests_properties(native_sdk_alt_binding PROPERTIES LABELS "plugin")
