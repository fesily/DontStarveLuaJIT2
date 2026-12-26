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

# --- Cross-platform contract generation (win / imac) ------------------------
# The Linux host verifies that the platform-specific .bro bindings still
# generate real C++ contracts and that the generated headers remain
# compilable, without pretending to run a PE/Mach-O loader in this test.
foreach(_ds_cross IN ITEMS win imac)
    if(_ds_cross STREQUAL "win")
        set(_ds_cross_triple "x86_64-pc-windows-msvc")
    else()
        set(_ds_cross_triple "x86_64-apple-darwin")
    endif()
    set(_ds_cross_out "${CMAKE_BINARY_DIR}/generated/test-dst-sdk-${_ds_cross}")
    file(MAKE_DIRECTORY "${_ds_cross_out}")
    add_custom_command(OUTPUT
            "${_ds_cross_out}/DstSdk.hpp"
            "${_ds_cross_out}/DstBindings.hpp"
            "${_ds_cross_out}/DstImports.hpp"
        COMMAND $<TARGET_FILE:native-sdk> --emit-cpp "${_ds_cross_out}"
            --product DstSDK dst 1 --target "${_ds_cross_triple}"
            "${CMAKE_SOURCE_DIR}/sdk/dst/DstSdk.bro"
            --bind ${_ds_cross} "${CMAKE_SOURCE_DIR}/sdk/dst/DstSdk.${_ds_cross}.bro"
        DEPENDS native-sdk "${CMAKE_SOURCE_DIR}/sdk/dst/DstSdk.bro"
            "${CMAKE_SOURCE_DIR}/sdk/dst/DstSdk.${_ds_cross}.bro" VERBATIM)
    add_custom_command(OUTPUT
            "${_ds_cross_out}/DstSdkDigest.hpp"
            "${_ds_cross_out}/NativeModule.hpp"
        COMMAND "${CMAKE_COMMAND}"
            "-DINPUT=${_ds_cross_out}" "-DOUTPUT=${_ds_cross_out}"
            -Drequired_product=DstSDK -Drequired_triple=${_ds_cross_triple}
            -DDIGEST_HEADER=DstSdkDigest.hpp -DDIGEST_MACRO=DST_SDK_CONTRACT_DIGEST
            -P "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/GenerateModule.cmake"
        DEPENDS
            "${_ds_cross_out}/DstSdk.hpp"
            "${_ds_cross_out}/DstImports.hpp"
            "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/GenerateModule.cmake"
            "${CMAKE_SOURCE_DIR}/3rd/native-sdk/cmake/NativeModule.hpp.in"
        VERBATIM)
    add_custom_target("ds_dst_sdk_${_ds_cross}_contract" ALL DEPENDS
        "${_ds_cross_out}/DstSdk.hpp"
        "${_ds_cross_out}/DstBindings.hpp"
        "${_ds_cross_out}/DstImports.hpp"
        "${_ds_cross_out}/DstSdkDigest.hpp"
        "${_ds_cross_out}/NativeModule.hpp")
    # Provider contract generation is platform-independent; validate the
    # Linux Jolt provider contract headers for both win and imac targets too.
    file(MAKE_DIRECTORY "${_ds_cross_out}/ext")
    add_custom_command(OUTPUT
            "${_ds_cross_out}/ext/PhysicsJoltSdk.hpp"
            "${_ds_cross_out}/ext/PhysicsJoltSdkImports.hpp"
            "${_ds_cross_out}/ext/PhysicsJoltSdkBindings.hpp"
        COMMAND $<TARGET_FILE:native-sdk> --extension PhysicsJoltSdk
            "${CMAKE_SOURCE_DIR}/sdk/providers/PhysicsJoltSdk.hpp"
            --target "${_ds_cross_triple}" --emit-cpp "${_ds_cross_out}/ext"
        DEPENDS native-sdk "${CMAKE_SOURCE_DIR}/sdk/providers/PhysicsJoltSdk.hpp" VERBATIM)
    add_custom_command(OUTPUT
            "${_ds_cross_out}/ext/PhysicsJoltSdkQuery.hpp"
            "${_ds_cross_out}/ext/PhysicsJoltSdkDigest.hpp"
        COMMAND "${CMAKE_COMMAND}"
            "-DINPUT=${_ds_cross_out}/ext" "-DOUTPUT=${_ds_cross_out}/ext"
            -DEXTENSION=PhysicsJoltSdk
            -DDIGEST_HEADER=PhysicsJoltSdkDigest.hpp
            -DDIGEST_MACRO=DS_PHYSICS_JOLT_SDK_DIGEST
            -P "${PROJECT_SOURCE_DIR}/3rd/native-sdk/cmake/GenerateModule.cmake"
        DEPENDS
            "${_ds_cross_out}/ext/PhysicsJoltSdk.hpp"
            "${_ds_cross_out}/ext/PhysicsJoltSdkImports.hpp"
            "${PROJECT_SOURCE_DIR}/3rd/native-sdk/cmake/GenerateModule.cmake"
            "${PROJECT_SOURCE_DIR}/3rd/native-sdk/cmake/NativeModule.hpp.in"
            "${PROJECT_SOURCE_DIR}/3rd/native-sdk/cmake/Query.hpp.in"
            "${PROJECT_SOURCE_DIR}/3rd/native-sdk/common/include/NativeService.hpp"
        VERBATIM)
    add_custom_target("ds_physics_jolt_${_ds_cross}_contract" ALL DEPENDS
        "${_ds_cross_out}/ext/PhysicsJoltSdk.hpp"
        "${_ds_cross_out}/ext/PhysicsJoltSdkImports.hpp"
        "${_ds_cross_out}/ext/PhysicsJoltSdkBindings.hpp"
        "${_ds_cross_out}/ext/PhysicsJoltSdkQuery.hpp"
        "${_ds_cross_out}/ext/PhysicsJoltSdkDigest.hpp")
    add_library("ds_native_sdk_${_ds_cross}_contract_check" OBJECT
        "${CMAKE_CURRENT_SOURCE_DIR}/plugin/cross_platform_contract_check.cpp")
    string(TOUPPER "${_ds_cross}" _ds_cross_upper)
    target_compile_definitions("ds_native_sdk_${_ds_cross}_contract_check" PRIVATE
        "DS_NATIVE_SDK_CONTRACT_${_ds_cross_upper}=1")
    unset(_ds_cross_upper)
    target_compile_features("ds_native_sdk_${_ds_cross}_contract_check" PRIVATE cxx_std_20)
    target_include_directories("ds_native_sdk_${_ds_cross}_contract_check" PRIVATE
        "${_ds_cross_out}"
        "${_ds_cross_out}/ext"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/runtime")
    add_dependencies("ds_native_sdk_${_ds_cross}_contract_check"
        "ds_dst_sdk_${_ds_cross}_contract" "ds_physics_jolt_${_ds_cross}_contract")
    # The Windows header uses __declspec only when the compiler defines _WIN32;
    # the Linux check deliberately includes the generated declaration under the
    # host compiler while the .bro rules remain the Windows rule set.
endforeach()
unset(_ds_cross)
unset(_ds_cross_triple)
unset(_ds_cross_out)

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

ds_native_sdk_fixture_module(ds_native_sdk_base_consumer_alt base_consumer_alt
    "${DS_NS_FIXTURE_SRC}/base_consumer.cpp")
target_include_directories(ds_native_sdk_base_consumer_alt PRIVATE "${DS_DST_SDK_ALT_OUT}")
add_dependencies(ds_native_sdk_base_consumer_alt ds_dst_sdk_alt_contract)

# TLS + exception-unwinding fixture (allowed to throw/catch and use thread_local).
add_library(ds_native_sdk_tls_consumer MODULE
    "${DS_NS_FIXTURE_SRC}/tls_consumer.cpp")
target_compile_features(ds_native_sdk_tls_consumer PRIVATE cxx_std_23)
set_target_properties(ds_native_sdk_tls_consumer PROPERTIES
    PREFIX "" OUTPUT_NAME "tls_consumer"
    LIBRARY_OUTPUT_DIRECTORY "${DS_NS_FIXTURE_DIR}"
    RUNTIME_OUTPUT_DIRECTORY "${DS_NS_FIXTURE_DIR}")
target_include_directories(ds_native_sdk_tls_consumer PRIVATE "${DS_DST_SDK_OUTPUT}")
add_dependencies(ds_native_sdk_tls_consumer DstSDK)
 
ds_native_sdk_fixture_module(ds_native_sdk_tls_finalizer_consumer tls_finalizer_consumer
    "${DS_NS_FIXTURE_SRC}/tls_finalizer_consumer.cpp")
target_include_directories(ds_native_sdk_tls_finalizer_consumer PRIVATE "${DS_DST_SDK_OUTPUT}")
add_dependencies(ds_native_sdk_tls_finalizer_consumer DstSDK)
 
ds_native_sdk_fixture_module(ds_native_sdk_pin_consumer pin_consumer
    "${DS_NS_FIXTURE_SRC}/pin_consumer.cpp")
target_include_directories(ds_native_sdk_pin_consumer PRIVATE
    "${DS_TEST_EXT_OUT}" "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_pin_consumer ds_native_sdk_test_contracts)
 
ds_native_sdk_fixture_module(ds_native_sdk_host_consumer host_consumer
    "${DS_NS_FIXTURE_SRC}/host_consumer.cpp")
target_include_directories(ds_native_sdk_host_consumer PRIVATE
    "${DS_DST_SDK_OUTPUT}" "${DS_INJECTOR_HOST_OUTPUT}"
    "${CMAKE_SOURCE_DIR}/sdk/injector_host"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_host_consumer DstSDK ds_injector_host_contract)
ds_native_sdk_fixture_module(ds_native_sdk_full_relro_consumer full_relro_consumer
    "${DS_NS_FIXTURE_SRC}/full_relro_consumer.cpp")
target_include_directories(ds_native_sdk_full_relro_consumer PRIVATE
    "${DS_DST_SDK_OUTPUT}" "${DS_INJECTOR_HOST_OUTPUT}" "${DS_TEST_EXT_OUT}"
    "${CMAKE_SOURCE_DIR}/sdk/injector_host"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_full_relro_consumer DstSDK ds_injector_host_contract ds_native_sdk_test_contracts)
target_link_options(ds_native_sdk_full_relro_consumer PRIVATE "-Wl,-z,relro,-z,now")
# -fno-plt keeps SDK calls in GLOB_DAT slots (the full RELRO linker merges
# .got.plt into .got); this exercises all three SDK edge classes under RELRO.
target_compile_options(ds_native_sdk_full_relro_consumer PRIVATE -fno-plt)

ds_native_sdk_fixture_module(ds_native_sdk_failpartial_consumer failpartial_consumer
    "${DS_NS_FIXTURE_SRC}/failpartial_consumer.cpp")
target_include_directories(ds_native_sdk_failpartial_consumer PRIVATE
    "${DS_DST_SDK_OUTPUT}" "${DS_INJECTOR_HOST_OUTPUT}"
    "${CMAKE_SOURCE_DIR}/sdk/injector_host"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_failpartial_consumer DstSDK ds_injector_host_contract)
target_compile_options(ds_native_sdk_failpartial_consumer PRIVATE -fexceptions)

ds_native_sdk_fixture_module(ds_native_sdk_rollback_consumer rollback_consumer
    "${DS_NS_FIXTURE_SRC}/rollback_consumer.cpp")
target_include_directories(ds_native_sdk_rollback_consumer PRIVATE
    "${DS_DST_SDK_OUTPUT}" "${DS_INJECTOR_HOST_OUTPUT}"
    "${CMAKE_SOURCE_DIR}/sdk/injector_host"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_rollback_consumer DstSDK ds_injector_host_contract)

ds_native_sdk_fixture_module(ds_native_sdk_finalizer_consumer finalizer_consumer
    "${DS_NS_FIXTURE_SRC}/finalizer_consumer.cpp")
target_include_directories(ds_native_sdk_finalizer_consumer PRIVATE "${DS_DST_SDK_OUTPUT}")
add_dependencies(ds_native_sdk_finalizer_consumer DstSDK)

# Constructor/destructor marker fixture that maps successfully but fails link
# because an SDK symbol is present in .dynsym without a relocation slot.
ds_native_sdk_fixture_module(ds_native_sdk_uninit_consumer uninit_consumer
    "${DS_NS_FIXTURE_SRC}/uninit_consumer.cpp")
target_include_directories(ds_native_sdk_uninit_consumer PRIVATE "${DS_DST_SDK_OUTPUT}")
add_dependencies(ds_native_sdk_uninit_consumer DstSDK)
add_custom_command(TARGET ds_native_sdk_uninit_consumer POST_BUILD
    COMMAND "${PYTHON_EXECUTABLE_NAME}"
        "${DS_NS_FIXTURE_SRC}/make_wx_fixture.py" "$<TARGET_FILE:ds_native_sdk_uninit_consumer>"
    VERBATIM)

# A provider whose executable PT_LOAD is made W+X: map succeeds, link fails.
# Used to verify failed link-only providers are not reported in loaded_order.
ds_native_sdk_fixture_module(ds_native_sdk_broken_provider broken_provider
    "${DS_NS_FIXTURE_SRC}/ext_provider.cpp")
target_include_directories(ds_native_sdk_broken_provider PRIVATE
    "${DS_TEST_EXT_OUT}" "${DS_TEST_AUX_OUT}"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include")
add_dependencies(ds_native_sdk_broken_provider ds_native_sdk_test_contracts)
add_custom_command(TARGET ds_native_sdk_broken_provider POST_BUILD
    COMMAND "${PYTHON_EXECUTABLE_NAME}"
        "${DS_NS_FIXTURE_SRC}/make_wx_fixture.py" "$<TARGET_FILE:ds_native_sdk_broken_provider>"
    VERBATIM)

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

ds_native_sdk_fixture_module(ds_native_sdk_sim_consumer sim_consumer
    "${DS_NS_FIXTURE_SRC}/sim_consumer.cpp")
target_include_directories(ds_native_sdk_sim_consumer PRIVATE
    "${CMAKE_BINARY_DIR}/generated/sdk-providers/SimLagCompSdk"
    "${DS_DST_SDK_OUTPUT}")
add_dependencies(ds_native_sdk_sim_consumer DstSDK ds_sdk_contract_SimLagCompSdk)

# --- Host test executable (base contract and alternate binding rules) --------
function(ds_native_sdk_test_target target generated_dst_dir)
    add_executable(${target}
        "${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_native_sdk_host.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/NativeModuleHost.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/NativeElfLoader.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginHost.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginServices.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/GameInjectorLuaRegistry.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPackFs.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModinfo.cpp"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPath.cpp")
    target_compile_features(${target} PRIVATE cxx_std_23)
    target_include_directories(${target} PRIVATE
        "${generated_dst_dir}"
        "${DS_INJECTOR_HOST_OUTPUT}"
        "${CMAKE_SOURCE_DIR}/sdk"
        ${DS_SDK_PROVIDER_CONTRACT_DIRS}
        "${DS_TEST_EXT_OUT}"
        "${DS_TEST_AUX_OUT}"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector"
        "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core"
        "${PROJECT_SOURCE_DIR}/3rd/lua51original/src"
        "${CMAKE_BINARY_DIR}/3rd/lua51original"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/runtime"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/framework/include"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/platform/elf"
        "${CMAKE_SOURCE_DIR}/3rd/native-sdk/platform/gum"
        "${PROJECT_SOURCE_DIR}/3rd/frida-gum/linux64/include")
    target_compile_definitions(${target} PRIVATE DS_NATIVE_SDK_HOST_ENABLED=1
        NATIVE_SDK_BUILDING_INJECTORHOST=1)
    target_link_libraries(${target} PRIVATE
        native_sdk_framework native_sdk_runtime native_sdk_elf native_sdk_gum_imports
        Frida::Gum liblua_static nlohmann_json::nlohmann_json ${CMAKE_DL_LIBS})
    add_dependencies(${target} liblua_static)
    add_dependencies(${target}
        DstSDK ds_injector_host_contract ds_native_sdk_test_contracts
        ds_native_sdk_game_fixture ds_native_sdk_base_consumer ds_native_sdk_base_consumer_alt
        ds_native_sdk_host_consumer ds_native_sdk_ext_provider
        ds_native_sdk_ext_consumer ds_native_sdk_ext_aux_consumer
        ds_native_sdk_tls_consumer ds_native_sdk_tls_finalizer_consumer
        ds_native_sdk_pin_consumer ds_native_sdk_rollback_consumer
        ds_native_sdk_full_relro_consumer ds_native_sdk_failpartial_consumer
        ds_native_sdk_finalizer_consumer ds_native_sdk_uninit_consumer
        ds_native_sdk_broken_provider)
endfunction()

ds_native_sdk_test_target(test_native_sdk_host "${DS_DST_SDK_OUTPUT}")
target_compile_definitions(test_native_sdk_host PRIVATE DS_NATIVE_SDK_EXPECT_BUILD_TYPE="release")

ds_native_sdk_test_target(test_native_sdk_host_alt "${DS_DST_SDK_ALT_OUT}")
target_compile_definitions(test_native_sdk_host_alt PRIVATE DS_NATIVE_SDK_EXPECT_BUILD_TYPE="alt")
add_dependencies(test_native_sdk_host_alt ds_dst_sdk_alt_contract)

add_executable(test_native_sdk_provider
    "${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_native_sdk_provider.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/NativeModuleHost.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/NativeElfLoader.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginHost.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginServices.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/GameInjectorLuaRegistry.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/ExternalPackFs.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginModinfo.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/PluginPath.cpp")
target_compile_features(test_native_sdk_provider PRIVATE cxx_std_23)
target_compile_definitions(test_native_sdk_provider PRIVATE DS_NATIVE_SDK_HOST_ENABLED=1
    NATIVE_SDK_BUILDING_INJECTORHOST=1)
target_include_directories(test_native_sdk_provider PRIVATE
    "${DS_DST_SDK_OUTPUT}"
    "${DS_INJECTOR_HOST_OUTPUT}"
    "${CMAKE_SOURCE_DIR}/sdk"
    ${DS_SDK_PROVIDER_CONTRACT_DIRS}
    "${DS_TEST_EXT_OUT}"
    "${DS_TEST_AUX_OUT}"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core"
    "${PROJECT_SOURCE_DIR}/3rd/lua51original/src"
    "${CMAKE_BINARY_DIR}/3rd/lua51original"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/runtime"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/framework/include"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/platform/elf"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/platform/gum"
    "${PROJECT_SOURCE_DIR}/3rd/frida-gum/linux64/include")
target_link_libraries(test_native_sdk_provider PRIVATE
    native_sdk_framework native_sdk_runtime native_sdk_elf native_sdk_gum_imports
    Frida::Gum liblua_static nlohmann_json::nlohmann_json ${CMAKE_DL_LIBS})
add_dependencies(test_native_sdk_provider liblua_static)
add_dependencies(test_native_sdk_provider
    DstSDK ds_injector_host_contract ds_sdk_provider_contracts
    ds_native_sdk_test_contracts
    ds_native_sdk_sim_consumer ds_sdk_contract_SimLagCompSdk
    ds_native_sdk_ext_provider ds_native_sdk_ext_consumer ds_native_sdk_ext_aux_consumer
    ds_native_sdk_game_fixture sdk_sim_lagcomp plugin_dummy)

set(_ds_native_sdk_test_args
    "$<TARGET_FILE:ds_native_sdk_game_fixture>"
    "$<TARGET_FILE:ds_native_sdk_base_consumer>"
    "$<TARGET_FILE:ds_native_sdk_host_consumer>"
    "$<TARGET_FILE:ds_native_sdk_ext_provider>"
    "$<TARGET_FILE:ds_native_sdk_ext_consumer>"
    "$<TARGET_FILE:ds_native_sdk_ext_aux_consumer>"
    "$<TARGET_FILE:ds_native_sdk_tls_consumer>"
    "$<TARGET_FILE:ds_native_sdk_rollback_consumer>"
    "$<TARGET_FILE:ds_native_sdk_full_relro_consumer>"
    "$<TARGET_FILE:ds_native_sdk_failpartial_consumer>"
    "$<TARGET_FILE:ds_native_sdk_finalizer_consumer>"
    "$<TARGET_FILE:ds_native_sdk_uninit_consumer>"
    "$<TARGET_FILE:ds_native_sdk_broken_provider>"
    "$<TARGET_FILE:ds_native_sdk_tls_finalizer_consumer>"
    "$<TARGET_FILE:ds_native_sdk_pin_consumer>")
 
foreach(_mode IN ITEMS base attach host provider tls tls_finalizer pin_provider_closure rollback isolation config full_relro malformed failpartial shutdown_cross finalizer uninit_no_fini link_only_failure)
    ds_add_test(offline_plugins native_sdk_${_mode}
        COMMAND $<TARGET_FILE:test_native_sdk_host> ${_mode} ${_ds_native_sdk_test_args})
    set_tests_properties(native_sdk_${_mode} PROPERTIES LABELS "plugin")
endforeach()
set(_ds_native_sdk_test_args_alt
    "$<TARGET_FILE:ds_native_sdk_game_fixture>"
    "$<TARGET_FILE:ds_native_sdk_base_consumer_alt>"
    "$<TARGET_FILE:ds_native_sdk_host_consumer>"
    "$<TARGET_FILE:ds_native_sdk_ext_provider>"
    "$<TARGET_FILE:ds_native_sdk_ext_consumer>"
    "$<TARGET_FILE:ds_native_sdk_ext_aux_consumer>"
    "$<TARGET_FILE:ds_native_sdk_tls_consumer>"
    "$<TARGET_FILE:ds_native_sdk_rollback_consumer>"
    "$<TARGET_FILE:ds_native_sdk_full_relro_consumer>"
    "$<TARGET_FILE:ds_native_sdk_failpartial_consumer>"
    "$<TARGET_FILE:ds_native_sdk_finalizer_consumer>"
    "$<TARGET_FILE:ds_native_sdk_uninit_consumer>"
    "$<TARGET_FILE:ds_native_sdk_broken_provider>")
ds_add_test(offline_plugins native_sdk_alt_binding
    COMMAND $<TARGET_FILE:test_native_sdk_host_alt> base ${_ds_native_sdk_test_args_alt})
set_tests_properties(native_sdk_alt_binding PROPERTIES LABELS "plugin")

ds_add_test(offline_plugins native_sdk_production_provider
    COMMAND $<TARGET_FILE:test_native_sdk_provider>
        "$<TARGET_FILE:ds_native_sdk_game_fixture>"
        "$<TARGET_FILE:sdk_sim_lagcomp>"
        "$<TARGET_FILE:ds_native_sdk_sim_consumer>"
        "$<TARGET_FILE:plugin_dummy>"
        "$<TARGET_FILE:ds_native_sdk_ext_provider>"
        "$<TARGET_FILE:ds_native_sdk_ext_consumer>"
        "$<TARGET_FILE:ds_native_sdk_ext_aux_consumer>")
set_tests_properties(native_sdk_production_provider PROPERTIES LABELS "plugin")

# Compile-only contract verification for Windows-only plugin sources on Linux:
# proves the business modules consume only generated SDK/provider contracts and
# keep their platform-guarded code syntactically valid off Windows.
add_library(ds_native_sdk_cross_platform_contract_check OBJECT
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_fps_render/plugin_fps_render.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_fps_render/FpsRenderApi.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_tick/plugin_network_tick.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_tick/NetworkTickApi.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_rpc/plugin_network_rpc.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_rpc/GameNetwork.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_sim/plugin_network_sim.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_sim/GameNetworkSim.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_vbpool/plugin_render_vbpool.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_vbpool/GameRenderHook.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_angle/plugin_render_angle.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_angle/GameOpenGl.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_sim_lagcomp/plugin_sim_lagcomp.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_sim_lagcomp/GameSimHook.cpp")
target_compile_features(ds_native_sdk_cross_platform_contract_check PRIVATE cxx_std_23)
target_link_libraries(ds_native_sdk_cross_platform_contract_check PRIVATE ds_native_sdk_product)
target_include_directories(ds_native_sdk_cross_platform_contract_check PRIVATE
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_fps_render"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_tick"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_rpc"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_sim"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_vbpool"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_angle"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_sim_lagcomp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/io"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/signature_load"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector"
    "${DONTSTARVEINJECTOR_UTIL_DIR}"
    "${CMAKE_SOURCE_DIR}/3rd"
    "${CMAKE_SOURCE_DIR}/3rd/fast_assert/include"
    "${FRIDA_GUM_INCLUDE_DIR}"
    "${FUNCTION_RELOCATION_INCLUDE_DIR}"
    "${SOL2_INCLUDE_DIRS}"
    "${PLF_HIVE_INCLUDE_DIRS}"
    "${LUAJIT_INCLUDE_DIR}")
add_dependencies(ds_native_sdk_cross_platform_contract_check ds_native_sdk_product)

# The getsize patch is a compile-time option; keep the execution-error SDK
# path compiling with DEBUG_GETSIZE_PATCH=0 as well.
add_library(ds_native_sdk_debug_getsize_zero_check OBJECT
    "${CMAKE_CURRENT_SOURCE_DIR}/plugin/core_vm_debug_getsize_zero_check.cpp")
target_compile_features(ds_native_sdk_debug_getsize_zero_check PRIVATE cxx_std_23)
target_compile_definitions(ds_native_sdk_debug_getsize_zero_check PRIVATE
    DS_NATIVE_SDK_HOST_ENABLED=1 DEBUG_GETSIZE_PATCH=0)
target_link_libraries(ds_native_sdk_debug_getsize_zero_check PRIVATE ds_native_sdk_product)
target_include_directories(ds_native_sdk_debug_getsize_zero_check PRIVATE
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/game"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/io"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/signature_load"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector"
    "${DONTSTARVEINJECTOR_UTIL_DIR}"
    "${CMAKE_SOURCE_DIR}/3rd"
    "${CMAKE_SOURCE_DIR}/3rd/fast_assert/include"
    "${FRIDA_GUM_INCLUDE_DIR}"
    "${FUNCTION_RELOCATION_INCLUDE_DIR}"
    "${SOL2_INCLUDE_DIRS}"
    "${PLF_HIVE_INCLUDE_DIRS}"
    "${LUAJIT_INCLUDE_DIR}")
add_dependencies(ds_native_sdk_debug_getsize_zero_check ds_native_sdk_product)


# Platform-independent PE64/Mach-O layout helper tests (synthetic PE headers,
# section/import bounds rejection, nonzero Mach-O preferred base, underscore
# normalization). Covers the pure logic used by the Windows/macOS backends.
add_executable(test_native_platform_layout
    "${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_native_platform_layout.cpp")
target_compile_features(test_native_platform_layout PRIVATE cxx_std_20)
target_include_directories(test_native_platform_layout PRIVATE
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core")
ds_add_test(offline_plugins native_sdk_platform_layout
    COMMAND $<TARGET_FILE:test_native_platform_layout>)
set_tests_properties(native_sdk_platform_layout PROPERTIES LABELS "plugin")

# Validate the per-contract Windows .def/.lib/stub-def generation chain on the
# Linux host (base + InjectorHost + seven extension contracts).
find_program(DS_TEST_LLVM_DLLTOOL NAMES llvm-dlltool)
ds_add_test(offline_plugins native_sdk_windows_contract_layout
    COMMAND ${CMAKE_COMMAND}
        "-DNATIVE_SDK=$<TARGET_FILE:native-sdk>"
        "-DDST_WIN_OUT=${CMAKE_BINARY_DIR}/generated/test-dst-sdk-win"
        "-DPROJECT_ROOT=${CMAKE_SOURCE_DIR}"
        "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/windows_contract_layout"
        "-DDLLTOOL=${DS_TEST_LLVM_DLLTOOL}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/plugin/check_windows_contract_layout.cmake")
set_tests_properties(native_sdk_windows_contract_layout PROPERTIES LABELS "plugin")
add_dependencies(test_native_sdk_host ds_dst_sdk_win_contract)

# Compile every independent SDK provider plus the Windows host/ELF backend
# against the generated Windows DstSDK/extension headers. This is a syntax
# check only (Linux host + MinGW headers); it is registered when a compatible
# clang and MinGW header root are available.
find_program(DS_TEST_WINDOWS_CLANGXX NAMES clang++ clang++-18)
set(DS_TEST_WINDOWS_MINGW_ROOT "" CACHE PATH "MinGW headers root for Windows-target syntax checks")
if(NOT DS_TEST_WINDOWS_MINGW_ROOT)
    if(DEFINED ENV{DS_WINDOWS_MINGW_ROOT} AND EXISTS "$ENV{DS_WINDOWS_MINGW_ROOT}/usr/x86_64-w64-mingw32/include/windows.h")
        set(DS_TEST_WINDOWS_MINGW_ROOT "$ENV{DS_WINDOWS_MINGW_ROOT}")
    elseif(EXISTS "/tmp/lld-extract/root/usr/x86_64-w64-mingw32/include/windows.h")
        set(DS_TEST_WINDOWS_MINGW_ROOT "/tmp/lld-extract/root")
    elseif(EXISTS "/usr/x86_64-w64-mingw32/include/windows.h")
        set(DS_TEST_WINDOWS_MINGW_ROOT "/")
    endif()
endif()
if(DS_TEST_WINDOWS_CLANGXX AND EXISTS "${DS_TEST_WINDOWS_MINGW_ROOT}/usr/x86_64-w64-mingw32/include/windows.h")
    ds_add_test(offline_plugins native_sdk_windows_provider_syntax
        COMMAND ${CMAKE_COMMAND}
            "-DNATIVE_SDK=$<TARGET_FILE:native-sdk>"
            "-DPROJECT_ROOT=${CMAKE_SOURCE_DIR}"
            "-DDST_WIN_OUT=${CMAKE_BINARY_DIR}/generated/test-dst-sdk-win"
            "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/windows_syntax"
            "-DMINGW_ROOT=${DS_TEST_WINDOWS_MINGW_ROOT}"
            "-DCLANGXX=${DS_TEST_WINDOWS_CLANGXX}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/plugin/check_windows_syntax.cmake")
    set_tests_properties(native_sdk_windows_provider_syntax PROPERTIES LABELS "plugin")
endif()

# Compile the non-Linux host branch on the Linux host by forcing the platform
# guard. This catches undeclared identifiers, missing includes and type drift
# in the Windows/macOS/Mach-O/PE path without executing a foreign loader.
add_library(ds_native_sdk_nonlinux_host_check OBJECT
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/NativeModuleHost.cpp"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/NativeElfLoader.cpp")
target_compile_features(ds_native_sdk_nonlinux_host_check PRIVATE cxx_std_23)
target_compile_definitions(ds_native_sdk_nonlinux_host_check PRIVATE
    DS_NATIVE_SDK_HOST_ENABLED=1 DS_NATIVE_SDK_FORCE_NONLINUX=1)
target_include_directories(ds_native_sdk_nonlinux_host_check PRIVATE
    "${DS_DST_SDK_OUTPUT}"
    "${DS_INJECTOR_HOST_OUTPUT}"
    "${CMAKE_SOURCE_DIR}/sdk"
    ${DS_SDK_PROVIDER_CONTRACT_DIRS}
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/common/include"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/runtime"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/framework/include"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/platform/elf"
    "${CMAKE_SOURCE_DIR}/3rd/native-sdk/platform/gum"
    "${PROJECT_SOURCE_DIR}/3rd/frida-gum/linux64/include")
add_dependencies(ds_native_sdk_nonlinux_host_check
    DstSDK ds_injector_host_contract ds_sdk_provider_contracts)

ds_add_test(offline_plugins native_sdk_nonlinux_host_compile
    COMMAND ${CMAKE_COMMAND} --build "${CMAKE_BINARY_DIR}" --config $<CONFIG>
        --target ds_native_sdk_nonlinux_host_check)
set_tests_properties(native_sdk_nonlinux_host_compile PROPERTIES LABELS "plugin")
