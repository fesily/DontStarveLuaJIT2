set(arch "${CMAKE_SYSTEM_PROCESSOR}")
if(APPLE)
    if(CMAKE_OSX_ARCHITECTURES)
        set(arch "${CMAKE_OSX_ARCHITECTURES}")
    endif()
    if(NOT arch MATCHES "^(arm64|x86_64)$")
        return()
    endif()
    set(triple "${arch}-apple-darwin")
elseif(arch MATCHES "^(x86_64|aarch64)$")
    set(triple "${arch}-unknown-linux-gnu")
else()
    return()
endif()

set(out "${CMAKE_CURRENT_BINARY_DIR}/native")
set(module_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../cmake")
set(extension "${CMAKE_CURRENT_SOURCE_DIR}/../extension")
set(profiler "${out}/profiler")
add_custom_command(OUTPUT "${profiler}/profilerBindings.hpp" "${profiler}/profiler.hpp" "${profiler}/NativeModule.hpp"
        "${profiler}/profilerQuery.hpp" "${profiler}/NativeService.hpp"
    COMMAND native-sdk --extension profiler "${extension}/profiler.hpp" --target "${triple}" --emit-cpp "${profiler}"
    COMMAND "${CMAKE_COMMAND}" "-DINPUT=${profiler}" "-DOUTPUT=${profiler}" -DEXTENSION=profiler
        -P "${module_dir}/GenerateModule.cmake"
    DEPENDS native-sdk "${extension}/profiler.hpp" "${module_dir}/GenerateModule.cmake" "${module_dir}/NativeModule.hpp.in"
        "${module_dir}/Query.hpp.in" "${module_dir}/../common/include/NativeService.hpp" VERBATIM)
add_library(loader-metrics MODULE "${extension}/Provider.cpp" Metrics.cpp "${profiler}/NativeModule.hpp")
target_include_directories(loader-metrics PRIVATE "${profiler}")
target_compile_features(loader-metrics PRIVATE cxx_std_20)
target_compile_options(loader-metrics PRIVATE -fno-rtti)
add_executable(loader-query Query.cpp)
set_target_properties(loader-query PROPERTIES ENABLE_EXPORTS ON)
target_compile_options(loader-query PRIVATE -fno-rtti)
if(arch STREQUAL "x86_64")
    target_compile_definitions(loader-query PRIVATE TEST_ARCH=X64)
else()
    target_compile_definitions(loader-query PRIVATE TEST_ARCH=Arm64)
endif()
target_include_directories(loader-query PRIVATE "${out}" "${profiler}")
target_link_libraries(loader-query PRIVATE native_sdk_framework ${CMAKE_DL_LIBS})
add_test(NAME sdk-loader-query COMMAND loader-query "$<TARGET_FILE:loader-metrics>" "$<TARGET_FILE:loader-optional>")
include("${module_dir}/DstSDKModule.cmake")
add_library(loader-sdk INTERFACE)
dst_sdk_attach_descriptor(loader-sdk)
add_custom_command(OUTPUT "${out}/DstSdk.hpp" "${out}/DstBindings.hpp" "${out}/DstImports.hpp" "${out}/NativeModule.hpp"
    COMMAND native-sdk --emit-cpp "${out}" --target "${triple}" ${inputs}
    COMMAND "${CMAKE_COMMAND}" "-DINPUT=${out}" "-DOUTPUT=${out}" -P "${module_dir}/GenerateModule.cmake"
    DEPENDS native-sdk ${inputs} "${module_dir}/GenerateModule.cmake" "${module_dir}/NativeModule.hpp.in" VERBATIM)
add_custom_target(loader-contract DEPENDS "${out}/DstSdk.hpp" "${out}/DstBindings.hpp" "${out}/DstImports.hpp" "${out}/NativeModule.hpp")

add_library(loader-optional MODULE "${extension}/Optional.cpp")
target_link_libraries(loader-optional PRIVATE loader-sdk)
target_include_directories(loader-optional PRIVATE "${out}" "${profiler}")
target_compile_options(loader-optional PRIVATE -fno-rtti)
target_compile_features(loader-optional PRIVATE cxx_std_20)
if(APPLE)
    target_link_options(loader-optional PRIVATE "LINKER:-undefined,dynamic_lookup")
endif()
add_dependencies(loader-optional loader-contract loader-metrics)
add_dependencies(loader-query loader-optional)

add_library(loader-base SHARED ../ImportProvider.cpp)
add_library(loader-other SHARED ../ImportProvider.cpp)
add_library(loader-derived SHARED Module.cpp DerivedProbe.cpp ../DerivedProvider.cpp)
add_library(loader-plugin MODULE Module.cpp ../windows/VirtualPlugin.cpp)
target_compile_definitions(loader-plugin PRIVATE TEST_PLUGIN)
target_link_libraries(loader-derived PRIVATE loader-base)
target_link_libraries(loader-plugin PRIVATE loader-derived)

add_library(logical-derived MODULE DerivedProbe.cpp ../DerivedProvider.cpp)
add_library(logical-plugin MODULE Module.cpp ../windows/VirtualPlugin.cpp)
add_library(logical-services MODULE Module.cpp DerivedProbe.cpp ../DerivedProvider.cpp)
target_compile_definitions(logical-plugin PRIVATE TEST_PLUGIN)
if(APPLE)
    target_link_options(logical-derived PRIVATE "LINKER:-undefined,dynamic_lookup")
    target_link_options(logical-plugin PRIVATE "LINKER:-undefined,dynamic_lookup")
    target_link_options(logical-services PRIVATE "LINKER:-undefined,dynamic_lookup")
endif()

add_executable(loader-host Host.cpp)
target_link_libraries(loader-host PRIVATE native_sdk_framework ${CMAKE_DL_LIBS})
set_target_properties(logical-services PROPERTIES NATIVE_SDK_STARTUP ON_DEMAND)
foreach(target IN ITEMS loader-base loader-other loader-derived loader-plugin loader-host logical-derived logical-plugin logical-services)
    if(NOT target STREQUAL "loader-host")
        target_link_libraries(${target} PRIVATE loader-sdk)
    endif()
    add_dependencies(${target} loader-contract)
    target_include_directories(${target} PRIVATE "${out}")
    target_compile_features(${target} PRIVATE cxx_std_20)
endforeach()

if(sdk_llvm-readobj)
    add_test(NAME sdk-loader-descriptors COMMAND "${CMAKE_COMMAND}"
        "-DGUM_READER=${pe_reader}"
        "-DREADER=${sdk_llvm-readobj}" "-DGENERATED=${out}" "-DARCH=${arch}"
        "-DPLUGIN=$<TARGET_FILE:logical-plugin>" "-DDERIVED=$<TARGET_FILE:logical-derived>"
        "-DSERVICES=$<TARGET_FILE:logical-services>" "-DBASE=$<TARGET_FILE:loader-base>"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/../CheckDescriptor.cmake")
endif()

foreach(case IN ITEMS base other collision services)
    set(provider loader-${case})
    set(derived logical-derived)
    if(case STREQUAL "collision" OR case STREQUAL "services")
        set(provider loader-base)
    endif()
    if(case STREQUAL "services")
        set(derived logical-services)
    endif()
    add_test(NAME sdk-loader-logical-${case} COMMAND "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
        "-DHOST=$<TARGET_FILE:loader-host>" "-DPLUGIN=$<TARGET_FILE:logical-plugin>"
        "-DDERIVED=$<TARGET_FILE:${derived}>" "-DBASE=$<TARGET_FILE:${provider}>"
        "-DOTHER=$<TARGET_FILE:loader-other>" "-DCASE=logical-${case}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/Check.cmake")
endforeach()

foreach(base IN ITEMS base other)
    if(base STREQUAL "base")
        set(test_name sdk-loader-direct-chain)
    else()
        set(test_name sdk-loader-provider-mismatch)
    endif()
    add_test(NAME ${test_name} COMMAND "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
        "-DHOST=$<TARGET_FILE:loader-host>" "-DPLUGIN=$<TARGET_FILE:loader-plugin>"
        "-DDERIVED=$<TARGET_FILE:loader-derived>" "-DBASE=$<TARGET_FILE:loader-${base}>"
        "-DCASE=${base}" -P "${CMAKE_CURRENT_SOURCE_DIR}/Check.cmake")
endforeach()
