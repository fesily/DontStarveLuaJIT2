# Linux x86_64 / Windows x64 MSVC Jolt/Bullet bridge provider + business engine
# offline tests.
if(APPLE OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    return()
endif()
if(NOT (UNIX OR (WIN32 AND MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8)))
    return()
endif()
if(NOT TARGET dj_backend OR NOT TARGET ds_sdk_contract_PhysicsJoltSdk)
    return()
endif()

add_library(test_jolt_backend_no_symbol SHARED
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/jolt_test_backend_no_symbol.cpp)
set_target_properties(test_jolt_backend_no_symbol PROPERTIES
    PREFIX "" OUTPUT_NAME "test_jolt_backend_no_symbol")
add_library(test_jolt_backend_bad_abi SHARED
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/jolt_test_backend_bad_abi.cpp)
set_target_properties(test_jolt_backend_bad_abi PROPERTIES
    PREFIX "" OUTPUT_NAME "test_jolt_backend_bad_abi")
if(WIN32)
    set_target_properties(test_jolt_backend_no_symbol test_jolt_backend_bad_abi PROPERTIES
        WINDOWS_EXPORT_ALL_SYMBOLS ON)
endif()

add_executable(test_physics_jolt_bridge
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_physics_jolt_bridge.cpp
    ${CMAKE_SOURCE_DIR}/sdk/providers/physics_jolt/Bridge.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_physics_jolt/BackendLoader.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_physics_jolt/PhysicsJoltEngine.cpp)
target_compile_features(test_physics_jolt_bridge PRIVATE cxx_std_23)
target_include_directories(test_physics_jolt_bridge PRIVATE
    "${CMAKE_BINARY_DIR}/generated/sdk-providers/PhysicsJoltSdk"
    "${DS_DST_SDK_OUTPUT}"
    "${CMAKE_SOURCE_DIR}/sdk/providers"
    "${CMAKE_SOURCE_DIR}/sdk/providers/physics_jolt"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_physics_jolt"
    "${CMAKE_SOURCE_DIR}/3rd/jolt_adapter/include"
    "${FRIDA_GUM_INCLUDE_DIR}")
target_compile_definitions(test_physics_jolt_bridge PRIVATE
    NATIVE_SDK_BUILDING_PHYSICSJOLTSDK=1
    DS_TEST_REAL_DJ_BACKEND="$<TARGET_FILE:dj_backend>"
    DS_TEST_BAD_BACKEND_NO_SYMBOL="$<TARGET_FILE:test_jolt_backend_no_symbol>"
    DS_TEST_BAD_BACKEND_BAD_ABI="$<TARGET_FILE:test_jolt_backend_bad_abi>")
if(TARGET Jolt)
    get_target_property(_ds_jolt_bridge_type Jolt TYPE)
    if(_ds_jolt_bridge_type MATCHES "^(SHARED_LIBRARY|MODULE_LIBRARY)$")
        target_compile_definitions(test_physics_jolt_bridge PRIVATE
            DS_TEST_REAL_JOLT="$<TARGET_FILE:Jolt>")
    endif()
    unset(_ds_jolt_bridge_type)
endif()
target_link_libraries(test_physics_jolt_bridge PRIVATE
    dj_backend Frida::Gum ${CMAKE_DL_LIBS})
add_dependencies(test_physics_jolt_bridge
    DstSDK ds_sdk_contract_PhysicsJoltSdk dj_backend
    test_jolt_backend_no_symbol test_jolt_backend_bad_abi)
if(WIN32)
    # The linked backend, Jolt (when shared) and Frida runtime DLLs are loaded
    # from the executable directory; test backend DLL fixtures are loaded by
    # explicit path. Stage these with an always-checked dependency-tracked
    # target (not POST_BUILD on the executable), so a dependency-only rebuild
    # refreshes tests/Release without relinking test_physics_jolt_bridge.
    set(_jolt_test_deps_dir "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>")
    set(_jolt_runtime_copy "")
    set(_jolt_runtime_dep "")
    if(TARGET Jolt)
        get_target_property(_jolt_type Jolt TYPE)
        if(_jolt_type MATCHES "^(SHARED_LIBRARY|MODULE_LIBRARY)$")
            list(APPEND _jolt_runtime_copy COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:Jolt>" "${_jolt_test_deps_dir}")
            set(_jolt_runtime_dep Jolt)
        endif()
        unset(_jolt_type)
    endif()
    add_custom_target(stage_physics_jolt_test_deps
        COMMAND ${CMAKE_COMMAND} -E make_directory "${_jolt_test_deps_dir}"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:dj_backend>" "${_jolt_test_deps_dir}"
        ${_jolt_runtime_copy}
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${FRIDA_GUM_RUNTIME}" "${_jolt_test_deps_dir}"
        DEPENDS "${FRIDA_GUM_RUNTIME}"
        VERBATIM)
    add_dependencies(stage_physics_jolt_test_deps dj_backend ${_jolt_runtime_dep})
    add_dependencies(test_physics_jolt_bridge stage_physics_jolt_test_deps)
    unset(_jolt_runtime_copy)
    unset(_jolt_runtime_dep)
    unset(_jolt_test_deps_dir)
endif()
ds_add_test(offline_physics physics_jolt_bridge COMMAND test_physics_jolt_bridge)

# Cold-process backend resolution: not linked to dj_backend or Jolt, runs from
# a directory with no sibling Jolt.dll/dj_backend.dll, stages a .pkg-only
# (Windows) or plain .so (Linux) plugin dir and verifies materialization,
# loading and the missing-Jolt/PATH-decoy failure.
add_executable(test_physics_jolt_cold
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_physics_jolt_cold.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_physics_jolt/BackendLoader.cpp)
target_compile_features(test_physics_jolt_cold PRIVATE cxx_std_23)
target_include_directories(test_physics_jolt_cold PRIVATE
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector"
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_physics_jolt"
    "${CMAKE_SOURCE_DIR}/3rd/jolt_adapter/include")
target_compile_definitions(test_physics_jolt_cold PRIVATE
    DS_TEST_REAL_DJ_BACKEND="$<TARGET_FILE:dj_backend>")
set(_jolt_cold_deps dj_backend)
if(TARGET Jolt)
    get_target_property(_ds_jolt_cold_type Jolt TYPE)
    if(_ds_jolt_cold_type MATCHES "^(SHARED_LIBRARY|MODULE_LIBRARY)$")
        target_compile_definitions(test_physics_jolt_cold PRIVATE
            DS_TEST_REAL_JOLT="$<TARGET_FILE:Jolt>")
        list(APPEND _jolt_cold_deps Jolt)
    endif()
    unset(_ds_jolt_cold_type)
endif()
target_link_libraries(test_physics_jolt_cold PRIVATE ${CMAKE_DL_LIBS})
add_dependencies(test_physics_jolt_cold ${_jolt_cold_deps})
set_target_properties(test_physics_jolt_cold PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/physics_jolt_cold/$<CONFIG>")
ds_add_test(offline_physics physics_jolt_cold COMMAND test_physics_jolt_cold)
unset(_jolt_cold_deps)

# platform-guarded-branch-verification: compile Bridge.cpp with the Linux
# Itanium ABI forced on every host (including Windows MSVC), so identifiers and
# type drift in the branch the host normally skips cannot go unnoticed. The
# guard TU fails loudly if the force macro did not select ABI 0. This proves
# compilation of the branch, not runtime semantics on Linux.
add_library(physics_jolt_itanium_abi_compile_check OBJECT
    ${CMAKE_SOURCE_DIR}/sdk/providers/physics_jolt/Bridge.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/physics_jolt_itanium_abi_guard.cpp)
target_compile_features(physics_jolt_itanium_abi_compile_check PRIVATE cxx_std_23)
target_compile_definitions(physics_jolt_itanium_abi_compile_check PRIVATE
    DS_PHYSICS_JOLT_FORCE_ITANIUM_ABI=1
    NATIVE_SDK_BUILDING_PHYSICSJOLTSDK=1)
target_include_directories(physics_jolt_itanium_abi_compile_check PRIVATE
    "${CMAKE_BINARY_DIR}/generated/sdk-providers/PhysicsJoltSdk"
    "${DS_DST_SDK_OUTPUT}"
    "${CMAKE_SOURCE_DIR}/sdk/providers"
    "${CMAKE_SOURCE_DIR}/sdk/providers/physics_jolt"
    "${CMAKE_SOURCE_DIR}/3rd/jolt_adapter/include"
    "${FRIDA_GUM_INCLUDE_DIR}")
add_dependencies(physics_jolt_itanium_abi_compile_check DstSDK ds_sdk_contract_PhysicsJoltSdk)
add_dependencies(test_physics_jolt_bridge physics_jolt_itanium_abi_compile_check)
ds_add_test(offline_physics physics_jolt_itanium_abi_compile
    COMMAND ${CMAKE_COMMAND} --build "${CMAKE_BINARY_DIR}" --config $<CONFIG>
        --target physics_jolt_itanium_abi_compile_check)
