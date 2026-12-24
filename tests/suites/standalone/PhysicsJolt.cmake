# Linux x86_64 Jolt/Bullet bridge provider + business engine offline tests.
if(NOT UNIX OR APPLE OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    return()
endif()
if(NOT TARGET dj_backend OR NOT TARGET ds_sdk_contract_PhysicsJoltSdk)
    return()
endif()

add_library(test_jolt_backend_no_symbol SHARED
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/jolt_test_backend_no_symbol.cpp)
set_target_properties(test_jolt_backend_no_symbol PROPERTIES PREFIX "" OUTPUT_NAME "test_jolt_backend_no_symbol")
add_library(test_jolt_backend_bad_abi SHARED
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/jolt_test_backend_bad_abi.cpp)
set_target_properties(test_jolt_backend_bad_abi PROPERTIES PREFIX "" OUTPUT_NAME "test_jolt_backend_bad_abi")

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
    "${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_physics_jolt"
    "${CMAKE_SOURCE_DIR}/3rd/jolt_adapter/include"
    "${FRIDA_GUM_INCLUDE_DIR}")
target_compile_definitions(test_physics_jolt_bridge PRIVATE
    NATIVE_SDK_BUILDING_PHYSICSJOLTSDK=1
    DS_TEST_BAD_BACKEND_NO_SYMBOL="$<TARGET_FILE:test_jolt_backend_no_symbol>"
    DS_TEST_BAD_BACKEND_BAD_ABI="$<TARGET_FILE:test_jolt_backend_bad_abi>")
target_link_libraries(test_physics_jolt_bridge PRIVATE
    dj_backend Frida::Gum ${CMAKE_DL_LIBS})
add_dependencies(test_physics_jolt_bridge
    DstSDK ds_sdk_contract_PhysicsJoltSdk dj_backend
    test_jolt_backend_no_symbol test_jolt_backend_bad_abi)
ds_add_test(offline_physics physics_jolt_bridge COMMAND test_physics_jolt_bridge)
