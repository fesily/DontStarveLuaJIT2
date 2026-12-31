cmake_minimum_required(VERSION 3.21)
project(NativeModuleHostConsumer LANGUAGES CXX)

# Configure the optional reader, but leave Gum unavailable to the host build.
add_library(Frida::Gum UNKNOWN IMPORTED)
set_target_properties(Frida::Gum PROPERTIES IMPORTED_LOCATION "${CMAKE_CURRENT_BINARY_DIR}/missing-gum")
set(DST_SDK_GUM_IMPORTS ON)
set(DST_SDK_BUILD_TOOLS OFF)
add_subdirectory("../.." host)
if(NOT TARGET native_sdk_gum_imports)
    message(FATAL_ERROR "Expected the optional reader to be configured")
endif()
if(BUILD_TESTING OR TARGET native-sdk OR TARGET Broma OR TARGET native_sdk_ir OR TARGET dst_sdk_knowledge
   OR TARGET native_sdk_clang OR TARGET native-sdk-session-test OR TARGET Injector)
    message(FATAL_ERROR "Standalone module host requires neither tools, tests nor Injector")
endif()
add_executable(host-consumer ../FrameworkTest.cpp)
target_link_libraries(host-consumer PRIVATE native_sdk_framework)
