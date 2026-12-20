cmake_minimum_required(VERSION 3.21)
project(DstSdkConsumer LANGUAGES CXX)

# Stage only the files a downstream project receives, with no sibling Broma or compiler.
set(sdk "${CMAKE_CURRENT_SOURCE_DIR}/../..")
set(package "${CMAKE_CURRENT_BINARY_DIR}/package")
file(COPY "${sdk}/CMakeLists.txt" "${sdk}/runtime" "${sdk}/common" DESTINATION "${package}/sdk")
file(COPY "${GENERATED}/DstBindings.hpp" "${GENERATED}/DstSdk.hpp" "${sdk}/tests/RuntimeTest.cpp"
    DESTINATION "${package}")

set(DST_SDK_BUILD_TOOLS OFF)
add_subdirectory("${package}/sdk" runtime)
if(TARGET Broma OR TARGET native_sdk_ir OR TARGET dst_sdk_knowledge OR TARGET native_sdk_clang)
    message(FATAL_ERROR "Runtime-only package pulled in developer tools")
endif()
add_executable(standalone-consumer "${package}/RuntimeTest.cpp")
target_link_libraries(standalone-consumer PRIVATE native_sdk_runtime)
