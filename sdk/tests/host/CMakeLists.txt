cmake_minimum_required(VERSION 3.21)
project(DstModuleHostConsumer LANGUAGES CXX)

add_subdirectory("../../../src/ModuleHost" host)
if(BUILD_TESTING OR TARGET dst-sdk OR TARGET Broma OR TARGET dst_sdk_ir OR TARGET dst_sdk_knowledge
   OR TARGET dst_sdk_clang OR TARGET dst-sdk-session-test OR TARGET Injector)
    message(FATAL_ERROR "Standalone module host requires neither tools, tests nor Injector")
endif()
add_executable(host-consumer ../SessionTest.cpp)
target_link_libraries(host-consumer PRIVATE dst_module_host)
