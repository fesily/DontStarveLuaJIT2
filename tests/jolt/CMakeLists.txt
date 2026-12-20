cmake_minimum_required(VERSION 3.20 FATAL_ERROR)

project(dst_jolt_proto LANGUAGES CXX)

if (NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif ()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

enable_testing()
set(DJ_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../3rd/jolt_adapter")
option(DJ_ADAPTER_TESTS "Build native Bullet 2.82 / Jolt adapter fixtures" OFF)
set(DJ_BUILD_BRIDGE ${DJ_ADAPTER_TESTS})
add_subdirectory("${DJ_ROOT}" jolt_adapter)
set_target_properties(dj_backend PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
if (DJ_FLIGHT)
    find_package(ZLIB REQUIRED)
    add_executable(dj_replay adapter/tests/flight_replay.cpp)
    add_executable(dj_local_warm_test adapter/tests/local_warm_start.cpp)
    foreach(target dj_replay dj_local_warm_test)
        target_include_directories(${target} PRIVATE "${DJ_ROOT}")
        target_link_libraries(${target} PRIVATE dj_backend ZLIB::ZLIB)
    endforeach()
    add_test(NAME dj_flight COMMAND dj_replay --fixture)
    add_test(NAME dj_local_warm COMMAND dj_local_warm_test)
endif()

add_executable(jolt_same_frame_probe
    src/main.cpp
    src/boats.cpp
    ${DJ_ROOT}/src/contact_merge.cpp
    ${DJ_ROOT}/src/jolt_backend.cpp
    src/driver.cpp
    src/scenario.cpp
    src/bench.cpp
    src/replay_world.cpp
    src/self_test.cpp)

target_include_directories(jolt_same_frame_probe PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${DJ_ROOT}/src")
target_link_libraries(jolt_same_frame_probe PRIVATE Jolt)
target_compile_definitions(jolt_same_frame_probe PRIVATE DJ_EXPERIMENTS)
target_compile_features(jolt_same_frame_probe PRIVATE cxx_std_20)
target_compile_options(jolt_same_frame_probe PRIVATE -Wall -Wextra)
if (MSVC)
    target_compile_options(jolt_same_frame_probe PRIVATE /GR-)
else ()
    target_compile_options(jolt_same_frame_probe PRIVATE -fno-rtti)
endif ()

if (UNIX)
    target_compile_options(jolt_same_frame_probe PRIVATE -pthread)
    target_link_options(jolt_same_frame_probe PRIVATE -pthread)
endif ()

add_test(NAME jolt_same_frame_self_test COMMAND jolt_same_frame_probe --self-test)
add_test(NAME jolt_boat_behavior COMMAND jolt_same_frame_probe --boats)
if (DJ_ADAPTER_TESTS)
    add_subdirectory(adapter)
endif ()
find_package(Python3 3.10 QUIET COMPONENTS Interpreter)
if (Python3_Interpreter_FOUND)
    add_test(NAME jolt_small_body_behavior COMMAND "${Python3_EXECUTABLE}" -B
        "${CMAKE_CURRENT_SOURCE_DIR}/tools/drops.py" "${CMAKE_CURRENT_SOURCE_DIR}/results/drops"
        --check --exe $<TARGET_FILE:jolt_same_frame_probe>)
endif ()
