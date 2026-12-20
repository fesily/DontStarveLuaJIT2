cmake_minimum_required(VERSION 3.20 FATAL_ERROR)

project(dst_jolt_adapter LANGUAGES CXX)

if (NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif ()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Jolt Physics v5.7.0. Override in a separate build directory for the v5.3.0 baseline.
set(DS_JOLT_COMMIT "cf16769bb0ede9c45d57d06068ff0689e9702f5c" CACHE STRING "Pinned Jolt commit")
set(DS_JOLT_SOURCE_DIR "" CACHE PATH "Local JoltPhysics checkout at DS_JOLT_COMMIT (optional)")

# Fixed Jolt compile options for reproducible measurements.
set(USE_ASSERTS OFF CACHE BOOL "" FORCE)
set(DOUBLE_PRECISION OFF CACHE BOOL "" FORCE)
set(GENERATE_DEBUG_SYMBOLS OFF CACHE BOOL "" FORCE)
set(OVERRIDE_CXX_FLAGS ON CACHE BOOL "" FORCE)
set(INTERPROCEDURAL_OPTIMIZATION OFF CACHE BOOL "" FORCE)
set(CPP_EXCEPTIONS_ENABLED OFF CACHE BOOL "" FORCE)
set(CPP_RTTI_ENABLED OFF CACHE BOOL "" FORCE)
set(ENABLE_ALL_WARNINGS OFF CACHE BOOL "" FORCE)
set(DEBUG_RENDERER_IN_DEBUG_AND_RELEASE OFF CACHE BOOL "" FORCE)
set(DEBUG_RENDERER_IN_DISTRIBUTION OFF CACHE BOOL "" FORCE)
set(PROFILER_IN_DEBUG_AND_RELEASE OFF CACHE BOOL "" FORCE)
set(PROFILER_IN_DISTRIBUTION OFF CACHE BOOL "" FORCE)

if (DS_JOLT_SOURCE_DIR)
    set(DS_JOLT_ROOT "${DS_JOLT_SOURCE_DIR}")
    if (EXISTS "${DS_JOLT_ROOT}/.git")
        find_package(Git QUIET)
        if (GIT_FOUND)
            execute_process(
                COMMAND "${GIT_EXECUTABLE}" -C "${DS_JOLT_ROOT}" rev-parse HEAD
                OUTPUT_VARIABLE _jolt_head
                OUTPUT_STRIP_TRAILING_WHITESPACE
                RESULT_VARIABLE _jolt_git_result)
            if (_jolt_git_result EQUAL 0 AND NOT _jolt_head STREQUAL DS_JOLT_COMMIT)
                message(FATAL_ERROR
                    "DS_JOLT_SOURCE_DIR is at ${_jolt_head}, expected pinned commit ${DS_JOLT_COMMIT}")
            endif ()
        endif ()
    endif ()
    add_subdirectory("${DS_JOLT_ROOT}/Build" "${CMAKE_CURRENT_BINARY_DIR}/Jolt" EXCLUDE_FROM_ALL)
else ()
    include(FetchContent)
    FetchContent_Declare(JoltPhysics
        GIT_REPOSITORY https://github.com/jrouwe/JoltPhysics.git
        GIT_TAG ${DS_JOLT_COMMIT}
        GIT_SHALLOW FALSE
        SOURCE_SUBDIR Build)
    FetchContent_MakeAvailable(JoltPhysics)
endif ()

add_library(dj_backend SHARED integration/backend_api.cpp src/jolt_backend.cpp src/contact_merge.cpp)
target_include_directories(dj_backend PUBLIC include PRIVATE src)
target_link_libraries(dj_backend PRIVATE Jolt)
option(DJ_FLIGHT "Build diagnostic Jolt with pre-clamp and contact probes" OFF)
option(DJ_EXPERIMENTS "Enable backend phase timers and contact/scheduler experiments" OFF)
if (DJ_EXPERIMENTS OR DJ_FLIGHT)
    target_compile_definitions(dj_backend PRIVATE DJ_EXPERIMENTS)
endif ()
option(DJ_WARM_CLEAR100 "Discard contact history above 100 units/s of inherited linear velocity" OFF)
if (DJ_FLIGHT AND DJ_WARM_CLEAR100)
    message(FATAL_ERROR "Use trial C in DJ_FLIGHT; DJ_WARM_CLEAR100 is for non-recording builds")
endif ()
if (DJ_FLIGHT OR DJ_WARM_CLEAR100)
    include(flight.cmake)
endif ()
set_target_properties(dj_backend PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
option(DJ_BUILD_BRIDGE "Build the native Bullet 2.82 bridge" OFF)
if (DJ_BUILD_BRIDGE)
    set(BULLET_PHYSICS_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../bullet282")
    set(BULLET_VERSION 2.82)
    set(INSTALL_LIBS OFF)
    set(BUILD_SHARED_LIBS OFF)
    foreach(lib LinearMath BulletCollision BulletDynamics)
        add_subdirectory("${BULLET_PHYSICS_SOURCE_DIR}/src/${lib}" "${lib}" EXCLUDE_FROM_ALL)
        target_include_directories(${lib} SYSTEM PUBLIC "${BULLET_PHYSICS_SOURCE_DIR}/src")
    endforeach()
    add_library(dj_adapter STATIC integration/world_adapter.cpp input/input_sync.cpp output/output_sync.cpp)
    target_include_directories(dj_adapter PUBLIC include input output)
    target_link_libraries(dj_adapter PUBLIC BulletDynamics BulletCollision LinearMath)
endif()
if (MSVC)
    target_compile_options(dj_backend PRIVATE /GR-)
else ()
    target_compile_options(dj_backend PRIVATE -fno-rtti)
endif ()
