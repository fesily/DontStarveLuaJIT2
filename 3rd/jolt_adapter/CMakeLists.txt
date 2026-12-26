cmake_minimum_required(VERSION 3.20 FATAL_ERROR)
project(dst_jolt_adapter LANGUAGES CXX)

if (NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif ()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Jolt Physics v5.7.0. Old build directories may still cache a different revision.
set(DS_JOLT_COMMIT "cf16769bb0ede9c45d57d06068ff0689e9702f5c")
if (DEFINED CACHE{DS_JOLT_COMMIT} AND NOT "$CACHE{DS_JOLT_COMMIT}" STREQUAL DS_JOLT_COMMIT)
    message(FATAL_ERROR "Only Jolt v5.7.0 is supported. Use a fresh build directory without -DDS_JOLT_COMMIT.")
endif ()
set(DS_JOLT_SOURCE_DIR "" CACHE PATH "Local JoltPhysics v5.7.0 checkout (optional)")
if (NOT DS_JOLT_SOURCE_DIR)
    get_filename_component(_jolt_default "${CMAKE_CURRENT_SOURCE_DIR}/../JoltPhysics" ABSOLUTE)
    if (EXISTS "${_jolt_default}/Jolt/Jolt.h")
        set(DS_JOLT_SOURCE_DIR "${_jolt_default}")
    endif ()
endif ()

# Fixed Jolt compile options for reproducible behaviour.
set(USE_ASSERTS OFF CACHE BOOL "" FORCE)
set(DOUBLE_PRECISION OFF CACHE BOOL "" FORCE)
set(GENERATE_DEBUG_SYMBOLS OFF CACHE BOOL "" FORCE)
set(OVERRIDE_CXX_FLAGS ON CACHE BOOL "" FORCE)
set(INTERPROCEDURAL_OPTIMIZATION OFF CACHE BOOL "" FORCE)
set(CPP_EXCEPTIONS_ENABLED OFF CACHE BOOL "" FORCE)
set(CPP_RTTI_ENABLED OFF CACHE BOOL "" FORCE)
set(ENABLE_ALL_WARNINGS OFF CACHE BOOL "" FORCE)
# Baseline x86_64 ISA: DST does not guarantee AVX/AVX2/FMA/F16C/LZCNT/TZCNT
# or SSE4.x across all supported machines. Keep the backend portable.
set(USE_SSE4_1 OFF CACHE BOOL "" FORCE)
set(USE_SSE4_2 OFF CACHE BOOL "" FORCE)
set(USE_AVX OFF CACHE BOOL "" FORCE)
set(USE_AVX2 OFF CACHE BOOL "" FORCE)
set(USE_AVX512 OFF CACHE BOOL "" FORCE)
set(USE_LZCNT OFF CACHE BOOL "" FORCE)
set(USE_TZCNT OFF CACHE BOOL "" FORCE)
set(USE_F16C OFF CACHE BOOL "" FORCE)
set(USE_FMADD OFF CACHE BOOL "" FORCE)
set(DEBUG_RENDERER_IN_DEBUG_AND_RELEASE OFF CACHE BOOL "" FORCE)
set(DEBUG_RENDERER_IN_DISTRIBUTION OFF CACHE BOOL "" FORCE)
set(PROFILER_IN_DEBUG_AND_RELEASE OFF CACHE BOOL "" FORCE)
set(PROFILER_IN_DISTRIBUTION OFF CACHE BOOL "" FORCE)
if (MSVC)
    # Jolt's default is static /MT; dj_backend and the plugins use dynamic /MD.
    # Keep every MSVC binary on the same app-local Release CRT.
    set(USE_STATIC_MSVC_RUNTIME_LIBRARY OFF CACHE BOOL "" FORCE)
endif ()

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
if (TARGET Jolt)
    set_target_properties(Jolt PROPERTIES POSITION_INDEPENDENT_CODE ON)
endif ()

add_library(dj_backend SHARED
    integration/backend_api.cpp
    src/jolt_backend.cpp
    src/contact_merge.cpp)
target_include_directories(dj_backend PUBLIC include PRIVATE src)
target_link_libraries(dj_backend PRIVATE Jolt)
set_target_properties(dj_backend PROPERTIES OUTPUT_NAME dj_backend)
if (MSVC)
    set_target_properties(dj_backend PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
endif ()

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
    include(patches/apply.cmake)
endif ()

if (MSVC)
    # x64 baseline is SSE2; keep the Jolt objects portable (no AVX/AVX2/AVX512/
    # FMA/F16C/LZCNT/TZCNT — all Jolt USE_* switches above are forced OFF).
    # /arch:SSE2 is accepted as the x64 baseline and documents the constraint.
    target_compile_options(dj_backend PRIVATE /GR- /arch:SSE2)
else ()
    target_compile_options(dj_backend PRIVATE -fno-rtti)
endif ()
if (MSVC)
    message(STATUS "dj_backend MSVC: Windows x64 SSE2 baseline (Jolt USE_AVX* / USE_SSE4* / FMA / F16C / LZCNT / TZCNT OFF)")
endif ()
