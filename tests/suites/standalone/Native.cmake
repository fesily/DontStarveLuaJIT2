add_executable(test_buffer_name_pool
    ${CMAKE_CURRENT_SOURCE_DIR}/test_buffer_name_pool.cpp)
target_include_directories(test_buffer_name_pool PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_render_vbpool)
target_compile_features(test_buffer_name_pool PRIVATE cxx_std_17)
ds_add_test(offline_native BufferNamePool COMMAND test_buffer_name_pool)

if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64|X86_64)$")
    add_executable(test_fast_hook
        test_fast_hook.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/FastHook.cpp)
    target_include_directories(test_fast_hook PRIVATE ${DONTSTARVEINJECTOR_ROOT} ${FRIDA_GUM_INCLUDE_DIR})
    target_compile_features(test_fast_hook PRIVATE cxx_std_23)
    target_link_libraries(test_fast_hook PRIVATE Frida::Gum)
    if(WIN32)
        add_custom_command(TARGET test_fast_hook POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${FRIDA_GUM_RUNTIME}" "$<TARGET_FILE_DIR:test_fast_hook>"
            VERBATIM)
    endif()
    ds_add_test(offline_native fast_hook COMMAND test_fast_hook)
endif()

# AllocShim wrapper semantics: ownership dispatch, provider fallbacks, zero-size
# rules. Links the real static mimalloc, so the harbour of every assertion is the
# same allocator the injector installs.
find_package(mimalloc CONFIG REQUIRED)
get_target_property(_ds_mimalloc_type mimalloc-static TYPE)
if (NOT _ds_mimalloc_type STREQUAL "STATIC_LIBRARY")
    message(FATAL_ERROR "test_alloc_shim needs a STATIC mimalloc-static, got '${_ds_mimalloc_type}'")
endif()
add_executable(test_alloc_shim
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_alloc_shim.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/AllocShim.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_win.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_elf.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_macho.cpp)
target_include_directories(test_alloc_shim PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
target_compile_features(test_alloc_shim PRIVATE cxx_std_23)
target_link_libraries(test_alloc_shim PRIVATE mimalloc-static)
# The backends are the injector's real hook implementations; Windows needs gum and
# its runtime next to the executable, POSIX needs nothing beyond libc.
if (WIN32)
    target_sources(test_alloc_shim PRIVATE ${DONTSTARVEINJECTOR_UTIL_DIR}/FastHook.cpp)
    target_include_directories(test_alloc_shim PRIVATE ${DONTSTARVEINJECTOR_ROOT} ${FRIDA_GUM_INCLUDE_DIR})
    target_link_libraries(test_alloc_shim PRIVATE Frida::Gum)
    add_custom_command(TARGET test_alloc_shim POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${FRIDA_GUM_RUNTIME}" "$<TARGET_FILE_DIR:test_alloc_shim>"
        VERBATIM)
endif()
ds_add_test(offline_native alloc_shim COMMAND test_alloc_shim)

# Separate executable: installing the real backend rewires this process's CRT, so it
# must not share a process with the hook-free wrapper tests.
if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64|X86_64)$")
    add_executable(test_alloc_shim_install
        ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_alloc_shim_install.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/AllocShim.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_win.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_elf.cpp
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/core/alloc/backend_macho.cpp)
    target_include_directories(test_alloc_shim_install PRIVATE
        ${CMAKE_SOURCE_DIR}/src/DontStarveInjector)
    target_compile_features(test_alloc_shim_install PRIVATE cxx_std_23)
    target_link_libraries(test_alloc_shim_install PRIVATE mimalloc-static)
    if (WIN32)
        target_sources(test_alloc_shim_install PRIVATE ${DONTSTARVEINJECTOR_UTIL_DIR}/FastHook.cpp)
        target_include_directories(test_alloc_shim_install PRIVATE
            ${DONTSTARVEINJECTOR_ROOT} ${FRIDA_GUM_INCLUDE_DIR})
        target_link_libraries(test_alloc_shim_install PRIVATE Frida::Gum)
        add_custom_command(TARGET test_alloc_shim_install POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${FRIDA_GUM_RUNTIME}" "$<TARGET_FILE_DIR:test_alloc_shim_install>"
            VERBATIM)
    endif()
    ds_add_test(offline_native alloc_shim_install COMMAND test_alloc_shim_install)
endif()

# fast_assert across dynamic modules: owner (Injector stand-in), importing
# consumer, and a consumer that keeps its own copy (negative control).
add_library(fa_test_owner SHARED fast_assert/owner.cpp)
target_compile_features(fa_test_owner PRIVATE cxx_std_23)
target_link_libraries(fa_test_owner PRIVATE fast_assert fast_assert_owner)

add_library(fa_test_consumer SHARED fast_assert/consumer.cpp)
target_compile_features(fa_test_consumer PRIVATE cxx_std_23)
# Headers only + the owner: every fast_assert symbol is imported (import lib /
# DT_NEEDED), nothing is compiled into this module.
target_link_libraries(fa_test_consumer PRIVATE fast_assert fa_test_owner)

add_library(fa_test_consumer_own SHARED fast_assert/consumer.cpp)
target_compile_features(fa_test_consumer_own PRIVATE cxx_std_23)
# Compiles the implementation itself: must keep an independent copy.
target_link_libraries(fa_test_consumer_own PRIVATE fast_assert fast_assert_owner)

add_executable(test_fast_assert_cross_dso fast_assert/test_cross_dso.cpp)
target_compile_features(test_fast_assert_cross_dso PRIVATE cxx_std_23)
target_link_libraries(test_fast_assert_cross_dso PRIVATE fast_assert ${CMAKE_DL_LIBS})
add_dependencies(test_fast_assert_cross_dso fa_test_owner fa_test_consumer fa_test_consumer_own)
ds_add_test(offline_native fast_assert_cross_dso
    COMMAND ${CMAKE_COMMAND} -E env
        DS_FA_OWNER=$<TARGET_FILE:fa_test_owner>
        DS_FA_CONSUMER=$<TARGET_FILE:fa_test_consumer>
        DS_FA_CONSUMER_OWN=$<TARGET_FILE:fa_test_consumer_own>
        $<TARGET_FILE:test_fast_assert_cross_dso>)

add_executable(test_game_info_arguments plugin/test_game_info_arguments.cpp)
target_include_directories(test_game_info_arguments PRIVATE ${DONTSTARVEINJECTOR_ROOT})
target_compile_features(test_game_info_arguments PRIVATE cxx_std_23)
ds_add_test(offline_native game_info_arguments COMMAND test_game_info_arguments)
