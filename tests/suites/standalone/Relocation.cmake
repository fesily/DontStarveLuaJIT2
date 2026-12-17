if (WIN32)
  # PE x64 entry discovery: synthetic PE32+ buffers for .pdata/chained/TLS/seed
  # handling and recursive descent, plus the real Mod/deps/lua51.dll against an
  # independent .pdata/export oracle.
  add_executable(test_pe_function_discovery
      ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_pe_function_discovery.cpp)
  target_include_directories(test_pe_function_discovery PRIVATE
      ${FUNCTION_RELOCATION_INCLUDE_DIR}
      ${FRIDA_GUM_INCLUDE_DIR})
  target_compile_features(test_pe_function_discovery PRIVATE cxx_std_23)
  # Prefer static so the test does not delay-load Injector for gum.
  # Static reloc TUs pull frida-gum via headers; tools/tests must link gum.
  target_link_libraries(test_pe_function_discovery PRIVATE function_relocation_static Frida::Gum)
  # Stage imported runtime DLLs (frida-gum.dll, pe-parse.dll) next to the exe;
  # a clean build otherwise fails with 0xc0000135 (DLL not found).
  add_custom_command(TARGET test_pe_function_discovery POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different
          $<TARGET_RUNTIME_DLLS:test_pe_function_discovery>
          "$<TARGET_FILE_DIR:test_pe_function_discovery>"
      COMMAND_EXPAND_LISTS
      VERBATIM)
  ds_add_test(offline_relocation pe_function_discovery COMMAND test_pe_function_discovery)
  set_tests_properties(pe_function_discovery PROPERTIES
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endif()

if (APPLE)
  # Mach-O entry discovery: the test executable's own LC_FUNCTION_STARTS plus the
  # shared ULEB128 blob decoder (bounds/termination/overflow negatives).
  add_executable(test_macho_function_discovery
      ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_macho_function_discovery.cpp)
  target_include_directories(test_macho_function_discovery PRIVATE
      ${FUNCTION_RELOCATION_INCLUDE_DIR}
      ${FRIDA_GUM_INCLUDE_DIR})
  target_compile_features(test_macho_function_discovery PRIVATE cxx_std_23)
  target_link_libraries(test_macho_function_discovery PRIVATE function_relocation_static Frida::Gum)
  ds_add_test(offline_relocation macho_function_discovery COMMAND test_macho_function_discovery)
  set_tests_properties(macho_function_discovery PROPERTIES
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endif()

# network.stats decoder: synthetic x86-64 windows -> NetStatsLayout (plan step 2).
# The decoder and the network.stats plugin are x86-64 only; 32-bit builds do not
# ship that plugin and the decoder fails closed with unsupported architecture.
if (CMAKE_SIZEOF_VOID_P EQUAL 8)
  add_executable(test_net_stats_decode
      ${CMAKE_CURRENT_SOURCE_DIR}/plugin/test_net_stats_decode.cpp
      ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_stats/ClientPingDecode.cpp)
  target_include_directories(test_net_stats_decode PRIVATE
      ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_network_stats
      ${FUNCTION_RELOCATION_INCLUDE_DIR}
      ${FRIDA_GUM_INCLUDE_DIR})
  target_compile_features(test_net_stats_decode PRIVATE cxx_std_23)
  target_link_libraries(test_net_stats_decode PRIVATE function_relocation_static Frida::Gum)
  if (DEFINED FRIDA_GUM_RUNTIME)
    add_custom_command(TARGET test_net_stats_decode POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different
          "${FRIDA_GUM_RUNTIME}"
          "$<TARGET_FILE_DIR:test_net_stats_decode>"
      VERBATIM)
  endif()
  ds_add_test(offline_relocation net_stats_decode COMMAND test_net_stats_decode)
endif()

if (UNIX AND NOT APPLE)
  # src/FunctionRelocation finds libdwarf in its own directory scope, so the
  # imported target is not visible from this sibling directory; find it here.
  find_package(libdwarf CONFIG REQUIRED)
  add_executable(test_eh_frame_starts
      ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_eh_frame_starts.cpp)
  target_include_directories(test_eh_frame_starts PRIVATE
      ${FUNCTION_RELOCATION_INCLUDE_DIR}
      ${FRIDA_GUM_INCLUDE_DIR})
  target_compile_features(test_eh_frame_starts PRIVATE cxx_std_23)
  # The test reads the reference FDE table through libdwarf itself, so the
  # include directory and the library must be explicit here.
  target_link_libraries(test_eh_frame_starts PRIVATE function_relocation_static
      Frida::Gum libdwarf::dwarf)
  ds_add_test(offline_relocation eh_frame_starts COMMAND test_eh_frame_starts)
  set_tests_properties(eh_frame_starts PROPERTIES
      WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

  include(CheckLinkerFlag OPTIONAL)
  set(_ds_has_no_symbolic FALSE)
  if(COMMAND check_linker_flag)
      check_linker_flag(C "-Wl,-Bno-symbolic" _ds_has_no_symbolic)
  endif()
  if(_ds_has_no_symbolic)
      add_library(elf_plt_collision_fixture SHARED
          function_relocation/elf_plt_local_fixture.c function_relocation/elf_plt_global_fixture.c)
      target_compile_options(elf_plt_collision_fixture PRIVATE -fno-inline)
      # These fixtures must retain interposable PLT calls despite the project's
      # default -Bsymbolic-functions policy for production shared libraries.
      target_link_options(elf_plt_collision_fixture PRIVATE -Wl,-Bno-symbolic)
      set_target_properties(elf_plt_collision_fixture PROPERTIES C_VISIBILITY_PRESET default)
      set(_ds_plt_collision_dep elf_plt_collision_fixture)
  else()
      # Older GNU ld (e.g. Ubuntu 20.04 binutils 2.34) lacks -Bno-symbolic.
      # Link the collision fixture through a direct driver command so the global
      # -Wl,-Bsymbolic-functions flag cannot bind its calls locally (the test
      # specifically exercises interposable PLT/GOT symbol resolution).
      add_library(elf_plt_collision_objects OBJECT
          function_relocation/elf_plt_local_fixture.c function_relocation/elf_plt_global_fixture.c)
      target_compile_options(elf_plt_collision_objects PRIVATE -fno-inline)
      set_target_properties(elf_plt_collision_objects PROPERTIES
          POSITION_INDEPENDENT_CODE ON
          C_VISIBILITY_PRESET default)
      set(_ds_collision_out "${CMAKE_CURRENT_BINARY_DIR}/libelf_plt_collision_fixture.so")
      set(_ds_collision_link_flags "${CMAKE_SHARED_LINKER_FLAGS}")
      string(REPLACE "-Wl,-Bsymbolic-functions" "" _ds_collision_link_flags "${_ds_collision_link_flags}")
      separate_arguments(_ds_collision_link_flags UNIX_COMMAND "${_ds_collision_link_flags}")
      add_custom_command(OUTPUT "${_ds_collision_out}"
          COMMAND ${CMAKE_C_COMPILER} ${_ds_collision_link_flags} -shared
              -o "${_ds_collision_out}" $<TARGET_OBJECTS:elf_plt_collision_objects>
          DEPENDS elf_plt_collision_objects
          COMMAND_EXPAND_LISTS
          VERBATIM)
      add_custom_target(elf_plt_collision_fixture_build ALL DEPENDS "${_ds_collision_out}")
      add_dependencies(elf_plt_collision_fixture_build elf_plt_collision_objects)
      add_library(elf_plt_collision_fixture SHARED IMPORTED GLOBAL)
      set_target_properties(elf_plt_collision_fixture PROPERTIES
          IMPORTED_LOCATION "${_ds_collision_out}")
      set(_ds_plt_collision_dep elf_plt_collision_fixture_build)
  endif()
  add_library(elf_plt_external_fixture SHARED
      function_relocation/elf_plt_local_fixture.c function_relocation/elf_plt_external_fixture.c)
  add_library(elf_plt_provider_fixture SHARED function_relocation/elf_plt_provider_fixture.c)
  target_link_libraries(elf_plt_external_fixture PRIVATE elf_plt_provider_fixture)
  foreach(_ds_plt_fixture IN ITEMS elf_plt_external_fixture elf_plt_provider_fixture)
      target_compile_options(${_ds_plt_fixture} PRIVATE -fno-inline)
      if(_ds_has_no_symbolic)
          target_link_options(${_ds_plt_fixture} PRIVATE -Wl,-Bno-symbolic)
      endif()
      set_target_properties(${_ds_plt_fixture} PROPERTIES C_VISIBILITY_PRESET default)
  endforeach()
  add_executable(test_elf_plt_symbols function_relocation/test_elf_plt_symbols.cpp)
  target_compile_features(test_elf_plt_symbols PRIVATE cxx_std_23)
  target_link_libraries(test_elf_plt_symbols PRIVATE function_relocation_static Frida::Gum)
  add_dependencies(test_elf_plt_symbols ${_ds_plt_collision_dep} elf_plt_external_fixture elf_plt_provider_fixture)
  if (TARGET stage_lua51_training)
      add_dependencies(test_elf_plt_symbols stage_lua51_training)
  endif()
  ds_add_test(offline_relocation elf_plt_symbols COMMAND test_elf_plt_symbols
      $<TARGET_FILE:elf_plt_collision_fixture> $<TARGET_FILE:elf_plt_external_fixture>
      $<TARGET_FILE:elf_plt_provider_fixture> "${LUA_LIBRARIES_PATH}")
endif()

# Soft-match accept policy primitives (plan function-relocation-match-v2 todo 1).
# Header-only: depends only on MatchPolicy.hpp + the C++23 standard library, so
# the test is portable across all platforms that build function_relocation.
add_executable(test_match_accept_policy
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_match_accept_policy.cpp)
target_include_directories(test_match_accept_policy PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_match_accept_policy PRIVATE cxx_std_23)
ds_add_test(offline_relocation match_accept_policy COMMAND test_match_accept_policy)

# Micro-window pattern generator + multi-hit same-entry resolver (plan todo 2).
# Header-only: depends on MatchPolicy.hpp + MicroWindow.hpp + the C++23 stdlib.
add_executable(test_micro_windows
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_micro_windows.cpp)
target_include_directories(test_micro_windows PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_micro_windows PRIVATE cxx_std_23)
ds_add_test(offline_relocation micro_windows COMMAND test_micro_windows)

# unique_const xref-site gum pattern (wildcard disp32/imm32). Header-only.
add_executable(test_xref_pattern
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_xref_pattern.cpp)
target_include_directories(test_xref_pattern PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_xref_pattern PRIVATE cxx_std_23)
target_link_libraries(test_xref_pattern PRIVATE function_relocation_static Frida::Gum nlohmann_json::nlohmann_json)
ds_add_test(offline_relocation xref_pattern COMMAND test_xref_pattern)

add_executable(test_graph_seed
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_graph_seed.cpp)
target_include_directories(test_graph_seed PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_graph_seed PRIVATE cxx_std_23)
target_link_libraries(test_graph_seed PRIVATE function_relocation_static Frida::Gum)
ds_add_test(offline_relocation graph_seed COMMAND test_graph_seed)
# scan_by_short_body needle scan must not wrap when leaf < len (lua_status, 5B).
add_executable(test_short_body_leaf
    function_relocation/test_short_body_leaf.cpp)
target_include_directories(test_short_body_leaf PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR}
    ${FRIDA_GUM_INCLUDE_DIR})
target_compile_features(test_short_body_leaf PRIVATE cxx_std_23)
target_link_libraries(test_short_body_leaf PRIVATE function_relocation_static Frida::Gum ds_test_doctest)
ds_add_test(offline_relocation short_body_leaf COMMAND test_short_body_leaf)
add_executable(test_unique_signature function_relocation/test_unique_signature.cpp)
target_compile_features(test_unique_signature PRIVATE cxx_std_23)
target_link_libraries(test_unique_signature PRIVATE function_relocation_static Frida::Gum nlohmann_json::nlohmann_json)
ds_add_test(offline_relocation unique_signature COMMAND test_unique_signature)
add_executable(test_memory_signature_abi function_relocation/test_memory_signature_abi.cpp)
target_compile_features(test_memory_signature_abi PRIVATE cxx_std_23)
target_link_libraries(test_memory_signature_abi PRIVATE function_relocation Frida::Gum)
ds_add_test(offline_relocation memory_signature_abi COMMAND test_memory_signature_abi)
if (WIN32)
    foreach(_ds_decode_test IN ITEMS test_xref_pattern test_graph_seed test_unique_signature test_memory_signature_abi
            test_short_body_leaf)
        add_custom_command(TARGET ${_ds_decode_test} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                $<TARGET_RUNTIME_DLLS:${_ds_decode_test}> "$<TARGET_FILE_DIR:${_ds_decode_test}>"
            COMMAND_EXPAND_LISTS VERBATIM)
    endforeach()
endif()

# Soft multi-feature scoring + twin fail-closed (plan todo 3).
# Header-only: depends on MatchPolicy.hpp + MicroWindow.hpp + the C++23 stdlib.
add_executable(test_soft_score
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_soft_score.cpp)
target_include_directories(test_soft_score PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_soft_score PRIVATE cxx_std_23)
ds_add_test(offline_relocation soft_score COMMAND test_soft_score)

# Virtual flatten1 + call-edit StillCall|Inlined|Missing + dual-channel agree
# (plan function-relocation-match-v2 todo 4). Header-only.
add_executable(test_virtual_flatten
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_virtual_flatten.cpp)
target_include_directories(test_virtual_flatten PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_virtual_flatten PRIVATE cxx_std_23)
ds_add_test(offline_relocation virtual_flatten COMMAND test_virtual_flatten)

# limit_signature + knowns isolation + fix_func_address_by_signature
# orchestration (plan function-relocation-match-v2 todo 5). Header-only.
add_executable(test_orchestration
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_orchestration.cpp)
target_include_directories(test_orchestration PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_orchestration PRIVATE cxx_std_23)
ds_add_test(offline_relocation orchestration COMMAND test_orchestration)

# SignatureInfo schema freeze (plan function-relocation-match-v2 todo 7).
# Header-only: structured binding fails to compile if a fourth field is added.
add_executable(test_schema_freeze
    ${CMAKE_CURRENT_SOURCE_DIR}/function_relocation/test_schema_freeze.cpp)
target_include_directories(test_schema_freeze PRIVATE
    ${FUNCTION_RELOCATION_INCLUDE_DIR})
target_compile_features(test_schema_freeze PRIVATE cxx_std_23)
ds_add_test(offline_relocation schema_freeze COMMAND test_schema_freeze)

set_tests_properties(
    match_accept_policy
    micro_windows
    soft_score
    virtual_flatten
    orchestration
    schema_freeze
    PROPERTIES LABELS match_v2)

# These tests share FunctionRelocation.log next to their executables.
foreach(_ds_relocation_test IN ITEMS xref_pattern graph_seed unique_signature net_stats_decode short_body_leaf
        pe_function_discovery macho_function_discovery eh_frame_starts elf_plt_symbols)
    if(TEST ${_ds_relocation_test})
        set_property(TEST ${_ds_relocation_test} PROPERTY RESOURCE_LOCK ds_relocation_log)
    endif()
endforeach()
