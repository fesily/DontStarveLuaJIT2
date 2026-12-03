if (WIN32)
    add_library(lua51_sync_strfmt_pushfstring_module MODULE
        lua51_sync/strfmt_pushfstring_module.c)
    add_custom_target(lua51_sync_artifacts
        DEPENDS lua ${LUAJIT_EXECUTABLE_TARGET} lua51_sync_strfmt_pushfstring_module)
    set_target_properties(lua51_sync_strfmt_pushfstring_module PROPERTIES
        PREFIX ""
        OUTPUT_NAME "strfmt_pushfstring_module")
    foreach (cfg Debug Release RelWithDebInfo MinSizeRel)
        string(TOUPPER "${cfg}" cfg_upper)
        set_target_properties(lua51_sync_strfmt_pushfstring_module PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY_${cfg_upper} "${CMAKE_CURRENT_BINARY_DIR}/lua51_sync/${cfg}"
            LIBRARY_OUTPUT_DIRECTORY_${cfg_upper} "${CMAKE_CURRENT_BINARY_DIR}/lua51_sync/${cfg}")
    endforeach ()

    ds_add_test(offline_vm lua51_sync
        COMMAND ${CMAKE_COMMAND} -E env
            LUA51_SYNC_BUILD_DIR=${CMAKE_BINARY_DIR}
            LUA51_SYNC_CONFIG=$<CONFIG>
            ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/lua51_sync/run.py
    )
    set_tests_properties(lua51_sync PROPERTIES
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endif ()

ds_add_test(offline_vm fork_save_lua
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        FORK_SAVE_CONFIG=$<CONFIG>
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/fork_save/run.py
)
set_tests_properties(fork_save_lua PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

# --- PUC 5.1 string.dump proof host ---
# Dual-VM by construction: the host links the production dump service and the
# PUC reference oracle, then loads the LuaJIT library under test at runtime with
# dlopen(RTLD_LOCAL)/LoadLibraryW and resolves every lua_* entry point from that
# handle. It must never link LuaJIT, so the same binary can drive the default,
# arena-GC, no-JIT and macro-off VMs (see the make-tree matrix in the plan).
add_executable(test_puc_dump_host
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/puc_dump_host.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin/puc_dump_reference.cpp
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/game/PrivateLuaRegistry.cpp)
target_include_directories(test_puc_dump_host PRIVATE
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector
    ${CMAKE_CURRENT_SOURCE_DIR}/plugin
    ${PROJECT_SOURCE_DIR}/3rd/lua51original/src
    ${CMAKE_BINARY_DIR}/3rd/lua51original
    ${PROJECT_SOURCE_DIR}/3rd/luajit/src
    ${DONTSTARVEINJECTOR_ROOT}
    ${FRIDA_GUM_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/plugins/plugin_core_vm/signature_load
    ${CMAKE_SOURCE_DIR}/src/DontStarveInjector/util
    ${CMAKE_SOURCE_DIR}/src/FunctionRelocation
    ${LUAJIT_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/3rd)
target_compile_features(test_puc_dump_host PRIVATE cxx_std_23)
set_target_properties(test_puc_dump_host PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>")
# PrivateLuaRegistry.cpp includes lua.hpp, which pulls the generated
# variants/default/luajit.h; that header is a custom-command output of the VM
# target, so the include dir alone does not order the compile after it.
if (TARGET luajit-5.1)
    add_dependencies(test_puc_dump_host luajit-5.1)
endif()
if (TARGET ds_puc51_dump)
    target_link_libraries(test_puc_dump_host PRIVATE ds_puc51_dump)
    add_dependencies(test_puc_dump_host ds_puc51_dump)
else()
    message(FATAL_ERROR "ds_puc51_dump required for test_puc_dump_host")
endif()
if (TARGET liblua_static)
    target_link_libraries(test_puc_dump_host PRIVATE liblua_static)
    add_dependencies(test_puc_dump_host liblua_static)
else()
    message(FATAL_ERROR "liblua_static required for test_puc_dump_host")
endif()
target_link_libraries(test_puc_dump_host PRIVATE spdlog::spdlog fast_assert fast_assert_owner Frida::Gum)
if (NOT WIN32)
    target_link_libraries(test_puc_dump_host PRIVATE ${CMAKE_DL_LIBS})
endif()

# Absolute host path for ad-hoc build matrices that live outside this build tree.
file(GENERATE
    OUTPUT "${CMAKE_BINARY_DIR}/tests/$<CONFIG>/puc_dump_host_artifact.txt"
    CONTENT "$<TARGET_FILE:test_puc_dump_host>")

if (NOT DS_PUC_ONLY)
# The two shipped VMs; the arena-GC build exercises the GCMARK traversal path.
set(DS_PUC_DUMP_VM_DEFAULT $<TARGET_FILE:luajit-5.1>)
set(DS_PUC_DUMP_VM_ARENAGC $<TARGET_FILE:luajit-5.1-arenagc>)

ds_add_test(offline_vm puc_string_dump_default
    COMMAND test_puc_dump_host --vm ${DS_PUC_DUMP_VM_DEFAULT} --self-test)
set_tests_properties(puc_string_dump_default PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS "plugin;puc_dump")

ds_add_test(offline_vm puc_string_dump_arenagc
    COMMAND test_puc_dump_host --vm ${DS_PUC_DUMP_VM_ARENAGC} --self-test)
set_tests_properties(puc_string_dump_arenagc PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS "plugin;puc_dump")

# One build target that produces everything the two tests and the Lua spec need.
add_custom_target(puc_string_dump_artifacts
    DEPENDS test_puc_dump_host luajit-5.1 luajit-5.1-arenagc lua luac)
endif ()

# Mod/scripts/luajit_surface.lua: the granted env's GLOBAL proxy under DST's
# scripts/strict.lua (main-chunk declarations, function refusals, __declared bookkeeping).
ds_add_test(offline_vm lua_surface
    COMMAND ${CMAKE_COMMAND} -E env
        REPO_ROOT=${CMAKE_SOURCE_DIR}
        ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/plugin/run_lua_host.py
        ${CMAKE_CURRENT_SOURCE_DIR}/lua_surface/luajit_surface_spec.lua
)
set_tests_properties(lua_surface PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})

if (NOT DS_PUC_ONLY)
# --- LuaJIT traceback engine-parity ---
# The shipped DS VM must print what the engine-embedded Lua 5.1 db_errorfb
# prints: unnamed metamethod frames (LJ_DS_DEBUG_FUNCNAME_PATCH) and one
# "        =(tail call) ?" line per elided tail call instead of the upstream
# "(...tail calls...)" marker (LJ_DS_TRACEBACK_PATCH). Both cases fail when the
# corresponding switch in 3rd/luajit/src/lj_arch.h is turned off.
foreach(_ds_vm_parity_case metamethod_name tailcall_lines)
    ds_add_test(offline_vm luajit_parity_${_ds_vm_parity_case}
        COMMAND ${LUAJIT_HOST_EXECUTABLE_TARGET}
            -joff
            ${CMAKE_CURRENT_SOURCE_DIR}/lua_vm_parity/${_ds_vm_parity_case}.lua)
    set_tests_properties(luajit_parity_${_ds_vm_parity_case} PROPERTIES
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        LABELS luajit_parity)
endforeach()

# Main-chunk top-level tail calls: the chunk is called from C, so its frame
# carries a C-caller marker; an in-place tail call must still leave one 5.1
# "tail" level per elided frame.  The repro ships in tests/lua_vm_parity/
# (fork-side copy in 3rd/luajit/test/compat51/); details in
# 3rd/luajit/doc/tailcall-level-parity.md.  Fails when LUA_COMPAT_TAILCALL_COUNT
# is switched off.
ds_add_test(offline_vm luajit_parity_mainchunk_tailcall
    COMMAND ${LUAJIT_HOST_EXECUTABLE_TARGET}
        -joff
        ${CMAKE_CURRENT_SOURCE_DIR}/lua_vm_parity/mainchunk_tailcall.lua)
set_tests_properties(luajit_parity_mainchunk_tailcall PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS luajit_parity)

# Engine-parity repro for a tail call to a C function (DST's RunInEnvironment
# does `return xpcall(...)`): LUA_COMPAT_TAILCALL_CFRAME keeps the caller frame
# and names the C frame, so the report matches the engine's. The script prints
# the report and pins the shape; see mac-lua51-parity-audit 5.2.
ds_add_test(offline_vm luajit_parity_xpcall_tailcall
    COMMAND ${LUAJIT_HOST_EXECUTABLE_TARGET}
        -joff
        ${CMAKE_CURRENT_SOURCE_DIR}/lua_vm_parity/xpcall_tailcall.lua)
set_tests_properties(luajit_parity_xpcall_tailcall PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS luajit_parity)

# C-callee tail calls: result forwarding (0..N values), surviving caller frames
# and Lua tail calls still eliding in interpreted functions. JIT-on checks
# validate result forwarding without requiring compiled tail-frame parity.
ds_add_test(offline_vm luajit_parity_c_tailcall_values
    COMMAND ${LUAJIT_HOST_EXECUTABLE_TARGET}
        -joff
        ${CMAKE_CURRENT_SOURCE_DIR}/lua_vm_parity/c_tailcall_values.lua)
set_tests_properties(luajit_parity_c_tailcall_values PROPERTIES
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    LABELS luajit_parity)


# --- LuaJIT variant registry characterization test ---
# Asserts that the generated variant contract file describes the registered
# LuaJIT variants and their target/output/executable names. The contract file
# is generated at configure time by luajit_generate_variant_contract().
ds_add_test(offline_vm luajit_variant_registry
    COMMAND ${CMAKE_COMMAND}
        -DLUAJIT_VARIANT_CONTRACT_FILE=${CMAKE_BINARY_DIR}/luajit_variant_contract.txt
        -P ${CMAKE_CURRENT_SOURCE_DIR}/luajit_variant_registry_test.cmake
)

ds_add_test(offline_vm luajit_gengc_output_name
    COMMAND ${CMAKE_COMMAND}
        -DLUAJIT_GENGC_TARGET_FILE_NAME_FILE=${CMAKE_BINARY_DIR}/$<CONFIG>/luajit_gengc_target_file_name.txt
        -P ${CMAKE_CURRENT_SOURCE_DIR}/luajit_gengc_output_name_test.cmake
)
endif ()
