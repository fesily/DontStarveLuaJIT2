# --- doctest wiring: one runner per test executable ---
# One test source per executable, TEST_CASEs inside, one doctest runner. Every
# ordinary test target links ds_test_doctest (STATIC, exports doctest::doctest);
# the ELF protocol executable defines its own main and only links doctest::doctest.
# Listed explicitly instead of a loop
# over all targets so a new test target cannot silently skip the runner; targets
# that a platform does not build are guarded with if(TARGET ...).
set(DS_DOCTEST_RUNNER_TARGETS
    test_buffer_name_pool
    test_fast_assert_cross_dso
    test_fast_hook
    test_alloc_shim
    test_alloc_shim_install
    test_plugin_host_graph
    test_config_schema
    test_sun_model
    test_shadow_matrix
    test_config_source_whitelist
    test_packaged_module
    test_config_resolve
    test_save_parse
    test_config_view_build
    test_dynamic_plugin_loader
    test_plugin_path
    test_signature_mod_root
    test_signature_json_format
    test_injector_bootstrap
    test_crash_sentinel
    test_lua_event_bus
    test_signature_provider_registration
    test_plugin_services
    test_external_plugin_modinfo
    test_external_pack_lua_io
    test_external_plugin_discovery
    test_enabled_dst_mods
    test_external_discover_gate
    test_net_stats_decode
    test_game_info_arguments
    test_pe_function_discovery
    test_macho_function_discovery
    test_eh_frame_starts
    test_match_accept_policy
    test_micro_windows
    test_xref_pattern
    test_graph_seed
    test_unique_signature
    test_memory_signature_abi
    test_soft_score
    test_virtual_flatten
    test_orchestration
    test_schema_freeze
)
foreach(_ds_doctest_target IN LISTS DS_DOCTEST_RUNNER_TARGETS)
    if (TARGET ${_ds_doctest_target})
        target_link_libraries(${_ds_doctest_target} PRIVATE ds_test_doctest)
    endif()
endforeach()

set(DS_DOCTEST_PROTOCOL_TARGETS
    test_elf_plt_symbols
)
foreach(_ds_doctest_target IN LISTS DS_DOCTEST_PROTOCOL_TARGETS)
    if (TARGET ${_ds_doctest_target})
        target_link_libraries(${_ds_doctest_target} PRIVATE doctest::doctest)
    endif()
endforeach()
