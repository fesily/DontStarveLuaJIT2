# Signature checks share the rotating log next to the tool.
foreach(_ds_signature_test IN ITEMS signatures_up_to_date windows_signatures
        windows_signatures_cache linux_signatures_client linux_signatures_server
        linux_signatures_cache_client linux_signatures_cache_server)
    if(TEST ${_ds_signature_test})
        set_property(TEST ${_ds_signature_test} PROPERTY RESOURCE_LOCK ds_signature_tool_log)
    endif()
endforeach()

# The freshness setup must finish before anything launches the game (which would
# otherwise rewrite Mod/signatures_*.json mid-run) or snapshots those files.
if(TEST signatures_up_to_date)
    foreach(_ds_sig_consumer IN ITEMS
            plugin_dedicated_sim_pause
            plugin_client_inject_smoke
            plugin_client_host_smoke
            game_mod_throw_abort
            game_puc_string_dump
            game_lua_executor_luajit
            game_lua_executor_puc51
            game_performance_worldgen
            game_performance_startup
            starvejit_jit_check
            starvejit_smoke_direct
            starvejit_zone_off
            windows_signatures
            windows_signatures_cache)
        if(TEST ${_ds_sig_consumer})
            set_property(TEST ${_ds_sig_consumer} APPEND PROPERTY FIXTURES_REQUIRED signature_db)
        endif()
    endforeach()
endif()
