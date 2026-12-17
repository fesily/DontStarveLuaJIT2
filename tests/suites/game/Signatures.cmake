if (TARGET verify_linux_signatures)
    if (CMAKE_SIZEOF_VOID_P EQUAL 4)
        set(_ds_bin_dir "bin")
        set(_ds_client_binary_name "dontstarve_steam")
        set(_ds_server_binary_name "dontstarve_dedicated_server_nullrenderer")
    else()
        set(_ds_bin_dir "bin64")
        set(_ds_client_binary_name "dontstarve_steam_x64")
        set(_ds_server_binary_name "dontstarve_dedicated_server_nullrenderer_x64")
    endif()
    foreach(_ds_variant IN ITEMS client server)
        if (_ds_variant STREQUAL "client")
            set(_ds_game_binary "${GAME_DIR}/${_ds_bin_dir}/${_ds_client_binary_name}")
        else()
            set(_ds_game_binary "${GAME_DIR}/${_ds_bin_dir}/${_ds_server_binary_name}")
        endif()
        # Mod/install_linux.sh replaces the shipped name with an LD_PRELOAD wrapper
        # script and keeps the ELF as <name>_1 (same convention as
        # tests/harness/game_dir.py); the tool scans ELF images and refuses a script.
        if (EXISTS "${_ds_game_binary}_1")
            file(READ "${_ds_game_binary}" _ds_game_magic HEX LIMIT 4)
            if (NOT _ds_game_magic STREQUAL "7f454c46")
                set(_ds_game_binary "${_ds_game_binary}_1")
            endif()
        endif()
        if (EXISTS "${_ds_game_binary}" AND EXISTS "${LUA_LIBRARIES_PATH}")
            ds_add_test(game_signatures linux_signatures_${_ds_variant}
                COMMAND verify_linux_signatures "${LUA_LIBRARIES_PATH}" "${_ds_game_binary}")
            set_tests_properties(linux_signatures_${_ds_variant} PROPERTIES LABELS linux_game_signatures TIMEOUT 120)
            ds_add_test(game_signatures linux_signatures_cache_${_ds_variant}
                COMMAND verify_linux_signatures "${LUA_LIBRARIES_PATH}" "${_ds_game_binary}" --check-cache)
            set_tests_properties(linux_signatures_cache_${_ds_variant} PROPERTIES LABELS linux_game_signatures TIMEOUT 240)
        endif()
    endforeach()
endif()



# Windows counterpart of linux_signatures_*: drive the shipped signature_updater
# tool over the installed game binaries -- `create` rebuilds every entry from
# scratch, `update` re-resolves the stored DB (incremental path). DBs land in a
# scratch dir (SIGNATURE_TOOL_OUTPUT_DIR); Mod/signatures_*.json stay untouched.
if (WIN32 AND TARGET signature_updater)
    set(_ds_win_client "${GAME_DIR}/bin64/dontstarve_steam_x64.exe")
    set(_ds_win_server "${GAME_DIR}/bin64/dontstarve_dedicated_server_nullrenderer_x64.exe")
    if (EXISTS "${_ds_win_client}" AND EXISTS "${_ds_win_server}"
            AND EXISTS "${LUA_LIBRARIES_PATH}" AND EXISTS "${GAME_DIR}/version.txt")
        ds_add_test(game_signatures windows_signatures
            COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/signatures/run.py
                $<TARGET_FILE:signature_updater>)
        set_tests_properties(windows_signatures PROPERTIES
            LABELS windows_game_signatures TIMEOUT 1800)
        ds_add_test(game_signatures windows_signatures_cache
            COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/signatures/run.py
                $<TARGET_FILE:signature_updater> --check-cache)
        set_tests_properties(windows_signatures_cache PROPERTIES
            LABELS windows_game_signatures TIMEOUT 1800)
        # Staleness witness: the runtime and signature_updater share the writer, the
        # DB is tracked by git, and an unchanged document is not rewritten. So running
        # the update here and finding a tracked file modified means the committed copy
        # is stale - fail, and let the game tests wait for this setup (FIXTURES_REQUIRED
        # below) instead of each run rewriting Mod/ underneath the gates.
        ds_add_test(game_signatures signatures_up_to_date
            COMMAND ${PYTHON_EXECUTABLE_NAME} ${CMAKE_CURRENT_SOURCE_DIR}/signatures/run.py
                $<TARGET_FILE:signature_updater> --require-fresh)
        set_tests_properties(signatures_up_to_date PROPERTIES
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
            LABELS windows_game_signatures
            FIXTURES_SETUP signature_db
            TIMEOUT 1800)
    endif()
endif()
