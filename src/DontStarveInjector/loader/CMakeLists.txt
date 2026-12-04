# Thin Windows inject shell only. Must NOT dynamically link third-party
# runtimes (spdlog/fmt/json/luajit/…). Real work lives in Injector.dll
# loaded via injector_bootstrap.

set(Winmm_SOURCES
        winmm.cpp
        winmm_main.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/inlinehook.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/module.cpp
        ${DONTSTARVEINJECTOR_UTIL_DIR}/platform.cpp
)

add_library(Winmm SHARED ${Winmm_SOURCES})

target_include_directories(Winmm PRIVATE
    ${DONTSTARVEINJECTOR_UTIL_DIR}
    ${DONTSTARVEINJECTOR_ROOT}
)

target_link_libraries(Winmm PRIVATE injector_bootstrap)
# module.cpp / platform.cpp are compiled into this shell — not imported from Injector.
target_compile_definitions(Winmm PRIVATE NO_FRIDA_GUM=1 DS_PLUGIN_HOST_STATIC)

# Shell must stay CRT-only + system libs. No vcpkg shared runtimes.
install(TARGETS Winmm RUNTIME DESTINATION "${DS_INSTALL_SHELL_DIR}" COMPONENT injector_shell)

# ---------------------------------------------------------------------------
# App-local VC++ runtime beside the shell
# ---------------------------------------------------------------------------
# Winmm hard-imports MSVCP140 / VCRUNTIME140 / VCRUNTIME140_1 and the game
# loads it at process init (dontstarve_steam_x64.exe statically imports
# WINMM.dll), so resolving those from System32 makes a half-updated
# machine-wide redistributable a hard "the game does not start" — no code of
# ours runs and no boot log is written.
#
# Ship one complete CRT set from the redist of the toolset that built us:
#   * the loader searches the exe directory (game bin64) first for Winmm;
#   * Injector.dll / plugins use LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, whose
#     application-directory entry is that same bin64, so they resolve the same
#     copy as long as Mod/, Mod/deps/ and plugin dirs stay CRT-free
#     (DLL_LOAD_DIR / USER_DIRS are searched first — install.bat deletes any
#     stray copy there).
# The set is the redist's Microsoft.VC*.CRT folder verbatim: one version by
# construction, and future imports (e.g. msvcp140_atomic_wait) come along.
if (WIN32 AND MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(_ds_crt_dir "")

    # Authoritative source: the toolset that compiled the shell.
    # <VC>/Tools/MSVC/<ver>/bin/Hostx64/x64/cl.exe -> <VC>, <ver>
    get_filename_component(_ds_p4 "${CMAKE_CXX_COMPILER}" DIRECTORY)  # x64
    get_filename_component(_ds_p3 "${_ds_p4}" DIRECTORY)              # Hostx64
    get_filename_component(_ds_p2 "${_ds_p3}" DIRECTORY)              # bin
    get_filename_component(_ds_p1 "${_ds_p2}" DIRECTORY)              # <ver>
    get_filename_component(_ds_msvc "${_ds_p1}" DIRECTORY)            # MSVC
    get_filename_component(_ds_tools "${_ds_msvc}" DIRECTORY)         # Tools
    get_filename_component(_ds_vc "${_ds_tools}" DIRECTORY)           # VC
    get_filename_component(_ds_toolset "${_ds_p1}" NAME)

    file(GLOB _ds_crt_dirs "${_ds_vc}/Redist/MSVC/${_ds_toolset}/x64/Microsoft.VC*.CRT")
    if (NOT _ds_crt_dirs)
        # Redist dir names can differ from the toolset dir; take the newest.
        file(GLOB _ds_redist_dirs LIST_DIRECTORIES true "${_ds_vc}/Redist/MSVC/*")
        if (_ds_redist_dirs)
            list(SORT _ds_redist_dirs)
            list(REVERSE _ds_redist_dirs)
        endif()
        foreach(_ds_redist IN LISTS _ds_redist_dirs)
            file(GLOB _ds_crt_dirs "${_ds_redist}/x64/Microsoft.VC*.CRT")
            if (_ds_crt_dirs)
                break()
            endif()
        endforeach()
    endif()
    if (_ds_crt_dirs)
        list(GET _ds_crt_dirs 0 _ds_crt_dir)
    endif()

    # Fallback: a dev prompt exports VCToolsRedistDir for the active toolchain.
    if (NOT _ds_crt_dir AND DEFINED ENV{VCToolsRedistDir})
        file(TO_CMAKE_PATH "$ENV{VCToolsRedistDir}" _ds_vc_redist)
        file(GLOB _ds_vc_crt_dirs "${_ds_vc_redist}/x64/Microsoft.VC*.CRT")
        if (_ds_vc_crt_dirs)
            list(GET _ds_vc_crt_dirs 0 _ds_crt_dir)
        endif()
    endif()

    if (NOT _ds_crt_dir)
        message(FATAL_ERROR
            "Winmm app-local CRT: cannot locate the MSVC redistributable CRT directory "
            "next to '${CMAKE_CXX_COMPILER}' (looked in <VC>/Redist/MSVC/*/x64/Microsoft.VC*.CRT). "
            "The shell must not depend on the machine-wide redistributable.")
    endif()

    file(GLOB _ds_crt_dlls "${_ds_crt_dir}/*.dll")
    message(STATUS "Winmm app-local CRT: ${_ds_crt_dir}")
    install(FILES ${_ds_crt_dlls} DESTINATION "${DS_INSTALL_SHELL_DIR}" COMPONENT injector_shell)
endif()
