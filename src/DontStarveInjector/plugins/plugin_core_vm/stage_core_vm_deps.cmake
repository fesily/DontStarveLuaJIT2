# Stage pure Lua VM shared libraries into Injector/deps (build-tree analog of Mod/deps).
# Artifacts: lua51DS / lua51DS_gengc / lua51Original (+ training lua51 PE).
# These are pure VMs only — no DS business logic, no ds_plugin_module_init, not plugin_*.
# Signatures: only verified present at Mod/ root (not staged into deps).
# Required -D vars: DS_OUT, DS_CFG, DS_SOURCE_DIR, DS_BINARY_DIR
# (Do NOT use CMAKE_SOURCE_DIR in -P scripts — CMake overwrites it with CWD.)
if(NOT DEFINED DS_OUT)
  message(FATAL_ERROR "stage_core_vm_deps.cmake: DS_OUT required")
endif()
if(NOT DEFINED DS_SOURCE_DIR OR DS_SOURCE_DIR STREQUAL "")
  message(FATAL_ERROR "stage_core_vm_deps.cmake: DS_SOURCE_DIR required")
endif()
if(NOT DEFINED DS_BINARY_DIR OR DS_BINARY_DIR STREQUAL "")
  message(FATAL_ERROR "stage_core_vm_deps.cmake: DS_BINARY_DIR required")
endif()
file(MAKE_DIRECTORY "${DS_OUT}")

# The runtime loader searches Injector/deps in the build tree. Stage the same
# stock/training library that the signature tool uses on every platform.
if(DEFINED DS_TRAINING_LIBRARY AND EXISTS "${DS_TRAINING_LIBRARY}")
  file(COPY "${DS_TRAINING_LIBRARY}" DESTINATION "${DS_OUT}")
endif()

# Prefer the active build config only. Falling through Debug after RelWithDebInfo
# previously staged Debug-CRT lua51DS.dll into a Rel package (LoadLibrary 0x7E).
if(NOT DEFINED DS_CFG OR DS_CFG STREQUAL "")
  set(DS_CFG RelWithDebInfo)
endif()

# Signatures: optional at Mod/ root only (all platforms). No bin64/<plat>/, no deps/.
# Runtime SignatureJson reads <mod>/signatures_*.json; missing → SignatureUpdater
# regenerates on first load. CI may pre-generate later via signature_updater.
foreach(_sig IN ITEMS signatures_client.json signatures_server.json)
  set(_src "${DS_SOURCE_DIR}/Mod/${_sig}")
  if(NOT EXISTS "${_src}")
    message(STATUS
      "stage_core_vm_deps: ${_sig} not found at ${_src} "
      "(optional; SignatureUpdater regenerates at runtime)")
  endif()
endforeach()

# Map multi-config → src/lua51 batch folder (debug|release).
# Training PE only — not the game LuaJIT VM. Prefer matching config, then the
# other batch, then already-staged Mod/deps (so Debug builds work after a
# release-only build_lua51).
set(_ds_lua51_cfg "release")
if(DS_CFG MATCHES "^[Dd][Ee][Bb][Uu][Gg]$")
  set(_ds_lua51_cfg "debug")
endif()

set(_ds_lua51_src "")
foreach(_cand IN ITEMS
    "${DS_SOURCE_DIR}/src/lua51/${_ds_lua51_cfg}/lua51.dll"
    "${DS_SOURCE_DIR}/src/lua51/release/lua51.dll"
    "${DS_SOURCE_DIR}/src/lua51/debug/lua51.dll"
    "${DS_SOURCE_DIR}/Mod/deps/lua51.dll")
  if(EXISTS "${_cand}")
    set(_ds_lua51_src "${_cand}")
    break()
  endif()
endforeach()
if(_ds_lua51_src)
  if(NOT _ds_lua51_src STREQUAL "${DS_SOURCE_DIR}/src/lua51/${_ds_lua51_cfg}/lua51.dll")
    message(STATUS
      "stage_core_vm_deps: using fallback lua51.dll '${_ds_lua51_src}' "
      "(wanted src/lua51/${_ds_lua51_cfg}/lua51.dll)")
  endif()
  file(COPY "${_ds_lua51_src}" DESTINATION "${DS_OUT}")
else()
  message(FATAL_ERROR
    "stage_core_vm_deps: lua51.dll not found under src/lua51/{debug,release} "
    "or Mod/deps. Build it first (target build_lua51 / src/lua51/build_lua51.bat).")
endif()

# LuaJIT / original VMs — active config build outputs only (no package fallbacks).
foreach(_name IN ITEMS lua51DS.dll lua51DS_gengc.dll lua51Original.dll
                       liblua51DS.so liblua51DS_gengc.so liblua51Original.so
                       liblua51DS.dylib liblua51DS_gengc.dylib liblua51Original.dylib)
  if(DS_PUC_ONLY AND _name MATCHES "lua51DS")
    continue()
  endif()
  set(_picked "")
  foreach(_root IN ITEMS
      "${DS_BINARY_DIR}/3rd/luajit/${DS_CFG}"
      "${DS_BINARY_DIR}/3rd/lua51original/${DS_CFG}")
    if(EXISTS "${_root}/${_name}")
      set(_picked "${_root}/${_name}")
      break()
    endif()
  endforeach()
  # Non-Debug may fall back to RelWithDebInfo/Release build trees only (never Debug CRT).
  if(NOT _picked AND NOT DS_CFG MATCHES "^[Dd][Ee][Bb][Uu][Gg]$")
    foreach(_root IN ITEMS
        "${DS_BINARY_DIR}/3rd/luajit/RelWithDebInfo"
        "${DS_BINARY_DIR}/3rd/luajit/Release"
        "${DS_BINARY_DIR}/3rd/lua51original/RelWithDebInfo"
        "${DS_BINARY_DIR}/3rd/lua51original/Release")
      if(EXISTS "${_root}/${_name}")
        set(_picked "${_root}/${_name}")
        break()
      endif()
    endforeach()
  endif()
  if(NOT _picked AND DS_CFG MATCHES "^[Dd][Ee][Bb][Uu][Gg]$")
    foreach(_root IN ITEMS
        "${DS_BINARY_DIR}/3rd/luajit/Debug"
        "${DS_BINARY_DIR}/3rd/lua51original/Debug")
      if(EXISTS "${_root}/${_name}")
        set(_picked "${_root}/${_name}")
        break()
      endif()
    endforeach()
  endif()
  if(_picked)
    file(COPY "${_picked}" DESTINATION "${DS_OUT}")
  endif()
endforeach()
