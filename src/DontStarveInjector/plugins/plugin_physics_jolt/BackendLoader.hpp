#pragma once

#include "backend_api.h"

#include <filesystem>
#include <string>

namespace physics_jolt_plugin {

/* Load a dj_backend shared object/DLL. On failure any provisional handle is
 * closed and null is returned. On success the caller owns *handle_out and must
 * release it with UnloadBackendHandle (which also unloads the co-located Jolt
 * dependency loaded on POSIX).
 * The std::filesystem::path overload is preferred: on Windows it keeps the
 * wide native path for LoadLibraryW without ANSI narrowing. The char* overload
 * interprets its argument as UTF-8 text. */
bool LoadBackendFile(const std::filesystem::path& path, const DJApi** api_out,
                     void** handle_out, std::string& error);
bool LoadBackendFile(const char* utf8_path, const DJApi** api_out, void** handle_out,
                     std::string& error);

/* Release a handle returned by LoadBackendFile / LoadBackendBesidePluginModule:
 * unloads the backend, then the co-located Jolt dependency (POSIX), and frees
 * the handle. Safe on null. */
void UnloadBackendHandle(void* handle);

/* Load the private Jolt backend co-located beside the plugin module
 * (plugins/plugin_physics_jolt/). Never searches deps/ or PATH. On Windows,
 * dj_backend.dll and (when present) Jolt.dll are materialized from their
 * ".pkg" twins with symlink/reparse-point rejection before LoadLibrary. On
 * POSIX both modules are opened relative to the pinned plugin directory with
 * O_NOFOLLOW and loaded through their /proc/self/fd descriptors on Linux. */
bool LoadBackendBesidePluginModule(const std::filesystem::path& plugin_module_path,
                                   const DJApi** api_out, void** handle_out,
                                   std::string& error);

} // namespace physics_jolt_plugin
