#pragma once

#include "backend_api.h"

#include <filesystem>
#include <string>

namespace physics_jolt_plugin {

/* Load a dj_backend shared object/DLL. On failure any provisional handle is
 * closed and null is returned. On success the caller owns *handle_out.
 * The std::filesystem::path overload is preferred: on Windows it keeps the
 * wide native path for LoadLibraryW without ANSI narrowing. The char* overload
 * interprets its argument as UTF-8 text. */
bool LoadBackendFile(const std::filesystem::path& path, const DJApi** api_out,
                     void** handle_out, std::string& error);
bool LoadBackendFile(const char* utf8_path, const DJApi** api_out, void** handle_out,
                     std::string& error);

} // namespace physics_jolt_plugin
