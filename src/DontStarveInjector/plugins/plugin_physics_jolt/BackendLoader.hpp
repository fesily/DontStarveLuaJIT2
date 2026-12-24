#pragma once

#include "backend_api.h"

#include <string>

namespace physics_jolt_plugin {

/* dlopen a dj_backend shared object. On failure the provisional handle is
 * closed and null is returned. On success the caller owns *handle_out. */
bool LoadBackendFile(const char* path, const DJApi** api_out, void** handle_out,
                     std::string& error);

} // namespace physics_jolt_plugin
