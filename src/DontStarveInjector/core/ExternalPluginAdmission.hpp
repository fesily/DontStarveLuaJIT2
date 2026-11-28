#pragma once
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API
#include "ExternalPackFs.hpp"
#include "PluginModinfo.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ds::plugin {

// One built-in plugin identity, generated from the packages' own modinfo.lua files
// (tools/plugin_modinfo.cpp reserve -> generated/BuiltinPluginIdentities.inc).
// `dir_stem` is the package directory name under plugins/. The reserved identity
// set is {plugin_id, dir_stem, external_pack_stem(plugin_id)} for each row; an
// external candidate that hits any of them loses both faces.
struct BuiltinPluginIdentity {
    const char *plugin_id;
    const char *dir_stem;
};
DS_INJECTOR_CXX_API const std::vector<BuiltinPluginIdentity> &builtin_plugin_identities();

// Current-platform native module candidates at a pack root (files named
// plugin_*.<dll|so|dylib|macOS so+dylib>). Symlinks and non-regular files are
// ignored. >= 2 candidates is an ambiguous package; any entry in `rejected`
// makes the whole pack invalid (a rejected candidate must not silently turn a
// native pack into a Lua-only one).
enum class ExternalModuleCount { None, One, Ambiguous };
struct ExternalPackModuleScan {
    ExternalModuleCount count = ExternalModuleCount::None;
    std::vector<std::filesystem::path> modules; // canonical, UTF-8 convertible
    std::vector<std::string> rejected;          // filename: reason
};
DS_INJECTOR_CXX_API ExternalPackModuleScan
list_pack_modules_at_root(const std::filesystem::path &root);

// Reviewed manifest for a canonical pack root. A cache hit whose on-disk bytes
// are unchanged reuses the earlier sandbox result; otherwise the bytes are
// parsed once and cached. Never executes the manifest for a read request.
DS_INJECTOR_CXX_API PluginModinfo
review_external_pack_modinfo(const std::filesystem::path &root, std::string *reviewed_bytes = nullptr);
DS_INJECTOR_CXX_API bool external_pack_has_lua_face(const std::filesystem::path &root);

// One review of a pack root under ONE root identity: the manifest bytes, the Lua
// entry probe and (through list_pack_modules_under) the module listing all use the
// same pinned directory object, so a root swapped mid-check cannot mix two packs.
struct ExternalPackReview {
    bool root_ok = false;
    PackRootIdentity root_id{};
    PluginModinfo info;
    std::string modinfo_bytes; // exact bytes this review executed
    bool has_lua_entry = false;
};
DS_INJECTOR_CXX_API ExternalPackReview review_external_pack(const std::filesystem::path &root);

// Module listing pinned to an identity already obtained from review_external_pack().
DS_INJECTOR_CXX_API ExternalPackModuleScan
list_pack_modules_under(const std::filesystem::path &root, const PackRootIdentity &root_id);

// Test seam: drop the process-wide review cache (a fresh startup re-reads roots).
DS_INJECTOR_CXX_API void clear_external_review_cache_for_test();

} // namespace ds::plugin
