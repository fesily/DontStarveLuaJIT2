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

// One admitted external plugin, shared by both faces.
struct ExternalPackView {
    std::string modname;
    std::string root;  // UTF-8 canonical
    std::string plugin_id;
    std::string stem;
    bool has_lua_face = false;
    bool native_admitted = false;
    std::string native_module; // UTF-8 canonical, empty when none
};

// Startup native admission (process lifetime). Recorded only after a module's
// registration transaction published successfully.
struct ExternalStartupAdmission {
    std::string modname;
    std::string root;
    std::string plugin_id;
    std::string stem;
    std::string module_path;
};
DS_INJECTOR_CXX_API void set_external_admission_role(bool is_client);
DS_INJECTOR_CXX_API bool external_admission_role_is_client();
DS_INJECTOR_CXX_API std::vector<ExternalStartupAdmission> external_startup_admissions();
DS_INJECTOR_CXX_API void record_external_startup_admission(ExternalStartupAdmission record);

// Reviewed manifest for a canonical pack root. A cache hit whose on-disk bytes
// are unchanged reuses the earlier sandbox result; otherwise the bytes are
// parsed once and cached. Never executes the manifest for a read request.
DS_INJECTOR_CXX_API PluginModinfo
review_external_pack_modinfo(const std::filesystem::path &root, std::string *reviewed_bytes = nullptr);
DS_INJECTOR_CXX_API bool external_pack_has_lua_face(const std::filesystem::path &root);

// Per-lua_State admission table. The token is stored in that state's Lua
// registry by plugin_core_vm, so a destroyed state can never leak its
// permissions into a new state allocated at the same address (the C side never
// dereferences a lua_State). `modnames` is the game's actual selection for this
// state; rebinding replaces that state's permissions.
using ExternalPackStateToken = std::uint64_t;
DS_INJECTOR_CXX_API ExternalPackStateToken allocate_external_pack_state_token();

struct ExternalBindReport {
    size_t bound_mods = 0;
    size_t plugins_lua_only = 0;
    size_t plugins_native = 0;
    std::vector<std::string> skipped; // "modname: reason"
};
DS_INJECTOR_CXX_API ExternalBindReport
bind_external_pack_state(ExternalPackStateToken token, const std::vector<std::string> &modnames);
DS_INJECTOR_CXX_API bool external_pack_state_clear(ExternalPackStateToken token);
// `reason` on failure: "no_state" (this token was never bound) or "not_admitted"
// (the mod is outside this state's round).
DS_INJECTOR_CXX_API bool external_pack_state_lookup(ExternalPackStateToken token,
                                                    std::string_view modname,
                                                    ExternalPackView *out,
                                                    std::string *reason = nullptr);
DS_INJECTOR_CXX_API PackFileRead external_pack_state_read(ExternalPackStateToken token,
                                                          std::string_view modname,
                                                          std::string_view relpath);

// Tests only: drop every process-wide admission/cache entry.
DS_INJECTOR_CXX_API void clear_external_admission_state_for_test();

} // namespace ds::plugin
