#pragma once

#include "PluginHost.hpp"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace ds::plugin {

// Maps plugin modules on demand and invokes each module's init once.
// Successful module handles are retained for process lifetime (never FreeLibrary).
//
// The package plan belongs to PluginHost; this class only turns "activate this
// package's native face now" into a mapping + registration transaction. A module is
// therefore mapped exactly when the host reaches the package's first native phase,
// never during a directory sweep.
class DynamicPluginLoader {
public:
    DynamicPluginLoader() = default;
    // Successful handles intentionally not closed (plugins may hold live vtables).
    ~DynamicPluginLoader();

    DynamicPluginLoader(const DynamicPluginLoader &) = delete;
    DynamicPluginLoader &operator=(const DynamicPluginLoader &) = delete;

    // One-time startup preparation before any package activates: manager/manual drops
    // from update_pending/, stale packaged-module pruning, deps/ materialization and
    // the private DLL search roots. Idempotent.
    void prepare_startup();

    // Maps one package's module and runs its registration window. `manifest` is the
    // native projection the caller read from that package's modinfo.lua — the module
    // itself carries no identity. On success `published_handle` (when non-null)
    // receives the mapped handle, which stays valid for the process lifetime.
    // On failure returns false and sets skip_reason when non-null.
    bool load_module_path(PluginHost &host, const std::filesystem::path &path,
                          std::string_view stem, PluginManifest manifest, bool external,
                          std::string *skip_reason = nullptr,
                          void **published_handle = nullptr);

    static std::vector<std::filesystem::path> default_search_dirs();

private:
    // Plugin stems this loader already handled (loaded or refused). An external
    // enabled pack can carry a stem the built-in root already handled; initializing
    // a second copy re-registers its services and crashes the host, so the first
    // copy wins per stem.
    std::vector<std::string> handled_stems_;
    std::vector<void *> handles_; // HMODULE / void *
};

} // namespace ds::plugin
