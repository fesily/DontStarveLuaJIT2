#include "DynamicPluginLoader.hpp"
#include "PackagedModule.hpp"
#include "PluginModuleAbi.hpp"
#include "PluginPath.hpp"
#include "PluginPendingUpdates.hpp"
#include "ExternalPluginDiscovery.hpp"
#include "PluginPath.hpp"
#include "util/PathText.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>


#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#else
#  include <dlfcn.h>
#  include <limits.h>
#  include <unistd.h>
#endif

namespace ds::plugin {
namespace {

using AbiVersionFn = const char *(*)();
using ModuleInitFn = bool (*)(PluginHost *);

// Counters and helpers that only need the stem live here so every entry point
// (directory scan, external discovery) applies the same "one copy per stem" rule.
bool mark_stem_handled(std::vector<std::string> &handled, const std::string &stem) {
    for (const auto &done : handled) {
        if (done == stem) {
            return false;
        }
    }
    handled.push_back(stem);
    return true;
}

std::string stem_from_module_path(const std::filesystem::path &module_path) {
    const auto parent = module_path.parent_path().filename();
    if (!parent.empty()) {
        return util::path_to_utf8(parent);
    }
    return util::path_to_utf8(module_path.stem());
}

#if defined(_WIN32)
using ModuleHandle = HMODULE;

void *load_library(const std::filesystem::path &path, DWORD *out_err = nullptr) {
    // Avoid modal "Bad Image" / critical-error UI when probing non-PE files under CTest.
    const UINT prev = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX | SEM_NOGPFAULTERRORBOX);
    SetLastError(0);
    // Prefer LoadLibraryEx so dependencies resolve from the DLL's directory,
    // USER_DIRS (plugins + plugins/deps via configure_plugin_dll_search), and
    // default system dirs — without PATH games.
    void *handle = static_cast<void *>(LoadLibraryExW(
        path.wstring().c_str(), nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
            LOAD_LIBRARY_SEARCH_USER_DIRS));
    if (!handle) {
        // Fallback for older search-path combinations / non-standard layouts.
        SetLastError(0);
        handle = static_cast<void *>(LoadLibraryW(path.wstring().c_str()));
    }
    if (out_err) {
        *out_err = handle ? 0 : GetLastError();
    }
    SetErrorMode(prev);
    return handle;
}

void *lookup_symbol(void *handle, const char *name) {
    return reinterpret_cast<void *>(GetProcAddress(static_cast<HMODULE>(handle), name));
}

void close_library(void *handle) {
    if (handle) {
        FreeLibrary(static_cast<HMODULE>(handle));
    }
}

#else
void *load_library(const std::filesystem::path &path) {
    // RTLD_LOCAL on purpose: plugins must not enter the ELF global symbol scope.
    // A plugin exporting a name that the game/VM/host also defines (e.g. the
    // profiler's old `lj_gc_fullgc_external`) would otherwise interpose that
    // module's own references — DontStarveLuaJIT2#51 was a SIGSEGV on every full
    // GC from exactly that. Plugin entry points are resolved on the handle
    // (lookup_symbol), services through the host registry by string, and their
    // DT_NEEDED deps (libInjector, gum, ...) through the module's own scope, so
    // nothing here needs global visibility.
    return dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
}

void *lookup_symbol(void *handle, const char *name) {
    return dlsym(handle, name);
}

void close_library(void *handle) {
    if (handle) {
        dlclose(handle);
    }
}

#endif

bool has_plugin_extension(const std::filesystem::path &path) {
    const auto ext = util::path_to_utf8(path.extension());
#if defined(_WIN32)
    return _stricmp(ext.c_str(), ".dll") == 0;
#elif defined(__APPLE__)
    return ext == ".dylib" || ext == ".so";
#else
    return ext == ".so";
#endif
}

// A flat plugin_<stem>.<ext> at the plugins root is NOT a plugin anymore: modules must
// live in plugins/<stem>/<stem>.<ext> (see docs/plugin-system.md §13.4). Recognized only
// to warn once per file.
bool is_ignored_flat_module(const std::filesystem::directory_entry &entry) {
    if (!entry.is_regular_file()) {
        return false;
    }
    const auto name = util::path_to_utf8(entry.path().filename());
    if (name.rfind("plugin_", 0) != 0) {
        return false;
    }
    return has_plugin_extension(entry.path());
}

// Platform shared-library suffix for package-layout candidate:
// plugins/plugin_<stem>/plugin_<stem>.{dll,so,dylib}
const char *plugin_module_extension() {
#if defined(_WIN32)
    return ".dll";
#elif defined(__APPLE__)
    return ".dylib";
#else
    return ".so";
#endif
}

// Package dir: name starts with plugin_; candidate is <dir>/<name><ext>
// and must be a regular file. Directory name is the module stem.
bool package_plugin_candidate(const std::filesystem::directory_entry &entry,
                              std::filesystem::path *out_path) {
    std::error_code ec;
    if (!entry.is_directory(ec) || ec) {
        return false;
    }
    if (util::path_to_utf8(entry.path().filename()).rfind("plugin_", 0) != 0) {
        return false;
    }
    // The package dir name IS the module stem, and the module lives INSIDE that
    // directory: <plugins>/<stem>/<stem><ext>. The file name is built by appending
    // to the filename's native string, so no text conversion (and no code-page
    // narrowing) is involved.
    std::filesystem::path module_name = entry.path().filename();
    module_name += plugin_module_extension();
    auto candidate = entry.path() / module_name;
    if (!ds::packaged::exists_or_materialize(candidate)) {
#if defined(__APPLE__)
        // Prefer .dylib, fall back .so on Apple.
        module_name = entry.path().filename();
        module_name += ".so";
        candidate = entry.path() / module_name;
        if (!ds::packaged::exists_or_materialize(candidate)) {
            return false;
        }
#else
        return false;
#endif
    }
    if (out_path) {
        *out_path = std::move(candidate);
    }
    return true;
}


std::string skip_reason(const std::filesystem::path &path, const char *reason) {
    return util::path_to_utf8(path) + ": " + reason;
}

// Drop canonical modules this runtime materialized for package members the published
// item no longer ships (their "<module>.pkg" is gone). Only inside a packaged tree: a
// source tree has no ".pkg" twins, so a developer's build is never deleted.
void prune_stale_packaged_modules(const std::filesystem::path &plugins_root) {
    if (!ds::packaged::tree_is_packaged(plugins_root)) {
        return;
    }
    std::error_code ec;
#if defined(__APPLE__)
    const char *module_exts[] = {plugin_module_extension(), ".so"};
#else
    const char *module_exts[] = {plugin_module_extension()};
#endif
    for (std::filesystem::directory_iterator it(plugins_root, ec), end; it != end;
         it.increment(ec)) {
        if (ec) {
            break;
        }
        std::error_code dir_ec;
        if (!it->is_directory(dir_ec)) {
            continue;
        }
        if (util::path_to_utf8(it->path().filename()).rfind("plugin_", 0) != 0) {
            continue;
        }
        for (const char *ext : module_exts) {
            auto candidate = it->path();
            candidate += ext;
            std::error_code probe_ec;
            if (!std::filesystem::is_regular_file(candidate, probe_ec)) {
                continue;
            }
            (void)ds::packaged::prune_unpackaged_module(plugins_root, candidate);
        }
    }
}


} // namespace

DynamicPluginLoader::~DynamicPluginLoader() {
    // Successful plugin modules stay mapped for process lifetime.
    // FreeLibrary/dlclose of live plugin code is UB if Host still holds vtables.
    handles_.clear();
}

std::vector<std::filesystem::path> DynamicPluginLoader::default_search_dirs() {
    return default_plugin_search_dirs();
}

DynamicLoadReport DynamicPluginLoader::load_all(PluginHost &host, bool is_client) {
    DynamicLoadReport report;
    const auto dirs = default_search_dirs();
    (void)configure_plugin_dll_search(dirs);
    std::filesystem::path this_mod_root;
    for (const auto &dir : dirs) {
        // Workshop layout: deps/<name>.dll.pkg -> deps/<name>.dll before core_vm maps it.
        (void)ds::packaged::materialize_directory(mod_root_from_plugins_dir(dir) / "deps");
        auto partial = load_directory(host, dir);
        report.loaded_modules.insert(report.loaded_modules.end(), partial.loaded_modules.begin(),
                                     partial.loaded_modules.end());
        report.skipped.insert(report.skipped.end(), partial.skipped.begin(), partial.skipped.end());
        if (this_mod_root.empty()) {
            // Prefer first search root as this-mod plugins dir for exemption.
            this_mod_root = mod_root_from_plugins_dir(dir);
        }
    }
    // External enabled packs: trust gate then load via this loader instance.
    auto ext = discover_and_load_external_plugins(
        host, is_client, this_mod_root,
        [this, &host](const std::filesystem::path &module_path, std::string_view stem,
                      std::string_view expected_plugin_id, std::string *skip_reason) {
            return this->load_module_path(host, module_path, skip_reason, stem,
                                          expected_plugin_id);
        });
    report.loaded_modules.insert(report.loaded_modules.end(), ext.loaded_modules.begin(),
                                 ext.loaded_modules.end());
    report.skipped.insert(report.skipped.end(), ext.skipped.begin(), ext.skipped.end());
    return report;
}


bool DynamicPluginLoader::load_module_path(PluginHost &host, const std::filesystem::path &module_path,
                                           std::string *skip_reason,
                                           std::string_view stem_override,
                                           std::string_view expected_plugin_id) {
    std::error_code path_ec;
    const auto abs = std::filesystem::weakly_canonical(module_path, path_ec);
    const auto path = path_ec ? module_path : abs;
    const auto path_str = util::path_to_utf8(path);

    const bool external = !stem_override.empty();
    const std::string stem =
        external ? std::string{stem_override} : stem_from_module_path(path);

    // One copy per plugin stem: external enabled packs can carry a package whose
    // stem the built-in root already initialized, and initializing the second copy
    // re-registers its services (host rejects init, the module is then unloaded
    // while the first copy's registrations stay live).
    if (!external) {
        if (!mark_stem_handled(handled_stems_, stem)) {
            if (skip_reason) {
                *skip_reason = "duplicate_stem";
            }
            std::fprintf(stderr,
                         "[DynamicPluginLoader] skipped duplicate module (stem already handled "
                         "from an earlier root): %s\n",
                         path_str.c_str());
            return false;
        }
    } else {
        for (const auto &done : handled_stems_) {
            if (done == stem) {
                if (skip_reason) {
                    *skip_reason = "duplicate_stem";
                }
                std::fprintf(stderr,
                             "[DynamicPluginLoader] skipped external module (stem already "
                             "reserved): %s stem=%s\n",
                             path_str.c_str(), stem.c_str());
                return false;
            }
        }
    }

    (void)configure_plugin_dll_search({path.parent_path()});

#if defined(_WIN32)
    DWORD load_err = 0;
    void *handle = load_library(path, &load_err);
#else
    void *handle = load_library(path);
    unsigned long load_err = 0;
#endif
    if (!handle) {
        if (skip_reason) {
            char reason[64];
            std::snprintf(reason, sizeof(reason), "load_failed(err=%lu)",
                          static_cast<unsigned long>(load_err));
            *skip_reason = reason;
        }
        std::fprintf(stderr, "[DynamicPluginLoader] load_failed: %s err=%lu\n", path_str.c_str(),
                     static_cast<unsigned long>(load_err));
        return false;
    }

    if (auto *abi = reinterpret_cast<AbiVersionFn>(lookup_symbol(handle, "ds_plugin_module_abi_version"))) {
        const char *ver = abi();
        if (ver == nullptr || std::strcmp(ver, DS_PLUGIN_ABI_VERSION) != 0) {
            close_library(handle);
            if (skip_reason) {
                *skip_reason = "abi_mismatch";
            }
            std::fprintf(stderr, "[DynamicPluginLoader] abi_mismatch: %s\n", path_str.c_str());
            return false;
        }
    }

    auto *init = reinterpret_cast<ModuleInitFn>(lookup_symbol(handle, "ds_plugin_module_init"));
    if (!init) {
        close_library(handle);
        if (skip_reason) {
            *skip_reason = "missing_init";
        }
        std::fprintf(stderr, "[DynamicPluginLoader] missing_init: %s\n", path_str.c_str());
        return false;
    }

    bool ok = false;
    const char *required_id = external ? expected_plugin_id.data() : nullptr;
    try {
        host.begin_module_registration(required_id);
        ok = init(&host);
        host.end_module_registration();
    } catch (...) {
        host.end_module_registration();
        ok = false;
    }
    // Providers/entries become visible only for a module that finished init and
    // (external) committed exactly the declared plugin. Once `init` ran, the
    // handle stays mapped even on rejection: static constructors may already have
    // registered destructors and objects the host still points at.
    const bool published = ok ? host.publish_module_registration() : (host.discard_module_registration(), false);
    handles_.push_back(handle);
    if (!published) {
        if (skip_reason) {
            *skip_reason = ok ? "registration_rejected" : "init_failed";
        }
        std::fprintf(stderr, "[DynamicPluginLoader] %s: %s\n",
                     ok ? "registration_rejected" : "init_failed", path_str.c_str());
        return false;
    }

    if (external) {
        handled_stems_.push_back(stem);
    }
    std::fprintf(stderr, "[DynamicPluginLoader] loaded: %s\n", path_str.c_str());
    std::fflush(stderr);
    return true;
}

DynamicLoadReport DynamicPluginLoader::load_directory(PluginHost &host, const std::filesystem::path &dir) {
    DynamicLoadReport report;
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec)) {
        return report;
    }

    // Test seam / per-root: register this plugins root (and deps/) for USER_DIRS.
    (void)configure_plugin_dll_search({dir});

    // Apply manager/manual drops from update_pending/ before any LoadLibrary, then drop
    // unsupported flat leftovers whose package dir already supersedes them.
    (void)apply_pending_plugin_updates(dir);
    (void)consolidate_flat_plugin_layout(dir);

    // Workshop layout: when the item stops shipping a package member, the canonical file
    // this runtime materialized from "<module>.pkg" is the only thing that would still
    // load it. Only within a packaged tree — a source tree has no ".pkg" twins, and a
    // developer's build must never be deleted.
    prune_stale_packaged_modules(dir);

    for (const auto &entry : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) {
            break;
        }

        std::filesystem::path module_path;
        if (!package_plugin_candidate(entry, &module_path)) {
            if (is_ignored_flat_module(entry)) {
                std::fprintf(stderr,
                             "[DynamicPluginLoader] ignoring flat plugin module %s: plugins must "
                             "live in plugins/<stem>/<stem>%s\n",
                             util::path_to_utf8(entry.path()).c_str(),
                             plugin_module_extension());
            }
            continue;
        }

        // Package modules may ship private deps beside the DLL; register the
        // package dir in addition to the plugins root already configured above.
        (void)configure_plugin_dll_search({module_path.parent_path()});

        // Do not reuse `ec` from the iterator — a failed weakly_canonical
        // must not abort the rest of the directory scan.
        std::error_code path_ec;
        const auto abs = std::filesystem::weakly_canonical(module_path, path_ec);
        const auto path = path_ec ? module_path : abs;
        const auto path_str = util::path_to_utf8(path);

        // First root wins per plugin stem (see handled_stems_): scanning a second
        // root must never re-initialize a plugin this process already registered.
        if (!mark_stem_handled(handled_stems_, util::path_to_utf8(entry.path().filename()))) {
            report.skipped.push_back(skip_reason(path, "duplicate_stem"));
            std::fprintf(stderr,
                         "[DynamicPluginLoader] skipped duplicate module (stem already handled "
                         "from an earlier root): %s\n",
                         path_str.c_str());
            continue;
        }

#if defined(_WIN32)
        DWORD load_err = 0;
        void *handle = load_library(path, &load_err);
#else
        void *handle = load_library(path);
        unsigned long load_err = 0;
#endif
        if (!handle) {
            char reason[64];
            std::snprintf(reason, sizeof(reason), "load_failed(err=%lu)", static_cast<unsigned long>(load_err));
            report.skipped.push_back(skip_reason(path, reason));
            std::fprintf(stderr, "[DynamicPluginLoader] load_failed: %s err=%lu\n", path_str.c_str(),
                         static_cast<unsigned long>(load_err));
            continue;
        }

        if (auto *abi = reinterpret_cast<AbiVersionFn>(lookup_symbol(handle, "ds_plugin_module_abi_version"))) {
            const char *ver = abi();
            if (ver == nullptr || std::strcmp(ver, DS_PLUGIN_ABI_VERSION) != 0) {
                close_library(handle);
                report.skipped.push_back(skip_reason(path, "abi_mismatch"));
                std::fprintf(stderr, "[DynamicPluginLoader] abi_mismatch: %s\n", path_str.c_str());
                continue;
            }
        }

        auto *init = reinterpret_cast<ModuleInitFn>(lookup_symbol(handle, "ds_plugin_module_init"));
        if (!init) {
            close_library(handle);
            report.skipped.push_back(skip_reason(path, "missing_init"));
            std::fprintf(stderr, "[DynamicPluginLoader] missing_init: %s\n", path_str.c_str());
            continue;
        }

        bool ok = false;
        try {
            host.begin_module_registration();
            ok = init(&host);
            host.end_module_registration();
        } catch (...) {
            host.end_module_registration();
            ok = false;
        }
        // Same rule as load_module_path: once init ran, the handle stays mapped.
        // Static constructors/destructors and host pointers make unload UB.
        const bool published =
            ok ? host.publish_module_registration() : (host.discard_module_registration(), false);
        handles_.push_back(handle);
        if (!published) {
            report.skipped.push_back(skip_reason(path, ok ? "registration_rejected" : "init_failed"));
            std::fprintf(stderr, "[DynamicPluginLoader] %s: %s\n",
                         ok ? "registration_rejected" : "init_failed", path_str.c_str());
            continue;
        }

        report.loaded_modules.push_back(path_str);
        std::fprintf(stderr, "[DynamicPluginLoader] loaded: %s\n", path_str.c_str());
    }

    return report;
}

} // namespace ds::plugin
