#include "DynamicPluginLoader.hpp"
#include "PackagedModule.hpp"
#include "PluginModuleAbi.hpp"
#include "PluginPath.hpp"
#include "PluginPendingUpdates.hpp"
#include "ExternalPluginDiscovery.hpp"
#include "PluginModinfo.hpp"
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

using ModuleInitFn = bool (*)(PluginHost *);

// Counters and helpers that only need the stem live here so every entry point
// (directory scan, external discovery) applies the same "one copy per stem" rule.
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

// A flat plugin_<stem>.<ext> at the plugins root is NOT a plugin anymore: modules must
// live in plugins/<stem>/<stem>.<ext> (see docs/plugin-system.md §13.4). Recognized only
// to warn once per file.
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

void DynamicPluginLoader::prepare_startup() {
    const auto dirs = default_search_dirs();
    (void)configure_plugin_dll_search(dirs);
    for (const auto &dir : dirs) {
        // Workshop layout: deps/<name>.dll.pkg -> deps/<name>.dll before core_vm maps it.
        (void)ds::packaged::materialize_directory(mod_root_from_plugins_dir(dir) / "deps");
        // Apply manager/manual drops from update_pending/ before any LoadLibrary.
        (void)apply_pending_plugin_updates(dir);
        // Workshop layout: when the item stops shipping a package member, the canonical
        // file this runtime materialized from "<module>.pkg" is the only thing that would
        // still load it. Only within a packaged tree — a source tree has no ".pkg" twins,
        // and a developer's build must never be deleted.
        prune_stale_packaged_modules(dir);
    }
}

bool DynamicPluginLoader::load_module_path(PluginHost &host, const std::filesystem::path &module_path,
                                           std::string_view stem_view, PluginManifest manifest,
                                           bool external, std::string *skip_reason,
                                           void **published_handle) {
    // First scheduling of this package's native face: materialize the packaged twin
    // (Workshop layout ships "<module>.pkg" only) before the mapping attempt. A
    // candidate that only found the twin names it directly, so strip the marker first.
    std::filesystem::path resolved_module = module_path;
    if (resolved_module.extension() == ".pkg") {
        resolved_module.replace_extension();
    }
    if (!ds::packaged::exists_or_materialize(resolved_module)) {
        if (skip_reason) {
            *skip_reason = "module_missing";
        }
        std::fprintf(stderr, "[DynamicPluginLoader] module_missing: %s\n",
                     util::path_to_utf8(resolved_module).c_str());
        return false;
    }
    std::error_code path_ec;
    const auto abs = std::filesystem::weakly_canonical(resolved_module, path_ec);
    const auto path = path_ec ? resolved_module : abs;
    const auto path_str = util::path_to_utf8(path);
    const std::string stem{stem_view};

    // One copy per plugin stem: external enabled packs can carry a package whose
    // stem the built-in root already initialized, and initializing the second copy
    // re-registers its services (host rejects init, the module is then unloaded
    // while the first copy's registrations stay live). Built-in callers reserve the
    // stem before they read the manifest (first root wins).
    if (external) {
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

    // Requirements before the module's init may run: the ABI string is mandatory and
    // must match, and the projection id must still be free.
    if (!module_abi_matches(handle)) {
        close_library(handle);
        if (skip_reason) {
            *skip_reason = "abi_mismatch";
        }
        std::fprintf(stderr, "[DynamicPluginLoader] abi_mismatch: %s\n", path_str.c_str());
        return false;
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

    // The manifest projection is the module's only identity; an id already
    // registered closes the window and the module's init never runs.
    if (!host.begin_module_registration(std::move(manifest), external)) {
        close_library(handle);
        if (skip_reason) {
            *skip_reason = "registration_rejected";
        }
        std::fprintf(stderr, "[DynamicPluginLoader] registration_rejected: %s\n",
                     path_str.c_str());
        return false;
    }

    bool ok = false;
    try {
        ok = init(&host);
    } catch (...) {
        ok = false;
    }
    host.end_module_registration();
    // Providers/entries become visible only for a module that finished init and
    // committed exactly the projected plugin. Once `init` ran, the handle stays
    // mapped even on rejection: static constructors may already have registered
    // destructors and objects the host still points at.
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
    if (published_handle != nullptr) {
        *published_handle = handle;
    }
    std::fprintf(stderr, "[DynamicPluginLoader] loaded: %s\n", path_str.c_str());
    std::fflush(stderr);
    return true;
}

} // namespace ds::plugin
