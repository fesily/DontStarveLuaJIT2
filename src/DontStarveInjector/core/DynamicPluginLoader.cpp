#include "DynamicPluginLoader.hpp"
#include "PackagedModule.hpp"
#include "PluginSdk.h"
#include "PluginServices.hpp"
#include "PluginPath.hpp"
#include "util/PathText.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>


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

bool decode_service_signature(const uint8_t *types, size_t count, GiType (&out)[kGiMaxTypes]) {
    if (!types || count < 1 || count > kGiMaxTypes) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        if (types[i] > DS_PLUGIN_LUA_CFUNCTION ||
            (types[i] == DS_PLUGIN_LUA_CFUNCTION && count != 1) ||
            (i == 0 && types[i] == DS_PLUGIN_OPTIONAL_I32) ||
            (i != 0 && (types[i] == DS_PLUGIN_VOID || types[i] == DS_PLUGIN_NET_SIM_STATS))) {
            return false;
        }
        out[i] = static_cast<GiType>(types[i]);
    }
    return true;
}

class ServicePlugin {
public:
    std::string id;
    ds_plugin_start_fn start = nullptr;
    void *user = nullptr;

    bool operator()(const PluginContext &ctx, std::string &error) const {
        const ds_plugin_start_context_v1 context{
            .context = &ctx,
            .is_client = ctx.is_client,
            .get_service = [](const void *opaque, const char *id, const uint8_t *types,
                              size_t count) -> void * {
                GiType signature[kGiMaxTypes]{};
                if (!id || !decode_service_signature(types, count, signature)) {
                    return nullptr;
                }
                const auto &services = *static_cast<const PluginContext *>(opaque)->required_services;
                return std::ranges::find(services, id) != services.end()
                    ? lookup_service_typed(id, signature, count) : nullptr;
            },
            .get_bool = [](const void *opaque, const char *key, int *out) -> int {
                const auto *value = config_value(opaque, key);
                if (!out || !value || value->type != ConfigValueType::Bool) {
                    return 0;
                }
                *out = value->b;
                return 1;
            },
            .get_number = [](const void *opaque, const char *key, double *out) -> int {
                const auto *value = config_value(opaque, key);
                if (!out || !value || value->type != ConfigValueType::Number) {
                    return 0;
                }
                *out = value->n;
                return 1;
            },
            .get_string = [](const void *opaque, const char *key) -> const char * {
                const auto *value = config_value(opaque, key);
                return value && value->type == ConfigValueType::String ? value->s.c_str() : nullptr;
            },
        };
        const char *detail = nullptr;
        int result = DS_PLUGIN_FAILED_PARTIAL;
        try {
            result = start(&context, user, &detail);
        } catch (...) {
            detail = "uncaught exception in native startup callback";
        }
        if (result == DS_PLUGIN_STARTED) {
            return true;
        }
        if (result == DS_PLUGIN_FAILED) {
            error = detail ? detail : "plugin startup failed";
            return false;
        }
        std::fprintf(stderr, "[plugin] fatal native initialization: %s\n",
                     detail ? detail : "plugin startup returned a fatal status");
        std::fprintf(stderr, "[plugin] package: %s\n", id.c_str());
        std::exit(EXIT_FAILURE);
    }

private:
    static const ConfigView::mapped_type *config_value(const void *opaque, const char *key);
};

const ConfigView::mapped_type *ServicePlugin::config_value(const void *opaque, const char *key) {
    const auto *config = static_cast<const PluginContext *>(opaque)->config;
    if (!config || !key) {
        return nullptr;
    }
    const auto it = config->find(key);
    return it == config->end() ? nullptr : &it->second;
}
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
        // Workshop layout: when the item stops shipping a package member, the canonical
        // file this runtime materialized from "<module>.pkg" is the only thing that would
        // still load it. Only within a packaged tree — a source tree has no ".pkg" twins,
        // and a developer's build must never be deleted.
        prune_stale_packaged_modules(dir);
    }
}

bool DynamicPluginLoader::load_module_path(PluginHost &host, const PluginPackageSpec &spec,
                                           std::string *skip_reason,
                                           void **published_handle) {
    // First scheduling of this package's native face: materialize the packaged twin
    // (Workshop layout ships "<module>.pkg" only) before the mapping attempt. A
    // candidate that only found the twin names it directly, so strip the marker first.
    std::filesystem::path resolved_module = spec.module;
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
    const auto version = reinterpret_cast<ds_plugin_sdk_version_fn>(
        lookup_symbol(handle, "ds_plugin_sdk_version"));
    if (!version || version() != DS_PLUGIN_SDK_VERSION) {
        close_library(handle);
        if (skip_reason) {
            *skip_reason = "abi_mismatch";
        }
        std::fprintf(stderr, "[DynamicPluginLoader] abi_mismatch: %s\n", path_str.c_str());
        return false;
    }

    auto *register_v1 = reinterpret_cast<ds_plugin_register_fn>(
        lookup_symbol(handle, "ds_plugin_register_v1"));
    if (!register_v1) {
        close_library(handle);
        if (skip_reason) {
            *skip_reason = "missing_init";
        }
        std::fprintf(stderr, "[DynamicPluginLoader] missing_init: %s\n", path_str.c_str());
        return false;
    }

    // The manifest projection is the module's only identity; an id already
    // registered closes the window and the module's init never runs.
    if (!host.begin_module_registration(spec.info.plugin_id)) {
        close_library(handle);
        if (skip_reason) {
            *skip_reason = "registration_rejected";
        }
        std::fprintf(stderr, "[DynamicPluginLoader] registration_rejected: %s\n",
                     path_str.c_str());
        return false;
    }

    bool ok = false;
    ServicePlugin plugin;
    try {
            plugin.id = spec.info.plugin_id;
            struct Registration {
                PluginHost &host;
                ServicePlugin &plugin;
                bool accepted = true;
            } registration{host, plugin};
            const ds_plugin_registration_v1 sdk{
                .context = &registration,
                .set_start = [](void *opaque, ds_plugin_start_fn start, void *user) -> int {
                    auto &registration = *static_cast<Registration *>(opaque);
                    auto &plugin = registration.plugin;
                    if (!start || plugin.start) {
                        registration.accepted = false;
                        return 0;
                    }
                    plugin.start = start;
                    plugin.user = user;
                    return 1;
                },
                .provide = [](void *opaque, const char *id, const uint8_t *types, size_t count,
                              void *fn, ds_plugin_invoke_fn invoke) -> int {
                    GiType signature[kGiMaxTypes]{};
                    auto &registration = *static_cast<Registration *>(opaque);
                    const bool accepted = decode_service_signature(types, count, signature) &&
                        registration.host.register_service(id, signature, count, fn, invoke);
                    registration.accepted &= accepted;
                    return accepted;
                },
                .add_signature_provider = [](void *opaque, const void *provider) -> int {
                    auto &registration = *static_cast<Registration *>(opaque);
                    const bool accepted = registration.host.register_signature_provider(
                        static_cast<const ds::sig::ProviderV1 *>(provider));
                    registration.accepted &= accepted;
                    return accepted;
                },
            };
            ok = register_v1(&sdk) != 0 && registration.accepted && plugin.start != nullptr;
    } catch (...) {
        ok = false;
    }
    // Providers/entries become visible only for a module that finished init and
    // committed exactly the projected plugin. Once `init` ran, the handle stays
    // mapped even on rejection: static constructors may already have registered
    // destructors and objects the host still points at.
    const bool published = ok ? host.publish_module_registration(std::move(plugin))
                              : (host.discard_module_registration(), false);
    handles_.push_back(handle);
    if (!published) {
        if (skip_reason) {
            *skip_reason = ok ? "registration_rejected" : "init_failed";
        }
        std::fprintf(stderr, "[DynamicPluginLoader] %s: %s\n",
                     ok ? "registration_rejected" : "init_failed", path_str.c_str());
        return false;
    }
    if (published_handle != nullptr) {
        *published_handle = handle;
    }
    std::fprintf(stderr, "[DynamicPluginLoader] loaded: %s\n", path_str.c_str());
    std::fflush(stderr);
    return true;
}

bool DynamicPluginLoader::load_sdk_modules(PluginHost &host, bool is_client,
                                           const std::vector<std::filesystem::path> &files,
                                           const std::set<std::string> &roots, std::string *detail) {
    const auto &starter = host.native_sdk_starter();
    if (!starter) {
        if (detail) {
            *detail = "native SDK host unavailable";
        }
        return false;
    }
    std::string reason;
    const bool ok = starter(is_client, files, roots, reason);
    if (!ok && detail) {
        *detail = reason.empty() ? "native SDK startup failed" : reason;
    }
    return ok;
}

} // namespace ds::plugin
