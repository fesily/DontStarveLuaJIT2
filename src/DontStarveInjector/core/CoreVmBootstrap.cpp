#include "CoreVmBootstrap.hpp"
#include "PackagedModule.hpp"
#include "PluginModinfo.hpp"
#include "PluginModuleAbi.hpp"
#include "PluginPath.hpp"
#include "util/ModulePath.hpp"
#include "util/PathText.hpp"

#include "config/ResolvedConfig.hpp"
#include "plugins/plugin_core_vm/VmConfig.hpp"
#include "plugins/plugin_core_vm/VmOptionKeys.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <string>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <Windows.h>
#else
#  include <dlfcn.h>
#  include <limits.h>
#  include <unistd.h>
#endif

namespace ds::core_vm {
namespace {

#if defined(_WIN32)
constexpr const char *kCoreVmModuleName = "plugin_core_vm.dll";
#else
#  if defined(__APPLE__)
constexpr const char *kCoreVmModuleName = "plugin_core_vm.dylib";
#  else
constexpr const char *kCoreVmModuleName = "plugin_core_vm.so";
#  endif
#endif

constexpr const char *kRunExportName = "ds_core_vm_run_signature_and_replace";

// A core.vm module is only usable from a package whose own manifest declares the
// native face: the package root is the single source of identity, exactly as for
// every other plugin module.
bool package_declares_core_vm(const std::filesystem::path &package_dir) {
    const auto info = ds::plugin::parse_plugin_modinfo(package_dir / "modinfo.lua");
    if (!info.ok) {
        std::fprintf(stderr, "[core.vm] candidate rejected (%s): %s\n",
                     info.parse_error.c_str(), ds::util::path_to_utf8(package_dir).c_str());
        return false;
    }
    if (!info.native.has_value() || info.native->id != "core.vm") {
        std::fprintf(stderr, "[core.vm] candidate rejected (no core.vm native manifest): %s\n",
                     ds::util::path_to_utf8(package_dir).c_str());
        return false;
    }
    return true;
}

void *load_core_vm_from_search_dirs() {
    for (const auto &dir : ds::plugin::default_plugin_search_dirs()) {
        // Package layout only: plugins/plugin_core_vm/plugin_core_vm.dll
        const auto package_dir = dir / "plugin_core_vm";
        if (!package_declares_core_vm(package_dir)) {
            continue;
        }
        const auto path = package_dir / kCoreVmModuleName;
        (void)ds::plugin::configure_plugin_dll_search({package_dir});
        // Workshop layout ships "plugin_core_vm.dll.pkg" only (see PackagedModule.hpp).
        if (!ds::packaged::exists_or_materialize(path)) {
            continue;
        }
#if defined(_WIN32)
        const UINT prev = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX | SEM_NOGPFAULTERRORBOX);
        SetLastError(0);
        HMODULE handle = LoadLibraryExW(path.wstring().c_str(), nullptr,
                                        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                            LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
                                            LOAD_LIBRARY_SEARCH_USER_DIRS);
        if (!handle) {
            SetLastError(0);
            handle = LoadLibraryW(path.wstring().c_str());
        }
        SetErrorMode(prev);
        void *loaded = static_cast<void *>(handle);
#else
        // RTLD_LOCAL: see DynamicPluginLoader::load_library — core.vm must not
        // enter the global symbol scope either (it is found by name through
        // ModulePath enumeration, and by handle everywhere else).
        void *loaded = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
#endif
        if (loaded == nullptr) {
            continue;
        }
        if (!ds::plugin::module_abi_matches(loaded)) {
            std::fprintf(stderr, "[core.vm] abi_mismatch (need %s): %s\n",
                         DS_PLUGIN_ABI_VERSION, ds::util::path_to_utf8(path).c_str());
#if defined(_WIN32)
            FreeLibrary(static_cast<HMODULE>(loaded));
#else
            dlclose(loaded);
#endif
            continue;
        }
        return loaded;
    }
    return nullptr;
}

void *core_vm_module_handle() {
#if defined(_WIN32)
    return static_cast<void *>(GetModuleHandleA(kCoreVmModuleName));
#else
    // Prefer an already-mapped handle (DynamicPluginLoader or prior Ensure).
    // dlopen(basename, RTLD_NOLOAD) does NOT work here: glibc matches the name the
    // object was opened with, and plugin_core_vm.so is always opened by absolute
    // path and carries no SONAME, so that lookup is empty even when it is mapped.
    // Enumerate the mapped objects and re-open by the exact path instead.
    const auto path = ds::util::loaded_module_path_by_stem("plugin_core_vm");
    if (path.empty()) {
        return nullptr;
    }
    // RTLD_NOLOAD returns the existing handle (and takes a ref we never drop: the
    // module is process-lifetime by design, see ensure_handle_locked()).
    return dlopen(path.native().c_str(), RTLD_NOLOAD | RTLD_LAZY);
#endif
}


void *lookup_symbol(void *handle, const char *name) {
    if (!handle || !name) {
        return nullptr;
    }
#if defined(_WIN32)
    return reinterpret_cast<void *>(GetProcAddress(static_cast<HMODULE>(handle), name));
#else
    return dlsym(handle, name);
#endif
}

// One-shot load attempt; never FreeLibrary — module stays mapped for process life.
void *ensure_handle_locked() {
    if (void *h = core_vm_module_handle()) {
        return h;
    }
    return load_core_vm_from_search_dirs();
}

} // namespace

bool EnsureCoreVmModuleLoaded() {
    static std::once_flag once;
    static bool loaded = false;
    std::call_once(once, [] {
        // CI / harness only: pretend core.vm is absent without renaming the DLL.
        if (const char *env = std::getenv("DS_LUAJIT_FORCE_NO_CORE_VM"); env && env[0] == '1') {
            loaded = false;
            std::fprintf(stderr,
                         "[core.vm] FORCE_NO_CORE_VM=1 — treating module as absent (CI harness)\n");
            return;
        }
        void *h = ensure_handle_locked();
        // Both an already-mapped handle and a freshly mapped one must declare the
        // current module ABI before the module is treated as present.
        if (h != nullptr && !ds::plugin::module_abi_matches(h)) {
            std::fprintf(stderr, "[core.vm] abi_mismatch (need %s): %s\n",
                         DS_PLUGIN_ABI_VERSION, kCoreVmModuleName);
            h = nullptr;
        }
        loaded = h != nullptr;
        if (loaded) {
            std::fprintf(stderr, "[core.vm] module mapped (required): %s\n", kCoreVmModuleName);
        } else {
            std::fprintf(stderr, "[core.vm] REQUIRED module missing: %s\n", kCoreVmModuleName);
        }
    });
    return loaded;
}

RunSigReplaceFn GetRunSignatureAndReplaceFn() {
    if (!EnsureCoreVmModuleLoaded()) {
        return nullptr;
    }
    void *h = core_vm_module_handle();
    if (!h) {
        // Ensure may have loaded via full path; re-resolve basename handle.
        h = ensure_handle_locked();
    }
    if (!h) {
        return nullptr;
    }
    return reinterpret_cast<RunSigReplaceFn>(lookup_symbol(h, kRunExportName));
}

[[noreturn]] static void hard_fail(const char *msg) {
    // Always leave a log line: a dedicated server / CI run has no visible box,
    // and the resolved plugin root may be a UTF-8 path.
    std::fprintf(stderr, "[core.vm] FATAL: %s\n", msg);
    std::fflush(stderr);
#ifdef _WIN32
    const std::wstring wide_msg = ds::util::path_from_utf8(msg).wstring();
    MessageBoxW(NULL, wide_msg.c_str(), L"core.vm required", 0);
#endif
    std::exit(1);
}

bool ForceRunSignatureAndReplace(const BootstrapArgs &args) {
    // Prefer calling after refresh_cascade_after_plugins so VM schema keys exist.
    // Intentional soft-skip only: server VM disable flags.
    if (!args.is_client) {
        if (const char *env = std::getenv("DS_LUAJIT_FORCE_DISABLE_VM"); env && env[0] == '1') {
            std::fprintf(stderr,
                         "[core.vm] Lua VM path disabled — skipping signature/replace; native plugins continue\n");
            return false;
        }
        (void) ds::config::ensure_resolved();
        bool disable_on_server = false;
        if (auto *rc = ds::config::current()) {
            disable_on_server = ds::core_vm::disable_jit_when_server(*rc);
        }
        if (disable_on_server) {
            std::fprintf(stderr,
                         "[core.vm] Lua VM path disabled — skipping signature/replace; native plugins continue\n");
            return false;
        }
    }

    // Required module: CI may opt out with DS_LUAJIT_FORCE_NO_CORE_VM=1.
    if (const char *env = std::getenv("DS_LUAJIT_FORCE_NO_CORE_VM"); env && env[0] == '1') {
        std::fprintf(stderr,
                     "[core.vm] FORCE_NO_CORE_VM=1 — skipping force load (CI harness)\n");
        return false;
    }

    if (!EnsureCoreVmModuleLoaded()) {
        const auto roots = ds::plugin::default_plugin_search_dirs();
        const std::string root =
            roots.empty() ? std::string{"<no plugin root>"}
                          : ds::util::path_to_utf8(roots.front());
        hard_fail(("required plugin_core_vm is missing or failed to load (plugin root: " + root +
                   "). Install RelWithDebInfo/Debug plugins component, or set "
                   "DS_LUAJIT_FORCE_NO_CORE_VM=1 for CI.")
                      .c_str());
    }

    auto *fn = GetRunSignatureAndReplaceFn();
    if (!fn) {
        hard_fail("plugin_core_vm loaded but export "
                  "ds_core_vm_run_signature_and_replace is missing");
    }

    std::fprintf(stderr, "[core.vm] force-running signature + ReplaceLuaModule\n");
    std::fflush(stderr);
    if (fn(&args)) {
        std::fprintf(stderr, "[core.vm] signature + ReplaceLuaModule OK\n");
        std::fflush(stderr);
        return true;
    }
    // Soft miss inside plugin (e.g. no luamodule base) returns false without showError.
    std::fprintf(stderr,
                 "[core.vm] ds_core_vm_run_signature_and_replace returned false — "
                 "soft miss; inject continues\n");
    std::fflush(stderr);
    return false;
}

bool TryRunSignatureAndReplace(const BootstrapArgs &args) {
    return ForceRunSignatureAndReplace(args);
}

} // namespace ds::core_vm
