#include "CoreVmBootstrap.hpp"

#include "config/ResolvedConfig.hpp"
#include "plugins/plugin_core_vm/VmConfig.hpp"

#include <cstdio>
#include <cstdlib>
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
#endif

namespace ds::core_vm {
namespace {

constexpr const char *kRunExportName = "ds_core_vm_run_signature_and_replace";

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

[[noreturn]] void hard_fail(const char *msg) {
    // Always leave a log line: a dedicated server / CI run has no visible box,
    // and the resolved plugin root may be a UTF-8 path.
    std::fprintf(stderr, "[core.vm] FATAL: %s\n", msg);
    std::fflush(stderr);
#if defined(_WIN32)
    MessageBoxA(nullptr, msg, "core.vm required", MB_SETFOREGROUND | MB_TOPMOST | MB_ICONERROR);
#endif
    std::exit(1);
}

const char *vm_name(BootstrapVm vm) {
    switch (vm) {
    case BootstrapVm::Puc:
        return "game";
    case BootstrapVm::LuaJit:
        return "luajit";
    case BootstrapVm::Unavailable:
    default:
        return "unavailable";
    }
}

} // namespace

RunSigReplaceFn run_signature_and_replace_from_handle(void *handle) {
    return reinterpret_cast<RunSigReplaceFn>(lookup_symbol(handle, kRunExportName));
}

bool vm_bootstrap_disabled(bool is_client) {
    if (is_client) {
        return false;
    }
    if (const char *env = std::getenv("DS_LUAJIT_FORCE_DISABLE_VM"); env && env[0] == '1') {
        std::fprintf(stderr,
                     "[core.vm] Lua VM path disabled — skipping signature/replace; native "
                     "plugins continue\n");
        return true;
    }
    (void)ds::config::ensure_resolved();
    if (auto *rc = ds::config::current()) {
        if (ds::core_vm::disable_jit_when_server(*rc)) {
            std::fprintf(stderr,
                         "[core.vm] Lua VM path disabled — skipping signature/replace; native "
                         "plugins continue\n");
            return true;
        }
    }
    return false;
}

BootstrapVm ForceRunSignatureAndReplace(const BootstrapArgs &args, RunSigReplaceFn fn) {
    if (vm_bootstrap_disabled(args.is_client)) {
        return BootstrapVm::Unavailable;
    }
    if (const char *env = std::getenv("DS_LUAJIT_FORCE_NO_CORE_VM"); env && env[0] == '1') {
        std::fprintf(stderr,
                     "[core.vm] FORCE_NO_CORE_VM=1 — treating module as absent (CI harness)\n");
        return BootstrapVm::Unavailable;
    }
    if (fn == nullptr) {
        hard_fail("required plugin_core_vm is missing or failed to load, or its export "
                  "ds_core_vm_run_signature_and_replace is absent. Install the plugins "
                  "component, or set DS_LUAJIT_FORCE_NO_CORE_VM=1 for CI.");
    }

    std::fprintf(stderr, "[core.vm] force-running signature + ReplaceLuaModule\n");
    std::fflush(stderr);
    const BootstrapVm vm = fn(&args);
    if (vm == BootstrapVm::Unavailable) {
        // Soft miss inside the plugin (e.g. no luamodule base).
        std::fprintf(stderr,
                     "[core.vm] ds_core_vm_run_signature_and_replace reported no VM — "
                     "soft miss; inject continues\n");
        std::fflush(stderr);
        return vm;
    }
    std::fprintf(stderr, "[core.vm] signature + ReplaceLuaModule OK vm=%s\n", vm_name(vm));
    std::fflush(stderr);
    return vm;
}

} // namespace ds::core_vm
