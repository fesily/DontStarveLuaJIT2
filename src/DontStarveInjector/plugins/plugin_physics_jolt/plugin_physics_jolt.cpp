#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "PhysicsJoltSdk.hpp"
#include "PhysicsJoltSdkDigest.hpp"
#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"
#include "PhysicsJoltEngine.hpp"
#include "BackendLoader.hpp"
#include "util/PathText.hpp"

#include <filesystem>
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

DS_NATIVE_MODULE_DESCRIPTOR_3("physics.jolt", "1.0.0",
                              "PhysicsJoltSdk", DS_PHYSICS_JOLT_SDK_DIGEST,
                              "DstSDK", DST_SDK_CONTRACT_DIGEST,
                              "InjectorHost", DS_INJECTOR_HOST_CONTRACT_DIGEST);

namespace {

physics_jolt_plugin::Engine &engine_instance() {
    // Immortal: static destructors run from atexit before Injector's ELF fini,
    // when SDK providers must still be valid for NATIVE_MODULE_SHUTDOWN.
    static auto *instance = new physics_jolt_plugin::Engine();
    return *instance;
}
void *g_backend_handle = nullptr;

#if defined(_WIN32)
constexpr const char *kBackendFileName = "dj_backend.dll";
#else
constexpr const char *kBackendFileName = "libdj_backend.so";
#endif

void host_log(void *, int level, const char *message) {
    ds::native_host::log(level, message);
}

std::filesystem::path plugin_module_dir() {
#if defined(_WIN32)
    HMODULE module = nullptr;
    if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(&plugin_module_dir), &module))
        return {};
    std::wstring buffer(32768, L'\0');
    const DWORD length =
            GetModuleFileNameW(module, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (!length || length >= buffer.size()) return {};
    buffer.resize(length);
    return std::filesystem::path(buffer);
#else
    Dl_info info{};
    if (dladdr(reinterpret_cast<void *>(&plugin_module_dir), &info) && info.dli_fname)
        return std::filesystem::path(info.dli_fname);
    return {};
#endif
}

void unload_backend(void *handle) {
    if (!handle) return;
#if defined(_WIN32)
    FreeLibrary(static_cast<HMODULE>(handle));
#else
    dlclose(handle);
#endif
}

const DJApi *load_backend(std::string &error) {
    std::string tried;
    const DJApi *api = nullptr;
    void *handle = nullptr;
    std::string first_error;
    const std::filesystem::path plugin_path = plugin_module_dir();
    if (!plugin_path.empty()) {
        // <mod>/plugins/plugin_physics_jolt/plugin_physics_jolt.{dll,so}
        // -> <mod>/deps/dj_backend.dll (or libdj_backend.so)
        const std::filesystem::path mod_root =
                plugin_path.parent_path().parent_path().parent_path();
        const std::filesystem::path candidate =
                mod_root / "deps" / std::filesystem::path(kBackendFileName);
        tried = ds::util::path_to_utf8(candidate);
        if (physics_jolt_plugin::LoadBackendFile(candidate, &api, &handle, error)) {
            g_backend_handle = handle;
            return api;
        }
        first_error = error;
    }
    if (physics_jolt_plugin::LoadBackendFile(kBackendFileName, &api, &handle, error)) {
        g_backend_handle = handle;
        return api;
    }
    if (!tried.empty()) {
        error = "cannot load " + tried + " (" + first_error + "); fallback: " + error;
    }
    return nullptr;
}

} // namespace

NATIVE_MODULE_INITIALIZE {
    if (!ds::native_host::bind_host()) return false;
    engine_instance().SetLogger(&host_log, nullptr);
    auto *sdk = PhysicsJoltSdk::GetPhysicsJolt();
    if (!sdk) {
        ds::native_host::log(4, "[physics_jolt] provider unavailable");
        return false;
    }
    std::string error;
    const DJApi *api = load_backend(error);
    if (!api) {
        const std::string message = "[physics_jolt] backend missing: " + error;
        ds::native_host::log(4, message.c_str());
        return false;
    }
    return engine_instance().Initialize(sdk, api);
}

NATIVE_MODULE_SHUTDOWN {
    if (engine_instance().Shutdown()) {
        if (g_backend_handle) {
            unload_backend(g_backend_handle);
            g_backend_handle = nullptr;
        }
    } else {
        // Reentrant shutdown from an active backend callback: its code is
        // still on the call stack, so never FreeLibrary/dlclose it here.
        ds::native_host::log(4, "[physics_jolt] shutdown deferred while backend callback active; keeping backend loaded");
    }
    ds::native_host::clear_host();
}
