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

void host_log(void *, int level, const char *message) {
    ds::native_host::log(level, message);
}

void unload_backend(void *handle) {
    physics_jolt_plugin::UnloadBackendHandle(handle);
}

const DJApi *load_backend(std::string &error) {
    // Private dependency: always beside plugin_physics_jolt.{dll,so}, never in
    // deps/ and never resolved through PATH or the loader search path. The host
    // supplies its admitted module path: Linux loads modules from anonymous
    // mappings, so dladdr cannot recover it.
    const char *host_path = ds::native_host::module_path();
    if (!host_path || !*host_path) {
        error = "cannot determine host-admitted plugin path";
        return nullptr;
    }
    const DJApi *api = nullptr;
    void *handle = nullptr;
    if (!physics_jolt_plugin::LoadBackendBesidePluginModule(
                ds::util::path_from_utf8(host_path), &api, &handle, error)) {
        return nullptr;
    }
    g_backend_handle = handle;
    return api;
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
        // still on the call stack, so never unload the backend here.
        ds::native_host::log(4, "[physics_jolt] shutdown deferred while backend callback active; keeping backend loaded");
    }
    ds::native_host::clear_host();
}
