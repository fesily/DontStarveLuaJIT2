#include "InjectorHostSupport.hpp"
#include "NativeModule.hpp"
#include "NativeModuleDescriptor.hpp"
#include "PhysicsJoltSdk.hpp"
#include "PhysicsJoltSdkDigest.hpp"
#include "DstSdkDigest.hpp"
#include "InjectorHostDigest.hpp"
#include "PhysicsJoltEngine.hpp"
#include "BackendLoader.hpp"

#include <dlfcn.h>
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

std::string plugin_module_dir() {
    Dl_info info{};
    if (dladdr(reinterpret_cast<void *>(&plugin_module_dir), &info) && info.dli_fname)
        return info.dli_fname;
    return {};
}

std::string dirname(std::string path) {
    const auto slash = path.find_last_of('/');
    return slash == std::string::npos ? std::string{} : path.substr(0, slash);
}

const DJApi *load_backend(std::string &error) {
    std::string tried;
    const DJApi *api = nullptr;
    void *handle = nullptr;
    std::string first_error;
    const std::string plugin_path = plugin_module_dir();
    if (!plugin_path.empty()) {
        // <mod>/plugins/plugin_physics_jolt/plugin_physics_jolt.so
        // -> <mod>/deps/libdj_backend.so
        const std::string plugin_dir = dirname(plugin_path);
        const std::string plugins_dir = dirname(plugin_dir);
        const std::string mod_root = dirname(plugins_dir);
        const std::string candidate = mod_root + "/deps/libdj_backend.so";
        tried = candidate;
        if (physics_jolt_plugin::LoadBackendFile(candidate.c_str(), &api, &handle, error)) {
            g_backend_handle = handle;
            return api;
        }
        first_error = error;
    }
    if (physics_jolt_plugin::LoadBackendFile("libdj_backend.so", &api, &handle, error)) {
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
    engine_instance().Shutdown();
    if (g_backend_handle) {
        dlclose(g_backend_handle);
        g_backend_handle = nullptr;
    }
    ds::native_host::clear_host();
}
