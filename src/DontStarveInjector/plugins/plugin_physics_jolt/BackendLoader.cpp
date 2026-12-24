#include "BackendLoader.hpp"

#include <dlfcn.h>

namespace physics_jolt_plugin {

namespace {

struct DlHandleGuard {
    void* handle = nullptr;
    explicit DlHandleGuard(void* value) : handle(value) {}
    DlHandleGuard(const DlHandleGuard&) = delete;
    DlHandleGuard& operator=(const DlHandleGuard&) = delete;
    ~DlHandleGuard() {
        if (handle) dlclose(handle);
    }
    void* Release() {
        void* value = handle;
        handle = nullptr;
        return value;
    }
};

} // namespace

bool LoadBackendFile(const char* path, const DJApi** api_out, void** handle_out,
                     std::string& error) {
    if (api_out) *api_out = nullptr;
    if (handle_out) *handle_out = nullptr;
    if (!path || !*path) {
        error = "empty backend path";
        return false;
    }
    void* raw_handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!raw_handle) {
        const char* last = dlerror();
        error = last ? last : "dlopen failed";
        return false;
    }
    DlHandleGuard guard(raw_handle);
    auto get_api = reinterpret_cast<const DJApi* (*)(uint32_t)>(
            dlsym(guard.handle, "dj_get_api"));
    if (!get_api) {
        const char* last = dlerror();
        error = "libdj_backend has no dj_get_api export";
        if (last) error += std::string(": ") + last;
        return false;
    }
    const DJApi* api = get_api(DJ_ABI_VERSION);
    if (!api) {
        error = "dj_get_api refused ABI version";
        return false;
    }
    if (api_out) *api_out = api;
    if (handle_out) *handle_out = guard.Release();
    return true;
}

} // namespace physics_jolt_plugin
