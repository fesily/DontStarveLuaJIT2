#include "BackendLoader.hpp"

#include "util/PathText.hpp"

#include <system_error>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#  include "core/PackagedModule.hpp"
#else
#  include <dlfcn.h>
#endif

namespace physics_jolt_plugin {

namespace {

std::string win32_error_text(unsigned long code) {
    std::error_code ec(static_cast<int>(code), std::system_category());
    return ec.message();
}

#if defined(_WIN32)
struct LibraryGuard {
    HMODULE handle = nullptr;
    explicit LibraryGuard(HMODULE value) : handle(value) {}
    LibraryGuard(const LibraryGuard&) = delete;
    LibraryGuard& operator=(const LibraryGuard&) = delete;
    ~LibraryGuard() {
        if (handle) FreeLibrary(handle);
    }
    HMODULE Release() {
        HMODULE value = handle;
        handle = nullptr;
        return value;
    }
};
#else
struct LibraryGuard {
    void* handle = nullptr;
    explicit LibraryGuard(void* value) : handle(value) {}
    LibraryGuard(const LibraryGuard&) = delete;
    LibraryGuard& operator=(const LibraryGuard&) = delete;
    ~LibraryGuard() {
        if (handle) dlclose(handle);
    }
    void* Release() {
        void* value = handle;
        handle = nullptr;
        return value;
    }
};
#endif

#if defined(_WIN32)
constexpr const char *kBackendFileName = "dj_backend.dll";
#else
constexpr const char *kBackendFileName = "libdj_backend.so";
#endif

#if defined(_WIN32)
bool path_is_reparse_point(const std::filesystem::path& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

// Materialize a plugin-private module (dj_backend.dll, Jolt.dll) from its
// ".dll.pkg" twin before LoadLibrary. Any symlink/reparse point on the plugin
// directory, canonical file or twin is rejected: materialization never writes
// through a link.
bool prepare_private_module(const std::filesystem::path& plugin_dir,
                            const std::filesystem::path& name, bool required,
                            std::string& error) {
    const auto canonical = plugin_dir / name;
    const auto twin = ds::packaged::packaged_path(canonical);
    if (path_is_reparse_point(plugin_dir)) {
        error = "plugin directory is a symbolic link or reparse point: " +
                ds::util::path_to_utf8(plugin_dir);
        return false;
    }
    if (path_is_reparse_point(canonical)) {
        error = "refusing symbolic link/reparse point backend: " +
                ds::util::path_to_utf8(canonical);
        return false;
    }
    if (path_is_reparse_point(twin)) {
        error = "refusing symbolic link/reparse point package twin: " +
                ds::util::path_to_utf8(twin);
        return false;
    }
    std::error_code ec;
    if (std::filesystem::is_regular_file(twin, ec)) {
        (void)ds::packaged::exists_or_materialize(canonical);
        std::error_code check_ec;
        if (!std::filesystem::is_regular_file(canonical, check_ec) ||
            path_is_reparse_point(canonical)) {
            error = "cannot materialize " + ds::util::path_to_utf8(canonical) +
                    " from its .pkg twin";
            return false;
        }
        return true;
    }
    if (std::filesystem::is_regular_file(canonical, ec)) {
        return true;
    }
    if (required) {
        error = "missing " + ds::util::path_to_utf8(canonical);
        return false;
    }
    return true;
}
#endif

} // namespace

bool LoadBackendBesidePluginModule(const std::filesystem::path& plugin_module_path,
                                   const DJApi** api_out, void** handle_out,
                                   std::string& error) {
    if (api_out) *api_out = nullptr;
    if (handle_out) *handle_out = nullptr;
    if (plugin_module_path.empty()) {
        error = "cannot determine plugin directory";
        return false;
    }
    const std::filesystem::path plugin_dir = plugin_module_path.parent_path();
    const std::filesystem::path candidate = plugin_dir / std::filesystem::path(kBackendFileName);
#if defined(_WIN32)
    if (!prepare_private_module(plugin_dir, std::filesystem::path(kBackendFileName), true,
                                error)) {
        return false;
    }
    if (!prepare_private_module(plugin_dir, std::filesystem::path("Jolt.dll"), false, error)) {
        return false;
    }
#endif
    return LoadBackendFile(candidate, api_out, handle_out, error);
}

bool LoadBackendFile(const std::filesystem::path& path, const DJApi** api_out,
                     void** handle_out, std::string& error) {
    if (api_out) *api_out = nullptr;
    if (handle_out) *handle_out = nullptr;
    if (path.empty()) {
        error = "empty backend path";
        return false;
    }

#if defined(_WIN32)
    // Avoid modal "Bad Image"/critical-error UI while probing a broken DLL.
    const UINT previous_mode =
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX | SEM_NOGPFAULTERRORBOX);
    SetLastError(0);
    HMODULE raw_handle = LoadLibraryExW(
            path.wstring().c_str(), nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS |
                    LOAD_LIBRARY_SEARCH_USER_DIRS);
    if (!raw_handle) {
        SetLastError(0);
        raw_handle = LoadLibraryW(path.wstring().c_str());
    }
    const DWORD load_error = raw_handle ? 0 : GetLastError();
    SetErrorMode(previous_mode);
    if (!raw_handle) {
        error = "LoadLibrary failed for " + ds::util::path_to_utf8(path) +
                " (error " + std::to_string(load_error) + ": " +
                win32_error_text(load_error) + ")";
        return false;
    }
    LibraryGuard guard(raw_handle);
    auto get_api = reinterpret_cast<const DJApi* (*)(uint32_t)>(
            GetProcAddress(guard.handle, "dj_get_api"));
    if (!get_api) {
        const DWORD code = GetLastError();
        error = "dj_backend has no dj_get_api export";
        if (code) error += " (error " + std::to_string(code) + ": " +
                           win32_error_text(code) + ")";
        return false;
    }
#else
    void* raw_handle = dlopen(path.native().c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!raw_handle) {
        const char* last = dlerror();
        error = last ? last : "dlopen failed";
        return false;
    }
    LibraryGuard guard(raw_handle);
    auto get_api = reinterpret_cast<const DJApi* (*)(uint32_t)>(
            dlsym(guard.handle, "dj_get_api"));
    if (!get_api) {
        const char* last = dlerror();
        error = "dj_backend has no dj_get_api export";
        if (last) error += std::string(": ") + last;
        return false;
    }
#endif

    const DJApi* api = get_api(DJ_ABI_VERSION);
    if (!api) {
        error = "dj_get_api refused ABI version";
        return false;
    }
    if (api_out) *api_out = api;
    if (handle_out) *handle_out = guard.Release();
    return true;
}

bool LoadBackendFile(const char* utf8_path, const DJApi** api_out, void** handle_out,
                     std::string& error) {
    if (!utf8_path || !*utf8_path) {
        if (api_out) *api_out = nullptr;
        if (handle_out) *handle_out = nullptr;
        error = "empty backend path";
        return false;
    }
    return LoadBackendFile(ds::util::path_from_utf8(utf8_path), api_out, handle_out, error);
}

} // namespace physics_jolt_plugin
