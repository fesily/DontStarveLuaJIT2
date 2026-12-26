#include "BackendLoader.hpp"

#include "core/PackagedModule.hpp"
#include "util/PathText.hpp"

#include <system_error>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#else
#  include <dlfcn.h>
#  include <sys/stat.h>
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
constexpr const char *kJoltFileName = "Jolt.dll";
#elif defined(__APPLE__)
constexpr const char *kBackendFileName = "libdj_backend.dylib";
constexpr const char *kJoltFileName = "libJolt.dylib";
#else
constexpr const char *kBackendFileName = "libdj_backend.so";
constexpr const char *kJoltFileName = "libJolt.so";
#endif

bool path_is_link(const std::filesystem::path& path) {
#if defined(_WIN32)
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    struct stat st{};
    return ::lstat(path.c_str(), &st) == 0 && S_ISLNK(st.st_mode);
#endif
}

bool path_is_real_directory(const std::filesystem::path& path) {
#if defined(_WIN32)
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
#else
    struct stat st{};
    return ::lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
#endif
}

bool path_is_regular_nolink(const std::filesystem::path& path) {
#if defined(_WIN32)
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
           (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
#else
    struct stat st{};
    return ::lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
#endif
}

// Materialize a plugin-private module (dj_backend, Jolt) from its ".pkg" twin
// before loading it. Every link check is done on all platforms: a symlinked or
// junctioned plugin directory, backend or twin is rejected, and materialization
// never writes through a link (the directory identity is pinned for the whole
// copy/publish).
bool prepare_private_module(const std::filesystem::path& plugin_dir,
                            const std::filesystem::path& name, bool required,
                            std::string& error) {
    if (path_is_link(plugin_dir) || !path_is_real_directory(plugin_dir)) {
        error = "plugin directory is a symbolic link or reparse point: " +
                ds::util::path_to_utf8(plugin_dir);
        return false;
    }
    const auto identity = ds::packaged::pack_root_identity(plugin_dir);
    if (!identity.valid) {
        error = "cannot pin plugin directory: " + ds::util::path_to_utf8(plugin_dir);
        return false;
    }
    const auto canonical = plugin_dir / name;
    const auto twin = ds::packaged::packaged_path(canonical);
    if (path_is_link(canonical)) {
        error = "refusing symbolic link or reparse point backend: " +
                ds::util::path_to_utf8(canonical);
        return false;
    }
    if (path_is_link(twin)) {
        error = "refusing symbolic link or reparse point package twin: " +
                ds::util::path_to_utf8(twin);
        return false;
    }
    std::error_code ec;
    if (ds::packaged::detail::is_regular(twin)) {
        if (!ds::packaged::materialize_in_root(plugin_dir, name, &identity) ||
            !path_is_regular_nolink(canonical)) {
            error = "cannot materialize " + ds::util::path_to_utf8(canonical) +
                    " from its .pkg twin";
            return false;
        }
        return true;
    }
    if (path_is_regular_nolink(canonical)) {
        return true;
    }
    if (required) {
        error = "missing " + ds::util::path_to_utf8(canonical);
        return false;
    }
    return true;
}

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
    if (!prepare_private_module(plugin_dir, std::filesystem::path(kBackendFileName), true,
                                error)) {
        return false;
    }
    if (!prepare_private_module(plugin_dir, std::filesystem::path(kJoltFileName), false, error)) {
        return false;
    }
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
    DWORD load_error = raw_handle ? 0 : GetLastError();
    // Pre-KB2533623 systems reject the search flags with ERROR_INVALID_PARAMETER;
    // only then fall back to the legacy loader. A missing co-located dependency
    // (e.g. Jolt.dll) must never fall back to PATH or another directory.
    if (!raw_handle && load_error == ERROR_INVALID_PARAMETER) {
        SetLastError(0);
        raw_handle = LoadLibraryW(path.wstring().c_str());
        load_error = raw_handle ? 0 : GetLastError();
    }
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
