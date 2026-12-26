// Cold-process check for plugin_physics_jolt's private backend resolution:
// the test executable is not linked to dj_backend or Jolt, so LoadBackend
// exercises a real LoadLibrary/dlopen of the sibling backend. On Windows the
// plugin directory ships only ".pkg" twins and the canonical DLLs must be
// materialized there; a missing Jolt.dll must fail cleanly even when a decoy
// Jolt.dll sits on PATH (no fallback to the process search path).
#include "BackendLoader.hpp"
#include "backend_api.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#else
#  include <dlfcn.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace {

int g_failures = 0;

#define CHECK(expr)                                                              \
    do {                                                                         \
        if (!(expr)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

bool copy_test_file(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    fs::create_directories(to.parent_path(), ec);
    fs::copy_file(from, to, fs::copy_options::overwrite_existing, ec);
    if (ec) {
        std::fprintf(stderr, "copy %s -> %s failed: %s\n", from.string().c_str(),
                     to.string().c_str(), ec.message().c_str());
        return false;
    }
    return true;
}

void close_backend(void* handle) {
    physics_jolt_plugin::UnloadBackendHandle(handle);
}

#if defined(_WIN32)
bool module_loaded_from(const wchar_t* name, const fs::path& expected) {
    const HMODULE module = GetModuleHandleW(name);
    if (!module) return false;
    wchar_t buffer[32768] = {};
    const DWORD length = GetModuleFileNameW(module, buffer, 32768);
    if (!length || length >= 32768) return false;
    std::error_code ec;
    const auto actual = fs::weakly_canonical(fs::path(std::wstring(buffer, length)), ec);
    const auto wanted = fs::weakly_canonical(expected, ec);
    return !ec && actual == wanted;
}
#endif

} // namespace

int main() {
    const fs::path base =
            fs::temp_directory_path() /
            ("ds_jolt_cold_" + std::to_string(
#if defined(_WIN32)
                    static_cast<unsigned long>(GetCurrentProcessId())
#else
                    static_cast<unsigned long>(::getpid())
#endif
                    ));
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);
    const fs::path backend_src{DS_TEST_REAL_DJ_BACKEND};

#if defined(_WIN32)
#if defined(DS_TEST_REAL_JOLT)
    // 1. Missing co-located Jolt.dll fails cleanly even with a decoy on PATH.
    //    Runs first, while the process has zero preloaded Jolt.dll.
    {
        const fs::path pkg = base / "missing-jolt" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(copy_test_file(backend_src, pkg / "dj_backend.dll.pkg"));
        const fs::path decoy = base / "decoy";
        CHECK(copy_test_file(fs::path{DS_TEST_REAL_JOLT}, decoy / "Jolt.dll"));

        wchar_t old_path[32768] = {};
        const DWORD old_length =
                GetEnvironmentVariableW(L"PATH", old_path, static_cast<DWORD>(std::size(old_path)));
        const std::wstring new_path =
                decoy.wstring() + L";" + std::wstring(old_path, old_length < 32768 ? old_length : 0);
        CHECK(SetEnvironmentVariableW(L"PATH", new_path.c_str()) != 0);

        const DJApi* api = reinterpret_cast<const DJApi*>(0x1);
        void* handle = reinterpret_cast<void*>(0x1);
        std::string error;
        const bool loaded = physics_jolt_plugin::LoadBackendBesidePluginModule(
                pkg / "plugin_physics_jolt.dll", &api, &handle, error);
        CHECK(!loaded);
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(!error.empty());
        CHECK(fs::exists(pkg / "dj_backend.dll"));
        CHECK(!fs::exists(pkg / "Jolt.dll"));
        CHECK(GetModuleHandleW(L"Jolt.dll") == nullptr);

        if (old_length < 32768) {
            SetEnvironmentVariableW(L"PATH", std::wstring(old_path, old_length).c_str());
        }
    }
#endif

    // 2. Packaged-only plugin directory: both DLLs are materialized from ".pkg".
    {
        const fs::path pkg = base / "cold" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(copy_test_file(backend_src, pkg / "dj_backend.dll.pkg"));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(copy_test_file(fs::path{DS_TEST_REAL_JOLT}, pkg / "Jolt.dll.pkg"));
#endif
        CHECK(!fs::exists(pkg / "dj_backend.dll"));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(!fs::exists(pkg / "Jolt.dll"));
        CHECK(GetModuleHandleW(L"Jolt.dll") == nullptr);
#endif
        CHECK(GetModuleHandleW(L"dj_backend.dll") == nullptr);

        const DJApi* api = nullptr;
        void* handle = nullptr;
        std::string error;
        const bool loaded = physics_jolt_plugin::LoadBackendBesidePluginModule(
                pkg / "plugin_physics_jolt.dll", &api, &handle, error);
        if (!loaded) {
            std::fprintf(stderr, "cold packaged load failed: %s\n", error.c_str());
        }
        CHECK(loaded);
        CHECK(api != nullptr);
        CHECK(handle != nullptr);
        CHECK(fs::is_regular_file(pkg / "dj_backend.dll"));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(fs::is_regular_file(pkg / "Jolt.dll"));
        CHECK(module_loaded_from(L"Jolt.dll", pkg / "Jolt.dll"));
#endif
        close_backend(handle);
#if defined(DS_TEST_REAL_JOLT)
        CHECK(GetModuleHandleW(L"Jolt.dll") == nullptr);
#endif
        CHECK(GetModuleHandleW(L"dj_backend.dll") == nullptr);
    }
#else
    // Linux: plain .so layout beside the plugin module.
#if defined(DS_TEST_REAL_JOLT)
    // 1. Missing sibling libJolt.so fails closed even with a decoy on
    //    LD_LIBRARY_PATH. Runs first, while no Jolt image is loaded.
    {
        const fs::path pkg = base / "linux-missing-jolt" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(copy_test_file(backend_src, pkg / backend_src.filename()));
        const fs::path decoy = base / "linux-decoy";
        CHECK(copy_test_file(fs::path{DS_TEST_REAL_JOLT}, decoy / "libJolt.so"));

        const char* old_ld_path = std::getenv("LD_LIBRARY_PATH");
        const std::string saved_ld_path = old_ld_path ? old_ld_path : "";
        CHECK(::setenv("LD_LIBRARY_PATH", decoy.string().c_str(), 1) == 0);

        const DJApi* api = reinterpret_cast<const DJApi*>(0x1);
        void* handle = reinterpret_cast<void*>(0x1);
        std::string error;
        const bool loaded = physics_jolt_plugin::LoadBackendBesidePluginModule(
                pkg / "plugin_physics_jolt.so", &api, &handle, error);
        CHECK(!loaded);
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(error.find("missing sibling libJolt.so") != std::string::npos);
        CHECK(dlopen((decoy / "libJolt.so").string().c_str(), RTLD_NOW | RTLD_NOLOAD) ==
              nullptr);

        if (old_ld_path) {
            ::setenv("LD_LIBRARY_PATH", saved_ld_path.c_str(), 1);
        } else {
            ::unsetenv("LD_LIBRARY_PATH");
        }
    }
#endif

    // 2. FIFOs at the backend or Jolt filename are rejected immediately
    //    without blocking.
    {
        const fs::path pkg = base / "linux-fifo-backend" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(::mkfifo((pkg / backend_src.filename()).c_str(), 0600) == 0);
        const DJApi* api = nullptr;
        void* handle = nullptr;
        std::string error;
        const bool loaded = physics_jolt_plugin::LoadBackendBesidePluginModule(
                pkg / "plugin_physics_jolt.so", &api, &handle, error);
        CHECK(!loaded);
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(!error.empty());
    }
    {
        const fs::path pkg = base / "linux-fifo-jolt" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(copy_test_file(backend_src, pkg / backend_src.filename()));
        CHECK(::mkfifo((pkg / "libJolt.so").c_str(), 0600) == 0);
        const DJApi* api = nullptr;
        void* handle = nullptr;
        std::string error;
        const bool loaded = physics_jolt_plugin::LoadBackendBesidePluginModule(
                pkg / "plugin_physics_jolt.so", &api, &handle, error);
        CHECK(!loaded);
        CHECK(api == nullptr);
        CHECK(handle == nullptr);
        CHECK(!error.empty());
    }

    // 3. Co-located libdj_backend.so + libJolt.so loads successfully.
    {
        const fs::path pkg = base / "linux" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(copy_test_file(backend_src, pkg / backend_src.filename()));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(copy_test_file(fs::path{DS_TEST_REAL_JOLT}, pkg / "libJolt.so"));
#endif
        CHECK(dlopen(backend_src.c_str(), RTLD_NOW | RTLD_NOLOAD) == nullptr);
        const DJApi* api = nullptr;
        void* handle = nullptr;
        std::string error;
        const bool loaded = physics_jolt_plugin::LoadBackendBesidePluginModule(
                pkg / "plugin_physics_jolt.so", &api, &handle, error);
        if (!loaded) {
            std::fprintf(stderr, "cold linux load failed: %s\n", error.c_str());
        }
        CHECK(loaded);
        CHECK(api != nullptr);
        CHECK(handle != nullptr);
        close_backend(handle);
    }
#endif
    fs::remove_all(base, ec);
    if (g_failures == 0) {
        std::printf("physics_jolt cold plugin resolution tests passed\n");
        return 0;
    }
    std::fprintf(stderr, "%d physics_jolt cold check(s) failed\n", g_failures);
    return 1;
}
