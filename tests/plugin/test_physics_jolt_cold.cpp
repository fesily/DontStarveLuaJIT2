// Cold-process check for plugin_physics_jolt's private backend resolution:
// the test executable is not linked to dj_backend or Jolt, so LoadBackend
// exercises a real LoadLibrary/dlopen of the sibling backend. On Windows the
// plugin directory ships only ".pkg" twins and the canonical DLLs must be
// materialized there; a missing Jolt.dll must fail cleanly even when a decoy
// Jolt.dll sits on PATH (no fallback to the process search path).
#include "BackendLoader.hpp"
#include "backend_api.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#else
#  include <cerrno>
#  include <cstring>
#  include <dlfcn.h>
#  include <sys/stat.h>
#  include <sys/wait.h>
#  include <unistd.h>
#  if defined(__linux__)
#    include <elf.h>
#  endif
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

#if defined(__linux__)
// Append a zeroed dynamic table and redirect only PT_DYNAMIC.p_offset at it,
// leaving p_vaddr pointing at the real DT_NEEDED table. The old offset-based
// parser would accept the decoy and let LD_LIBRARY_PATH satisfy DT_NEEDED.
bool redirect_pt_dynamic_offset(const fs::path& elf_path, uint64_t& appended_offset) {
    std::FILE* file = std::fopen(elf_path.string().c_str(), "r+b");
    if (!file) return false;
    bool ok = false;
    Elf64_Ehdr ehdr{};
    if (std::fread(&ehdr, 1, sizeof(ehdr), file) == sizeof(ehdr) &&
        ehdr.e_ident[EI_MAG0] == ELFMAG0 && ehdr.e_ident[EI_MAG1] == ELFMAG1 &&
        ehdr.e_ident[EI_MAG2] == ELFMAG2 && ehdr.e_ident[EI_MAG3] == ELFMAG3 &&
        ehdr.e_ident[EI_CLASS] == ELFCLASS64 && ehdr.e_phentsize == sizeof(Elf64_Phdr) &&
        ehdr.e_phnum > 0) {
        std::vector<Elf64_Phdr> phdrs(ehdr.e_phnum);
        if (std::fseek(file, static_cast<long>(ehdr.e_phoff), SEEK_SET) == 0 &&
            std::fread(phdrs.data(), sizeof(Elf64_Phdr), phdrs.size(), file) == phdrs.size()) {
            for (size_t i = 0; i < phdrs.size(); ++i) {
                if (phdrs[i].p_type != PT_DYNAMIC) continue;
                const uint64_t block = phdrs[i].p_filesz >= sizeof(Elf64_Dyn) &&
                                                      phdrs[i].p_filesz % sizeof(Elf64_Dyn) == 0
                                              ? phdrs[i].p_filesz
                                              : sizeof(Elf64_Dyn);
                if (std::fseek(file, 0, SEEK_END) == 0) {
                    const long end = std::ftell(file);
                    if (end >= 0) {
                        appended_offset = static_cast<uint64_t>(end);
                        std::vector<char> zeros(static_cast<size_t>(block), 0);
                        if (std::fwrite(zeros.data(), 1, zeros.size(), file) == zeros.size()) {
                            phdrs[i].p_offset = appended_offset;
                            const long phdr_pos =
                                    static_cast<long>(ehdr.e_phoff + i * sizeof(Elf64_Phdr));
                            if (std::fseek(file, phdr_pos, SEEK_SET) == 0 &&
                                std::fwrite(&phdrs[i], sizeof(Elf64_Phdr), 1, file) == 1) {
                                ok = true;
                            }
                        }
                    }
                }
                break;
            }
        }
    }
    std::fclose(file);
    return ok;
}
#endif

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

int main(int argc, char** argv) {
#if defined(__linux__)
    // Child mode: glibc already processed LD_LIBRARY_PATH=<decoy_dir> at
    // startup, so the parent proves the PT_DYNAMIC guard blocks fallback even
    // when the dynamic loader's live search path contains a decoy libJolt.so.
    if (argc >= 3 && std::string_view(argv[1]) == "--child-missing-jolt") {
        const fs::path pkg = argv[2];
        const DJApi* api = reinterpret_cast<const DJApi*>(0x1);
        void* handle = reinterpret_cast<void*>(0x1);
        std::string error;
        const bool loaded = physics_jolt_plugin::LoadBackendBesidePluginModule(
                pkg / "plugin_physics_jolt.so", &api, &handle, error);
        if (loaded) {
            std::fprintf(stderr, "child unexpectedly loaded backend via decoy libJolt.so\n");
            return 2;
        }
        if (api != nullptr || handle != nullptr) return 3;
        if (error.find("libJolt.so") == std::string::npos) {
            std::fprintf(stderr, "child error did not name libJolt.so: %s\n", error.c_str());
            return 4;
        }
        return 0;
    }
    if (argc >= 3 && std::string_view(argv[1]) == "--child-cold-load") {
        const fs::path pkg = argv[2];
        const DJApi* api = nullptr;
        void* handle = nullptr;
        std::string error;
        const bool loaded = physics_jolt_plugin::LoadBackendBesidePluginModule(
                pkg / "plugin_physics_jolt.so", &api, &handle, error);
        if (!loaded || api == nullptr || handle == nullptr) {
            std::fprintf(stderr, "child cold load failed: %s\n", error.c_str());
            return 5;
        }
        close_backend(handle);
        return 0;
    }
    if (argc >= 4 && std::string_view(argv[1]) == "--child-fd-reuse") {
        const fs::path pkg_a = argv[2];
        const fs::path pkg_b = argv[3];
        const DJApi* api_a = nullptr;
        void* handle_a = nullptr;
        std::string error_a;
        if (!physics_jolt_plugin::LoadBackendBesidePluginModule(
                    pkg_a / "plugin_physics_jolt.so", &api_a, &handle_a, error_a) ||
            api_a == nullptr || handle_a == nullptr) {
            std::fprintf(stderr, "child pkg_a load failed: %s\n", error_a.c_str());
            return 6;
        }
        const DJApi* api_b = reinterpret_cast<const DJApi*>(0x1);
        void* handle_b = reinterpret_cast<void*>(0x1);
        std::string error_b;
        const bool loaded_b = physics_jolt_plugin::LoadBackendBesidePluginModule(
                pkg_b / "plugin_physics_jolt.so", &api_b, &handle_b, error_b);
        if (loaded_b) {
            std::fprintf(stderr, "child unexpectedly loaded conflicting pkg_b\n");
            close_backend(handle_b);
            close_backend(handle_a);
            return 7;
        }
        if (api_b != nullptr || handle_b != nullptr) return 8;
        if (error_b.find("conflicting") == std::string::npos &&
            error_b.find("already loaded") == std::string::npos) {
            std::fprintf(stderr, "child pkg_b error did not report conflict: %s\n",
                         error_b.c_str());
            close_backend(handle_a);
            return 9;
        }
        const DJApi* api_a2 = nullptr;
        void* handle_a2 = nullptr;
        std::string error_a2;
        if (!physics_jolt_plugin::LoadBackendBesidePluginModule(
                    pkg_a / "plugin_physics_jolt.so", &api_a2, &handle_a2, error_a2) ||
            api_a2 == nullptr || handle_a2 == nullptr) {
            std::fprintf(stderr, "child pkg_a reload failed: %s\n", error_a2.c_str());
            close_backend(handle_a);
            return 10;
        }
        close_backend(handle_a2);
        close_backend(handle_a);
        return 0;
    }
#else
    (void)argc;
    (void)argv;
#endif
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
    // 1. Missing sibling libJolt.so fails closed even with a decoy libJolt.so
    //    on LD_LIBRARY_PATH. The check runs in a freshly exec'd child so glibc
    //    has the decoy in its startup search path, not just the C environment.
    {
        const fs::path pkg = base / "linux-missing-jolt" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(copy_test_file(backend_src, pkg / backend_src.filename()));
        const fs::path decoy = base / "linux-decoy";
        CHECK(copy_test_file(fs::path{DS_TEST_REAL_JOLT}, decoy / "libJolt.so"));
        CHECK(!fs::exists(pkg / "libJolt.so"));

        const std::string exe = "/proc/self/exe";
        const std::string pkg_arg = pkg.string();
        const std::string decoy_ld_path = decoy.string();
        const pid_t pid = ::fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            if (::setenv("LD_LIBRARY_PATH", decoy_ld_path.c_str(), 1) != 0) ::_exit(125);
            char* const child_argv[] = {const_cast<char*>(exe.c_str()),
                                        const_cast<char*>("--child-missing-jolt"),
                                        const_cast<char*>(pkg_arg.c_str()), nullptr};
            ::execv(exe.c_str(), child_argv);
            ::_exit(126);
        }
        if (pid > 0) {
            int status = 0;
            const pid_t waited = ::waitpid(pid, &status, 0);
            if (waited != pid) std::fprintf(stderr, "waitpid failed: %s\n", std::strerror(errno));
            CHECK(waited == pid);
            CHECK(WIFEXITED(status));
            if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
                std::fprintf(stderr, "child missing-jolt check exited %d\n",
                             WEXITSTATUS(status));
            }
            if (WIFEXITED(status)) CHECK(WEXITSTATUS(status) == 0);
        }
    }

    // 1b. A redirected PT_DYNAMIC.p_offset pointing at an appended DT_NULL
    //     block must not hide the real DT_NEEDED: the p_vaddr-mapped dynamic
    //     table still requires the sibling libJolt.so and fails closed even
    //     when a decoy libJolt.so is on LD_LIBRARY_PATH.
    {
        const fs::path pkg =
                base / "linux-redirected-dynamic" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        const fs::path backend_copy = pkg / backend_src.filename();
        CHECK(copy_test_file(backend_src, backend_copy));
        CHECK(!fs::exists(pkg / "libJolt.so"));
        uint64_t decoy_offset = 0;
        CHECK(redirect_pt_dynamic_offset(backend_copy, decoy_offset));
        const fs::path decoy = base / "linux-redirected-decoy";
        CHECK(copy_test_file(fs::path{DS_TEST_REAL_JOLT}, decoy / "libJolt.so"));

        const std::string exe = "/proc/self/exe";
        const std::string pkg_arg = pkg.string();
        const std::string decoy_ld_path = decoy.string();
        const pid_t pid = ::fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            if (::setenv("LD_LIBRARY_PATH", decoy_ld_path.c_str(), 1) != 0) ::_exit(125);
            char* const child_argv[] = {const_cast<char*>(exe.c_str()),
                                        const_cast<char*>("--child-missing-jolt"),
                                        const_cast<char*>(pkg_arg.c_str()), nullptr};
            ::execv(exe.c_str(), child_argv);
            ::_exit(126);
        }
        if (pid > 0) {
            int status = 0;
            const pid_t waited = ::waitpid(pid, &status, 0);
            if (waited != pid) std::fprintf(stderr, "waitpid failed: %s\n", std::strerror(errno));
            CHECK(waited == pid);
            CHECK(WIFEXITED(status));
            if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
                std::fprintf(stderr, "child redirected-dynamic check exited %d\n",
                             WEXITSTATUS(status));
            }
            if (WIFEXITED(status)) CHECK(WEXITSTATUS(status) == 0);
        }
    }

    // 1c. Successive package loads through /proc/self/fd/N: once package A's
    //     handle is kept open, the fd path it was loaded from is closed and
    //     can be reused by package B. Loading package B's distinct-inode
    //     libJolt.so must fail as conflicting; reloading package A succeeds.
    {
        const fs::path pkg_a = base / "linux-fd-reuse-a" / "plugins" / "plugin_physics_jolt";
        const fs::path pkg_b = base / "linux-fd-reuse-b" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg_a, ec);
        fs::create_directories(pkg_b, ec);
        CHECK(copy_test_file(backend_src, pkg_a / backend_src.filename()));
        CHECK(copy_test_file(fs::path{DS_TEST_REAL_JOLT}, pkg_a / "libJolt.so"));
        CHECK(copy_test_file(backend_src, pkg_b / backend_src.filename()));
        CHECK(copy_test_file(fs::path{DS_TEST_REAL_JOLT}, pkg_b / "libJolt.so"));

        const std::string exe = "/proc/self/exe";
        const std::string pkg_a_arg = pkg_a.string();
        const std::string pkg_b_arg = pkg_b.string();
        const pid_t pid = ::fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            char* const child_argv[] = {const_cast<char*>(exe.c_str()),
                                        const_cast<char*>("--child-fd-reuse"),
                                        const_cast<char*>(pkg_a_arg.c_str()),
                                        const_cast<char*>(pkg_b_arg.c_str()), nullptr};
            ::execv(exe.c_str(), child_argv);
            ::_exit(126);
        }
        if (pid > 0) {
            int status = 0;
            const pid_t waited = ::waitpid(pid, &status, 0);
            if (waited != pid) std::fprintf(stderr, "waitpid failed: %s\n", std::strerror(errno));
            CHECK(waited == pid);
            CHECK(WIFEXITED(status));
            if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
                std::fprintf(stderr, "child fd-reuse check exited %d\n",
                             WEXITSTATUS(status));
            }
            if (WIFEXITED(status)) CHECK(WEXITSTATUS(status) == 0);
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

        // Bypass prepare_private_module so LoadBackendFile itself reaches
        // openat(..., O_NOFOLLOW | O_NONBLOCK) and the S_ISREG rejection.
        const DJApi* direct_api = reinterpret_cast<const DJApi*>(0x1);
        void* direct_handle = reinterpret_cast<void*>(0x1);
        std::string direct_error;
        const bool direct_loaded = physics_jolt_plugin::LoadBackendFile(
                pkg / backend_src.filename(), &direct_api, &direct_handle, direct_error);
        CHECK(!direct_loaded);
        CHECK(direct_api == nullptr);
        CHECK(direct_handle == nullptr);
        CHECK(direct_error.find("non-regular") != std::string::npos);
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

    // 3. Co-located libdj_backend.so + libJolt.so loads and unloads cleanly
    //    in a freshly exec'd child; exit code proves no crash at process exit.
    {
        const fs::path pkg = base / "linux" / "plugins" / "plugin_physics_jolt";
        fs::create_directories(pkg, ec);
        CHECK(copy_test_file(backend_src, pkg / backend_src.filename()));
#if defined(DS_TEST_REAL_JOLT)
        CHECK(copy_test_file(fs::path{DS_TEST_REAL_JOLT}, pkg / "libJolt.so"));
#endif
        CHECK(dlopen(backend_src.c_str(), RTLD_NOW | RTLD_NOLOAD) == nullptr);
        const std::string exe = "/proc/self/exe";
        const std::string pkg_arg = pkg.string();
        const pid_t pid = ::fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            char* const child_argv[] = {const_cast<char*>(exe.c_str()),
                                        const_cast<char*>("--child-cold-load"),
                                        const_cast<char*>(pkg_arg.c_str()), nullptr};
            ::execv(exe.c_str(), child_argv);
            ::_exit(126);
        }
        if (pid > 0) {
            int status = 0;
            const pid_t waited = ::waitpid(pid, &status, 0);
            if (waited != pid) std::fprintf(stderr, "waitpid failed: %s\n", std::strerror(errno));
            CHECK(waited == pid);
            CHECK(WIFEXITED(status));
            if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
                std::fprintf(stderr, "child cold-load check exited %d\n",
                             WEXITSTATUS(status));
            }
            if (WIFEXITED(status)) CHECK(WEXITSTATUS(status) == 0);
        }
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
