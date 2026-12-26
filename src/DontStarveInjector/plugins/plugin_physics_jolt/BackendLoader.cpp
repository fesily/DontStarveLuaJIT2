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
#  include <algorithm>
#  include <cerrno>
#  include <cstdint>
#  include <cstring>
#  include <dlfcn.h>
#  include <fcntl.h>
#  include <limits>
#  include <string_view>
#  include <sys/stat.h>
#  include <unistd.h>
#  include <vector>
#  if defined(__linux__)
#    include <elf.h>
#    include <link.h>
#  endif
#endif

namespace physics_jolt_plugin {

namespace {

std::string win32_error_text(unsigned long code) {
    std::error_code ec(static_cast<int>(code), std::system_category());
    return ec.message();
}

struct LoadedBackendHandle {
    void* backend = nullptr;
    void* jolt = nullptr;
};

#if defined(_WIN32)
struct LibraryGuard {
    HMODULE handle = nullptr;
    explicit LibraryGuard(HMODULE value) : handle(value) {}
    LibraryGuard(const LibraryGuard&) = delete;
    LibraryGuard& operator=(const LibraryGuard&) = delete;
    ~LibraryGuard() {
        if (handle) FreeLibrary(handle);
    }
    void Reset(HMODULE value) {
        if (handle) FreeLibrary(handle);
        handle = value;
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
    void Reset(void* value) {
        if (handle) dlclose(handle);
        handle = value;
    }
    void* Release() {
        void* value = handle;
        handle = nullptr;
        return value;
    }
};
#endif

#if defined(_WIN32)
struct UniqueHandle {
    HANDLE handle = INVALID_HANDLE_VALUE;
    explicit UniqueHandle(HANDLE value = INVALID_HANDLE_VALUE) : handle(value) {}
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    ~UniqueHandle() {
        if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    }
    HANDLE get() const { return handle; }
    void reset(HANDLE value) {
        if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        handle = value;
    }
};
#else
struct UniqueFd {
    int fd = -1;
    explicit UniqueFd(int value = -1) : fd(value) {}
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;
    ~UniqueFd() {
        if (fd >= 0) ::close(fd);
    }
    void reset(int value) {
        if (fd >= 0) ::close(fd);
        fd = value;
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

#if defined(__linux__)
struct LoadedJoltScan {
    dev_t dev = 0;
    ino_t ino = 0;
    bool conflicting = false;
};

int scan_loaded_jolt(struct dl_phdr_info *info, size_t, void *data) {
    auto *scan = static_cast<LoadedJoltScan *>(data);
    if (!info->dlpi_name || info->dlpi_name[0] == '\0') return 0;
    const std::string_view name(info->dlpi_name);
    const size_t slash = name.find_last_of('/');
    const std::string_view base = slash == std::string_view::npos ? name : name.substr(slash + 1);
    if (base != kJoltFileName) return 0;
    struct stat st{};
    if (::stat(info->dlpi_name, &st) != 0 || st.st_dev != scan->dev || st.st_ino != scan->ino) {
        scan->conflicting = true;
        return 1;
    }
    return 0;
}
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

#if defined(__linux__)
bool pread_exact(int fd, void* buffer, size_t length, off_t offset) {
    auto* bytes = static_cast<char*>(buffer);
    size_t done = 0;
    while (done < length) {
        const ssize_t count =
                ::pread(fd, bytes + done, length - done, offset + static_cast<off_t>(done));
        if (count < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (count == 0) return false;
        done += static_cast<size_t>(count);
    }
    return true;
}

bool add_overflow_u64(uint64_t a, uint64_t b, uint64_t& out) {
    if (a > std::numeric_limits<uint64_t>::max() - b) return true;
    out = a + b;
    return false;
}

bool mul_overflow_u64(uint64_t a, uint64_t b, uint64_t& out) {
    if (a != 0 && b > std::numeric_limits<uint64_t>::max() / a) return true;
    out = a * b;
    return false;
}

// Report whether the ELF shared object behind `fd` carries a DT_NEEDED entry
// equal to `soname`. Uses the loader-authoritative PT_DYNAMIC and PT_LOAD
// program headers, not section headers. Conservative: any malformed, truncated
// or unterminated dynamic data returns true so a dependency can never be
// silently resolved from outside the pinned plugin directory.
bool elf_fd_needs_library(int fd, std::string_view soname) {
    constexpr uint64_t kMaxOffT = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
    constexpr uint64_t kMaxDynamicBytes = 16u * 1024u * 1024u;
    constexpr uint64_t kMaxStrtabBytes = 16u * 1024u * 1024u;
    struct stat file_st{};
    if (::fstat(fd, &file_st) != 0 || !S_ISREG(file_st.st_mode) || file_st.st_size < 0) {
        return true;
    }
    const uint64_t file_size = static_cast<uint64_t>(file_st.st_size);
    if (file_size < sizeof(Elf64_Ehdr)) return true;

    Elf64_Ehdr header{};
    if (!pread_exact(fd, &header, sizeof(header), 0)) return true;
    if (header.e_ident[EI_MAG0] != ELFMAG0 || header.e_ident[EI_MAG1] != ELFMAG1 ||
        header.e_ident[EI_MAG2] != ELFMAG2 || header.e_ident[EI_MAG3] != ELFMAG3 ||
        header.e_ident[EI_CLASS] != ELFCLASS64 || header.e_ident[EI_DATA] != ELFDATA2LSB) {
        return true;
    }
    if (header.e_phentsize != sizeof(Elf64_Phdr) || header.e_phnum == 0 ||
        header.e_phnum > 1024) {
        return true;
    }
    const uint64_t phnum = header.e_phnum;
    uint64_t ph_table_size = 0;
    if (mul_overflow_u64(phnum, sizeof(Elf64_Phdr), ph_table_size)) return true;
    uint64_t ph_end = 0;
    if (add_overflow_u64(header.e_phoff, ph_table_size, ph_end)) return true;
    if (ph_end > file_size || ph_end > kMaxOffT) return true;
    std::vector<Elf64_Phdr> phdrs(static_cast<size_t>(phnum));
    if (!pread_exact(fd, phdrs.data(), static_cast<size_t>(ph_table_size),
                     static_cast<off_t>(header.e_phoff))) {
        return true;
    }

    const Elf64_Phdr* dynamic_phdr = nullptr;
    size_t dynamic_count = 0;
    std::vector<Elf64_Phdr> load_segments;
    for (const auto& phdr : phdrs) {
        if (phdr.p_type == PT_DYNAMIC) {
            dynamic_phdr = &phdr;
            ++dynamic_count;
        } else if (phdr.p_type == PT_LOAD) {
            load_segments.push_back(phdr);
        }
    }
    if (dynamic_count != 1 || dynamic_phdr == nullptr) return true;
    if (dynamic_phdr->p_filesz == 0 || dynamic_phdr->p_filesz % sizeof(Elf64_Dyn) != 0 ||
        dynamic_phdr->p_filesz > kMaxDynamicBytes) {
        return true;
    }
    uint64_t dynamic_end = 0;
    if (add_overflow_u64(dynamic_phdr->p_offset, dynamic_phdr->p_filesz, dynamic_end)) {
        return true;
    }
    if (dynamic_end > file_size || dynamic_end > kMaxOffT) return true;

    auto vaddr_to_offset = [&load_segments, file_size](uint64_t vaddr, uint64_t size,
                                                       uint64_t& out_off) -> bool {
        for (const auto& seg : load_segments) {
            if (vaddr < seg.p_vaddr) continue;
            const uint64_t delta = vaddr - seg.p_vaddr;
            if (delta > seg.p_filesz) continue;
            if (size > seg.p_filesz - delta) continue;
            uint64_t start = 0;
            if (add_overflow_u64(seg.p_offset, delta, start)) continue;
            uint64_t end = 0;
            if (add_overflow_u64(start, size, end)) continue;
            if (end > file_size) continue;
            out_off = start;
            return true;
        }
        return false;
    };

    const size_t dynamic_count_entries =
            static_cast<size_t>(dynamic_phdr->p_filesz / sizeof(Elf64_Dyn));
    std::vector<Elf64_Dyn> entries(dynamic_count_entries);
    if (!pread_exact(fd, entries.data(), static_cast<size_t>(dynamic_phdr->p_filesz),
                     static_cast<off_t>(dynamic_phdr->p_offset))) {
        return true;
    }

    bool has_strtab = false;
    uint64_t strtab_vaddr = 0;
    bool has_strsz = false;
    uint64_t strsz = 0;
    bool saw_dt_null = false;
    std::vector<uint64_t> needed_offsets;
    for (const auto& entry : entries) {
        if (entry.d_tag == DT_NULL) {
            saw_dt_null = true;
            break;
        }
        if (entry.d_tag == DT_STRTAB) {
            has_strtab = true;
            strtab_vaddr = entry.d_un.d_ptr;
        } else if (entry.d_tag == DT_STRSZ) {
            has_strsz = true;
            strsz = entry.d_un.d_val;
        } else if (entry.d_tag == DT_NEEDED) {
            needed_offsets.push_back(entry.d_un.d_val);
        }
    }
    if (!saw_dt_null) return true;
    if (needed_offsets.empty()) return false;
    if (!has_strtab || !has_strsz || strsz == 0 || strsz > kMaxStrtabBytes) return true;

    uint64_t strtab_off = 0;
    if (!vaddr_to_offset(strtab_vaddr, strsz, strtab_off)) return true;
    if (strtab_off > kMaxOffT) return true;
    std::vector<char> strtab(static_cast<size_t>(strsz));
    if (!pread_exact(fd, strtab.data(), static_cast<size_t>(strsz),
                     static_cast<off_t>(strtab_off))) {
        return true;
    }
    for (const uint64_t offset : needed_offsets) {
        if (offset >= strsz) return true;
        const char* begin = strtab.data() + offset;
        const size_t remaining = static_cast<size_t>(strsz - offset);
        const void* nul = std::memchr(begin, '\0', remaining);
        if (!nul) return true;
        const size_t length = static_cast<const char*>(nul) - begin;
        if (std::string_view(begin, length) == soname) return true;
    }
    return false;
}
#endif

#if defined(_WIN32)
bool win_inspect_handle(HANDLE handle, bool want_directory, BY_HANDLE_FILE_INFORMATION& info) {
    if (handle == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    return ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == want_directory;
}

bool win_same_identity(const BY_HANDLE_FILE_INFORMATION& a,
                       const BY_HANDLE_FILE_INFORMATION& b) {
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
           a.nFileIndexHigh == b.nFileIndexHigh && a.nFileIndexLow == b.nFileIndexLow;
}
#endif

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
    const std::filesystem::path plugin_dir =
            path.parent_path().empty() ? std::filesystem::path(".") : path.parent_path();
    // POSIX co-located Jolt dependency (gained on Linux only; null elsewhere).
    LibraryGuard jolt_guard(nullptr);

#if defined(_WIN32)
    // Pin the plugin directory and the verified module files open across
    // LoadLibraryExW: sharing read only blocks rename/delete/write while still
    // letting the loader map the image read-only.
    UniqueHandle dir_handle{CreateFileW(
            plugin_dir.wstring().c_str(),
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    BY_HANDLE_FILE_INFORMATION dir_info{};
    if (!win_inspect_handle(dir_handle.get(), true, dir_info)) {
        error = "cannot pin plugin directory: " + ds::util::path_to_utf8(plugin_dir);
        return false;
    }
    UniqueHandle backend_handle{CreateFileW(path.wstring().c_str(), GENERIC_READ, FILE_SHARE_READ,
                                            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT,
                                            nullptr)};
    BY_HANDLE_FILE_INFORMATION backend_info{};
    if (!win_inspect_handle(backend_handle.get(), false, backend_info)) {
        error = "cannot open backend file: " + ds::util::path_to_utf8(path);
        return false;
    }
    UniqueHandle jolt_handle;
    const auto jolt_path = plugin_dir / std::filesystem::path(kJoltFileName);
    if (path_is_link(jolt_path)) {
        error = "refusing symbolic link or reparse point dependency: " +
                ds::util::path_to_utf8(jolt_path);
        return false;
    }
    std::error_code jolt_ec;
    if (std::filesystem::exists(jolt_path, jolt_ec)) {
        jolt_handle.reset(CreateFileW(jolt_path.wstring().c_str(), GENERIC_READ, FILE_SHARE_READ,
                                      nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT,
                                      nullptr));
        BY_HANDLE_FILE_INFORMATION jolt_info{};
        if (!win_inspect_handle(jolt_handle.get(), false, jolt_info)) {
            error = "cannot pin co-located dependency: " + ds::util::path_to_utf8(jolt_path);
            return false;
        }
    }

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
    std::wstring module_path(32768, L'\0');
    const DWORD module_len =
            GetModuleFileNameW(guard.handle, module_path.data(),
                               static_cast<DWORD>(module_path.size()));
    if (module_len == 0 || module_len >= module_path.size()) {
        error = "cannot resolve loaded backend path for " + ds::util::path_to_utf8(path);
        return false;
    }
    module_path.resize(module_len);
    UniqueHandle loaded_handle{CreateFileW(
            module_path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    BY_HANDLE_FILE_INFORMATION loaded_info{};
    if (!win_inspect_handle(loaded_handle.get(), false, loaded_info) ||
        !win_same_identity(loaded_info, backend_info)) {
        error = "loaded backend identity mismatch for " + ds::util::path_to_utf8(path);
        return false;
    }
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
    UniqueFd dir_fd{::open(plugin_dir.c_str(),
                           O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat dir_st{};
    if (dir_fd.fd < 0 || ::fstat(dir_fd.fd, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
        error = "cannot pin plugin directory: " + ds::util::path_to_utf8(plugin_dir);
        return false;
    }
    const std::string backend_name = path.filename().native();
    UniqueFd backend_fd{::openat(dir_fd.fd, backend_name.c_str(),
                                 O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (backend_fd.fd < 0) {
        const int open_errno = errno;
        error = (open_errno == ELOOP ? "refusing symbolic link backend: "
                                     : "cannot open backend file: ") +
                ds::util::path_to_utf8(path);
        return false;
    }
    struct stat backend_st{};
    if (::fstat(backend_fd.fd, &backend_st) != 0) {
        error = "cannot inspect backend file: " + ds::util::path_to_utf8(path);
        return false;
    }
    if (!S_ISREG(backend_st.st_mode)) {
        error = "refusing non-regular backend file: " + ds::util::path_to_utf8(path);
        return false;
    }
    // Pin the co-located Jolt dependency (when shipped) through the same
    // directory descriptor before any dlopen: a symlinked or non-regular
    // libJolt is rejected outright and never resolved by pathname.
    UniqueFd jolt_fd{::openat(dir_fd.fd, kJoltFileName,
                              O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat jolt_st{};
    if (jolt_fd.fd < 0) {
        const int open_errno = errno;
        if (open_errno != ENOENT) {
            error = (open_errno == ELOOP
                             ? "refusing symbolic link or non-regular libJolt: "
                             : "cannot open co-located dependency: ") +
                    ds::util::path_to_utf8(plugin_dir / std::filesystem::path(kJoltFileName));
            return false;
        }
#  if defined(__linux__)
        // libdj_backend dynamically links libJolt: a missing sibling must fail
        // closed before dlopen instead of letting LD_LIBRARY_PATH or a preloaded
        // SONAME satisfy DT_NEEDED from outside the plugin directory.
        if (elf_fd_needs_library(backend_fd.fd, kJoltFileName)) {
            error = "missing sibling " + std::string(kJoltFileName) + " in " +
                    ds::util::path_to_utf8(plugin_dir);
            return false;
        }
#  endif
    } else {
        if (::fstat(jolt_fd.fd, &jolt_st) != 0 || !S_ISREG(jolt_st.st_mode)) {
            error = "refusing non-regular co-located dependency: " +
                    ds::util::path_to_utf8(plugin_dir / std::filesystem::path(kJoltFileName));
            return false;
        }
    }
#  if defined(__linux__)
    // Load both images through the kernel-pinned descriptors: no pathname
    // lookup happens between the openat verification and dlopen.
    if (jolt_fd.fd >= 0) {
        // A second libJolt.so with a different inode would interpose its
        // symbols over the already-loaded copy and unmap them on dlclose.
        void* existing_jolt = dlopen(kJoltFileName, RTLD_NOW | RTLD_NOLOAD);
        if (existing_jolt != nullptr) {
            LibraryGuard existing_guard(existing_jolt);
            struct link_map* existing_map = nullptr;
            struct stat existing_st{};
            const bool inspected =
                    dlinfo(existing_jolt, RTLD_DI_LINKMAP, &existing_map) == 0 &&
                    existing_map != nullptr && existing_map->l_name != nullptr &&
                    existing_map->l_name[0] != '\0' &&
                    ::stat(existing_map->l_name, &existing_st) == 0;
            if (!inspected || existing_st.st_dev != jolt_st.st_dev ||
                existing_st.st_ino != jolt_st.st_ino) {
                error = "refusing to load conflicting libJolt.so: another instance is already loaded in process";
                return false;
            }
            // Same inode: reuse the loaded library and hold only the
            // RTLD_NOLOAD refcount bump, released by UnloadBackendHandle.
            jolt_guard.Reset(existing_guard.Release());
        } else {
            LoadedJoltScan scan{jolt_st.st_dev, jolt_st.st_ino, false};
            ::dl_iterate_phdr(scan_loaded_jolt, &scan);
            if (scan.conflicting) {
                error = "refusing to load conflicting libJolt.so: another instance is already loaded in process";
                return false;
            }
            const std::string jolt_proc = "/proc/self/fd/" + std::to_string(jolt_fd.fd);
            void* jolt_raw = dlopen(jolt_proc.c_str(), RTLD_NOW | RTLD_GLOBAL);
            if (!jolt_raw) {
                const char* last = dlerror();
                error = last ? last : "dlopen failed for co-located libJolt";
                return false;
            }
            jolt_guard.Reset(jolt_raw);
        }
    }
    const std::string backend_proc = "/proc/self/fd/" + std::to_string(backend_fd.fd);
    void* raw_handle = dlopen(backend_proc.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!raw_handle) {
        const char* last = dlerror();
        error = last ? last : "dlopen failed";
        return false;
    }
    LibraryGuard guard(raw_handle);
    struct link_map* loaded_map = nullptr;
    if (dlinfo(guard.handle, RTLD_DI_LINKMAP, &loaded_map) != 0 || loaded_map == nullptr ||
        loaded_map->l_name == nullptr || loaded_map->l_name[0] == '\0') {
        error = "cannot resolve loaded backend path for " + ds::util::path_to_utf8(path);
        return false;
    }
    struct stat loaded_st{};
    if (::stat(loaded_map->l_name, &loaded_st) != 0 ||
        loaded_st.st_dev != backend_st.st_dev || loaded_st.st_ino != backend_st.st_ino) {
        error = "loaded backend identity mismatch for " + ds::util::path_to_utf8(path);
        return false;
    }
#  else
    void* raw_handle = dlopen(path.native().c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!raw_handle) {
        const char* last = dlerror();
        error = last ? last : "dlopen failed";
        return false;
    }
    LibraryGuard guard(raw_handle);
#  endif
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
    if (handle_out) {
        auto* loaded = new LoadedBackendHandle{};
        loaded->backend = guard.Release();
        loaded->jolt = jolt_guard.Release();
        *handle_out = loaded;
    }
    return true;
}

void UnloadBackendHandle(void* handle) {
    if (!handle) return;
    auto* loaded = static_cast<LoadedBackendHandle*>(handle);
#if defined(_WIN32)
    if (loaded->backend) FreeLibrary(static_cast<HMODULE>(loaded->backend));
    if (loaded->jolt) FreeLibrary(static_cast<HMODULE>(loaded->jolt));
#else
    if (loaded->backend) dlclose(loaded->backend);
    if (loaded->jolt) dlclose(loaded->jolt);
#endif
    delete loaded;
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
