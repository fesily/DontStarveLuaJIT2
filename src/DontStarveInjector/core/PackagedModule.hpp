#pragma once
#include "ExternalPackFs.hpp"
#include "util/PathText.hpp"

// Workshop layout: the published item carries every module the game maps as
// "<canonical name>.pkg" (e.g. "Injector.dll.pkg"), never the canonical name
// itself. Steam updates the item by overwriting/deleting the files it published;
// a mapped image can be neither overwritten nor deleted (ERROR_SHARING_VIOLATION /
// ERROR_ACCESS_DENIED), so the mapped filename must not appear in the manifest.
//
// The runtime therefore materializes the canonical name from the ".pkg" twin
// immediately before LoadLibrary. Nothing is renamed away, nothing is left behind:
// the ".pkg" file stays the durable copy, and the canonical file is a local
// derivative that is refreshed by PE build stamp at every entry point — the twin is
// compared even when the canonical already exists, so replacing "<name>.pkg" alone
// (Steam item update, manual copy) is enough to ship a new build.
//
// A build-tree / zip-install layout has no ".pkg" twin at all: every entry point
// then returns the path unchanged.

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#  include <winternl.h>
#else
#  include <cerrno>
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

namespace ds::packaged {

inline constexpr const char *kPackageSuffix = ".pkg";
inline constexpr const char *kMaterializeTempSuffix = ".ds_materialize_tmp";

// "<canonical>" -> "<canonical>.pkg"
inline std::filesystem::path packaged_path(const std::filesystem::path &canonical) {
    std::filesystem::path p = canonical;
    p += kPackageSuffix; // path::operator+= appends to the native string (encoding-safe)
    return p;
}

inline std::filesystem::path materialize_temp_path(const std::filesystem::path &canonical) {
    std::filesystem::path p = canonical;
    p += kMaterializeTempSuffix;
    return p;
}

namespace detail {

inline bool is_regular(const std::filesystem::path &p) {
    std::error_code ec;
    return !p.empty() && std::filesystem::is_regular_file(p, ec);
}

struct ImageStamp {
    bool ok = false;
    std::uint32_t time_stamp = 0;
    std::uint32_t size_of_image = 0;
};

// PE TimeDateStamp + SizeOfImage: identical for the same link, different for any rebuild.
inline ImageStamp image_stamp(const std::filesystem::path &p) {
    ImageStamp stamp;
#if defined(_WIN32)
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        return stamp;
    }
    std::uint32_t lfanew = 0;
    in.seekg(0x3C);
    in.read(reinterpret_cast<char *>(&lfanew), sizeof(lfanew));
    if (!in) {
        return stamp;
    }
    char signature[4] = {};
    in.seekg(lfanew);
    in.read(signature, sizeof(signature));
    if (!in || std::memcmp(signature, "PE\0\0", 4) != 0) {
        return stamp;
    }
    std::uint32_t time_stamp = 0;
    // COFF file header: Machine (2), NumberOfSections (2), TimeDateStamp (4) — the stamp
    // sits at lfanew + 8, right behind the 4-byte "PE\0\0" signature.
    in.seekg(static_cast<std::streamoff>(lfanew) + 8);
    in.read(reinterpret_cast<char *>(&time_stamp), sizeof(time_stamp));
    if (!in) {
        return stamp;
    }
    // SizeOfImage sits 56 bytes into the optional header (same offset for PE32/PE32+).
    std::uint32_t size_of_image = 0;
    in.seekg(static_cast<std::streamoff>(lfanew) + 24 + 56);
    in.read(reinterpret_cast<char *>(&size_of_image), sizeof(size_of_image));
    if (!in) {
        return stamp;
    }
    stamp.ok = true;
    stamp.time_stamp = time_stamp;
    stamp.size_of_image = size_of_image;
#endif
    return stamp;
}

// Same build? PE stamp plus byte size when both files are PE, else byte size alone.
inline bool same_image(const std::filesystem::path &a, const std::filesystem::path &b) {
    std::error_code ec;
    const auto fa = std::filesystem::file_size(a, ec);
    if (ec) {
        return false;
    }
    std::error_code ec_b;
    const auto fb = std::filesystem::file_size(b, ec_b);
    if (ec_b || fa != fb) {
        return false;
    }
    const auto sa = image_stamp(a);
    const auto sb = image_stamp(b);
    if (sa.ok && sb.ok) {
        return sa.time_stamp == sb.time_stamp && sa.size_of_image == sb.size_of_image;
    }
    return true; // equal size is all we can compare for non-PE payloads
}

// A file that a copy was cut short on: a PE whose section table points past the end of
// the file, or an ELF whose program/section tables or PT_LOAD segments do. Other
// payloads cannot be validated here and are accepted.
inline bool looks_complete(const std::filesystem::path &p) {
#if defined(_WIN32)
    std::error_code ec;
    const auto total = std::filesystem::file_size(p, ec);
    if (ec) {
        return false;
    }
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        return false;
    }
    char mz[2] = {};
    in.read(mz, sizeof(mz));
    if (!in || mz[0] != 'M' || mz[1] != 'Z') {
        return true; // not a PE: nothing to validate
    }
    std::uint32_t lfanew = 0;
    in.seekg(0x3C);
    in.read(reinterpret_cast<char *>(&lfanew), sizeof(lfanew));
    const auto pe_head = static_cast<std::uint64_t>(lfanew) + 24;
    if (!in || pe_head > total) {
        return false;
    }
    char signature[4] = {};
    in.seekg(lfanew);
    in.read(signature, sizeof(signature));
    std::uint16_t n_sections = 0;
    in.seekg(static_cast<std::streamoff>(lfanew) + 6);
    in.read(reinterpret_cast<char *>(&n_sections), sizeof(n_sections));
    std::uint16_t opt_header = 0;
    in.seekg(static_cast<std::streamoff>(lfanew) + 20);
    in.read(reinterpret_cast<char *>(&opt_header), sizeof(opt_header));
    if (!in || std::memcmp(signature, "PE\0\0", 4) != 0 || n_sections == 0 || n_sections > 96) {
        return false;
    }
    const auto table = pe_head + opt_header;
    if (table + static_cast<std::uint64_t>(n_sections) * 40 > total) {
        return false;
    }
    for (std::uint16_t i = 0; i < n_sections; ++i) {
        std::uint32_t raw_size = 0;
        std::uint32_t raw_ptr = 0;
        in.seekg(static_cast<std::streamoff>(table) + i * 40 + 16);
        in.read(reinterpret_cast<char *>(&raw_size), sizeof(raw_size));
        in.read(reinterpret_cast<char *>(&raw_ptr), sizeof(raw_ptr));
        if (!in) {
            return false;
        }
        if (raw_size != 0 && static_cast<std::uint64_t>(raw_ptr) + raw_size > total) {
            return false; // truncated copy
        }
    }
    return true;
#else
    // ELF (Linux game/module images): every table and PT_LOAD segment must lie inside
    // the file, so a half-written copy cannot be published over a working module.
    std::error_code ec;
    const auto total = std::filesystem::file_size(p, ec);
    if (ec) {
        return false;
    }
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        return false;
    }
    const auto read_at = [&](std::uint64_t offset, void *dst, std::size_t len) {
        if (offset > total || len > total - offset) {
            return false;
        }
        in.clear();
        in.seekg(static_cast<std::streamoff>(offset));
        in.read(static_cast<char *>(dst), static_cast<std::streamsize>(len));
        return static_cast<bool>(in);
    };
    unsigned char ident[16] = {};
    if (!read_at(0, ident, sizeof(ident)) || ident[0] != 0x7f || ident[1] != 'E' ||
        ident[2] != 'L' || ident[3] != 'F') {
        return true; // not ELF (e.g. Mach-O): nothing to validate
    }
    if (ident[4] != 2 /* ELFCLASS64 */ || ident[5] != 1 /* ELFDATA2LSB */) {
        return true; // format we cannot validate here
    }
    std::uint64_t phoff = 0;
    std::uint64_t shoff = 0;
    std::uint16_t phentsize = 0;
    std::uint16_t phnum = 0;
    std::uint16_t shentsize = 0;
    std::uint16_t shnum = 0;
    if (!read_at(32, &phoff, sizeof(phoff)) || !read_at(40, &shoff, sizeof(shoff)) ||
        !read_at(54, &phentsize, sizeof(phentsize)) || !read_at(56, &phnum, sizeof(phnum)) ||
        !read_at(58, &shentsize, sizeof(shentsize)) || !read_at(60, &shnum, sizeof(shnum))) {
        return false;
    }
    if (phnum != 0 &&
        (phentsize < 56 || phoff > total ||
         static_cast<std::uint64_t>(phnum) * phentsize > total - phoff)) {
        return false;
    }
    for (std::uint16_t i = 0; i < phnum; ++i) {
        const auto base = phoff + static_cast<std::uint64_t>(i) * phentsize;
        std::uint32_t type = 0;
        std::uint64_t offset = 0;
        std::uint64_t filesz = 0;
        if (!read_at(base, &type, sizeof(type)) || !read_at(base + 8, &offset, sizeof(offset)) ||
            !read_at(base + 32, &filesz, sizeof(filesz))) {
            return false;
        }
        if (type == 1 /* PT_LOAD */ && (offset > total || filesz > total - offset)) {
            return false; // truncated copy
        }
    }
    if (shnum != 0 &&
        (shentsize < 64 || shoff > total ||
         static_cast<std::uint64_t>(shnum) * shentsize > total - shoff)) {
        return false;
    }
    return true;
#endif
}

// Unique scratch name: two processes materializing the same module must never write the
// same temp file (a shared temp can be promoted half-written by the other process).
inline std::filesystem::path unique_temp_path(const std::filesystem::path &canonical) {
    static std::atomic<unsigned> counter{0};
#if defined(_WIN32)
    const unsigned long pid = static_cast<unsigned long>(GetCurrentProcessId());
#else
    const unsigned long pid = static_cast<unsigned long>(::getpid());
#endif
    std::filesystem::path p = canonical;
    p += kMaterializeTempSuffix;
    p += "_" + std::to_string(pid) + "_" + std::to_string(counter.fetch_add(1));
    return p;
}

// Packaging is per platform: a Windows item ships "*.dll.pkg", a Linux one "*.so.pkg".
// Foreign-platform leftovers must not make this platform's tree look packaged — that
// would delete this platform's canonical modules (there is no twin for them).
#if defined(_WIN32)
inline constexpr const char *kPlatformModuleSuffix = ".dll";
#elif defined(__APPLE__)
inline constexpr const char *kPlatformModuleSuffix = ".dylib";
#else
inline constexpr const char *kPlatformModuleSuffix = ".so";
#endif

inline bool ends_with(const std::string &value, const char *suffix) {
    const std::string tail{suffix};
    return value.size() >= tail.size() &&
           value.compare(value.size() - tail.size(), tail.size(), tail) == 0;
}

// True for "<name><platform module suffix>.pkg" (plus ".so.pkg" on Apple, whose
// loader falls back to .so).
inline bool is_platform_package_twin(const std::string &name) {
    if (!ends_with(name, kPackageSuffix)) {
        return false;
    }
    const auto canonical = name.substr(0, name.size() - std::string{kPackageSuffix}.size());
    if (ends_with(canonical, kPlatformModuleSuffix)) {
        return true;
    }
#if defined(__APPLE__)
    return ends_with(canonical, ".so");
#else
    return false;
#endif
}

// A single filename component (no separators, no drive/ADS colon, no NUL).
inline bool is_single_component_name(const std::string &name) {
    if (name.empty() || name == "." || name == "..") {
        return false;
    }
    for (const char c : name) {
        if (c == '/' || c == '\\' || c == ':' || c == '\0') {
            return false;
        }
    }
    return true;
}

// True for a symlink or Windows reparse point (junction/mount point). Never follow.
inline bool is_link_path(const std::filesystem::path &p) {
#if defined(_WIN32)
    const DWORD attrs = GetFileAttributesW(p.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return true;
    }
#endif
    std::error_code ec;
    const auto st = std::filesystem::symlink_status(p, ec);
    return !ec && std::filesystem::is_symlink(st);
}

#if !defined(_WIN32)
// RAII POSIX file descriptor: no error path can leak an fd.
struct UniqueFd {
    int fd = -1;
    UniqueFd() = default;
    explicit UniqueFd(int value) : fd(value) {}
    UniqueFd(const UniqueFd &) = delete;
    UniqueFd &operator=(const UniqueFd &) = delete;
    ~UniqueFd() { reset(); }
    int get() const { return fd; }
    void reset(int value = -1) {
        if (fd >= 0) {
            ::close(fd);
        }
        fd = value;
    }
    int release() {
        const int value = fd;
        fd = -1;
        return value;
    }
};
#endif

// Identity of a real directory (no symlink/reparse point followed).
inline ds::plugin::PackRootIdentity pack_root_identity_impl(const std::filesystem::path &root) {
    ds::plugin::PackRootIdentity id;
    if (root.empty()) {
        return id;
    }
#if defined(_WIN32)
    HANDLE handle = CreateFileW(root.c_str(), FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return id;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileInformationByHandle(handle, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        id.device = info.dwVolumeSerialNumber;
        id.file = (static_cast<std::uint64_t>(info.nFileIndexHigh) << 32) |
                  static_cast<std::uint64_t>(info.nFileIndexLow);
        id.valid = true;
    }
    CloseHandle(handle);
#else
    UniqueFd fd{::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (fd.get() < 0) {
        return id;
    }
    struct stat st{};
    if (::fstat(fd.get(), &st) == 0 && S_ISDIR(st.st_mode)) {
        id.device = static_cast<std::uint64_t>(st.st_dev);
        id.file = static_cast<std::uint64_t>(st.st_ino);
        id.valid = true;
    }
#endif
    return id;
}

#if defined(_WIN32)
inline bool win_read_at(HANDLE handle, std::uint64_t offset, void *dst, DWORD len) {
    LARGE_INTEGER pos{};
    pos.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(handle, pos, nullptr, FILE_BEGIN)) {
        return false;
    }
    DWORD got = 0;
    return ReadFile(handle, dst, len, &got, nullptr) && got == len;
}

inline bool win_size(HANDLE handle, std::uint64_t &size) {
    LARGE_INTEGER value{};
    if (!GetFileSizeEx(handle, &value) || value.QuadPart < 0) {
        return false;
    }
    size = static_cast<std::uint64_t>(value.QuadPart);
    return true;
}

inline bool win_image_stamp(HANDLE handle, ImageStamp &stamp) {
    stamp = {};
    std::uint32_t lfanew = 0;
    if (!win_read_at(handle, 0x3C, &lfanew, sizeof(lfanew))) {
        return false;
    }
    char signature[4] = {};
    if (!win_read_at(handle, lfanew, signature, sizeof(signature)) ||
        std::memcmp(signature, "PE\0\0", 4) != 0) {
        return false;
    }
    std::uint32_t time_stamp = 0;
    if (!win_read_at(handle, static_cast<std::uint64_t>(lfanew) + 8, &time_stamp,
                     sizeof(time_stamp))) {
        return false;
    }
    std::uint32_t size_of_image = 0;
    if (!win_read_at(handle, static_cast<std::uint64_t>(lfanew) + 24 + 56, &size_of_image,
                     sizeof(size_of_image))) {
        return false;
    }
    stamp.ok = true;
    stamp.time_stamp = time_stamp;
    stamp.size_of_image = size_of_image;
    return true;
}

inline bool same_image_handles(HANDLE a, HANDLE b) {
    std::uint64_t sa = 0;
    std::uint64_t sb = 0;
    if (!win_size(a, sa) || !win_size(b, sb) || sa != sb) {
        return false;
    }
    ImageStamp ia;
    ImageStamp ib;
    if (win_image_stamp(a, ia) && win_image_stamp(b, ib)) {
        return ia.time_stamp == ib.time_stamp && ia.size_of_image == ib.size_of_image;
    }
    return true;
}

inline bool looks_complete_win(HANDLE handle) {
    std::uint64_t total = 0;
    if (!win_size(handle, total)) {
        return false;
    }
    char mz[2] = {};
    if (!win_read_at(handle, 0, mz, sizeof(mz))) {
        return false;
    }
    if (mz[0] != 'M' || mz[1] != 'Z') {
        return true;
    }
    std::uint32_t lfanew = 0;
    if (!win_read_at(handle, 0x3C, &lfanew, sizeof(lfanew))) {
        return false;
    }
    const auto pe_head = static_cast<std::uint64_t>(lfanew) + 24;
    if (pe_head > total) {
        return false;
    }
    char signature[4] = {};
    if (!win_read_at(handle, lfanew, signature, sizeof(signature)) ||
        std::memcmp(signature, "PE\0\0", 4) != 0) {
        return false;
    }
    std::uint16_t n_sections = 0;
    std::uint16_t opt_header = 0;
    if (!win_read_at(handle, static_cast<std::uint64_t>(lfanew) + 6, &n_sections,
                     sizeof(n_sections)) ||
        !win_read_at(handle, static_cast<std::uint64_t>(lfanew) + 20, &opt_header,
                     sizeof(opt_header))) {
        return false;
    }
    if (n_sections == 0 || n_sections > 96) {
        return false;
    }
    const auto table = pe_head + opt_header;
    if (table + static_cast<std::uint64_t>(n_sections) * 40 > total) {
        return false;
    }
    for (std::uint16_t i = 0; i < n_sections; ++i) {
        std::uint32_t raw_size = 0;
        std::uint32_t raw_ptr = 0;
        const auto entry = table + static_cast<std::uint64_t>(i) * 40;
        if (!win_read_at(handle, entry + 16, &raw_size, sizeof(raw_size)) ||
            !win_read_at(handle, entry + 20, &raw_ptr, sizeof(raw_ptr))) {
            return false;
        }
        if (raw_size != 0 && static_cast<std::uint64_t>(raw_ptr) + raw_size > total) {
            return false;
        }
    }
    return true;
}

inline std::wstring win_final_guid_path(HANDLE handle) {
    const DWORD needed = GetFinalPathNameByHandleW(handle, nullptr, 0,
                                                   FILE_NAME_NORMALIZED | VOLUME_NAME_GUID);
    if (needed == 0) {
        return {};
    }
    std::wstring buffer(static_cast<std::size_t>(needed), L'\0');
    const DWORD written = GetFinalPathNameByHandleW(handle, buffer.data(), needed,
                                                    FILE_NAME_NORMALIZED | VOLUME_NAME_GUID);
    if (written == 0 || written >= needed) {
        return {};
    }
    buffer.resize(written);
    return buffer;
}

using NtCreateFileProc = LONG(NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                       PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG,
                                       PVOID, ULONG);

inline NtCreateFileProc nt_create_file() {
    static const NtCreateFileProc proc = []() -> NtCreateFileProc {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) {
            return nullptr;
        }
        return reinterpret_cast<NtCreateFileProc>(
                reinterpret_cast<void *>(GetProcAddress(ntdll, "NtCreateFile")));
    }();
    return proc;
}

inline bool nt_missing_status(LONG status) {
    // STATUS_OBJECT_NAME_NOT_FOUND / STATUS_NO_SUCH_FILE / STATUS_OBJECT_PATH_NOT_FOUND
    return status == static_cast<LONG>(0xC0000034u) ||
           status == static_cast<LONG>(0xC000000Fu) ||
           status == static_cast<LONG>(0xC000003Au);
}

// Open one child component strictly relative to `root` (no pathname lookup of the
// directory itself). Returns INVALID_HANDLE_VALUE and sets `status` on failure.
inline HANDLE win_open_relative(HANDLE root, const std::wstring &name, ACCESS_MASK access,
                                ULONG share, ULONG disposition, ULONG options, LONG &status) {
    status = static_cast<LONG>(0xC0000001u); // STATUS_UNSUCCESSFUL
    const NtCreateFileProc create = nt_create_file();
    if (!create || root == INVALID_HANDLE_VALUE || name.empty() || name.size() > 0x7FFFu) {
        return INVALID_HANDLE_VALUE;
    }
    UNICODE_STRING unicode{};
    unicode.Length = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    unicode.MaximumLength = static_cast<USHORT>(unicode.Length + sizeof(wchar_t));
    unicode.Buffer = const_cast<PWSTR>(name.c_str());
    OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = root;
    attributes.ObjectName = &unicode;
    attributes.Attributes = OBJ_CASE_INSENSITIVE;
    IO_STATUS_BLOCK io{};
    HANDLE handle = INVALID_HANDLE_VALUE;
    status = create(&handle, access | SYNCHRONIZE, &attributes, &io, nullptr,
                    disposition == FILE_CREATE ? FILE_ATTRIBUTE_NORMAL : 0, share, disposition,
                    options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
    if (status < 0) {
        return INVALID_HANDLE_VALUE;
    }
    return handle;
}

inline void win_unlink_open(HANDLE &handle) {
    if (handle == INVALID_HANDLE_VALUE) {
        return;
    }
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;
    SetFileInformationByHandle(handle, FileDispositionInfo, &disposition, sizeof(disposition));
    CloseHandle(handle);
    handle = INVALID_HANDLE_VALUE;
}

using NtSetInformationFileProc = LONG(NTAPI *)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG,
                                               FILE_INFORMATION_CLASS);

inline NtSetInformationFileProc nt_set_information_file() {
    static const NtSetInformationFileProc proc = []() -> NtSetInformationFileProc {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) {
            return nullptr;
        }
        return reinterpret_cast<NtSetInformationFileProc>(
                reinterpret_cast<void *>(GetProcAddress(ntdll, "NtSetInformationFile")));
    }();
    return proc;
}

// Publish `file` as `name` strictly inside `root` (FileRenameInformation with
// RootDirectory): no pathname lookup of the directory itself. SetFileInformationByHandle
// rejects a non-NULL RootDirectory with ERROR_INVALID_PARAMETER, so call the NT API.
inline bool win_rename_relative(HANDLE file, HANDLE root, const std::wstring &name) {
    const NtSetInformationFileProc set_info = nt_set_information_file();
    if (!set_info || file == INVALID_HANDLE_VALUE || root == INVALID_HANDLE_VALUE ||
        name.empty() || name.size() > 0x7FFFu) {
        return false;
    }
    const ULONG name_bytes = static_cast<ULONG>(name.size() * sizeof(wchar_t));
    std::vector<unsigned char> buffer(sizeof(FILE_RENAME_INFO) + name_bytes, 0);
    auto *info = reinterpret_cast<FILE_RENAME_INFO *>(buffer.data());
    info->ReplaceIfExists = TRUE;
    info->RootDirectory = root;
    info->FileNameLength = name_bytes;
    std::memcpy(info->FileName, name.data(), name_bytes);
    IO_STATUS_BLOCK io{};
    // FileRenameInformation == 10 (not exported as a constant by winternl.h).
    const LONG status = set_info(file, &io, buffer.data(), static_cast<ULONG>(buffer.size()),
                                 static_cast<FILE_INFORMATION_CLASS>(10));
    return status >= 0;
}
#else
inline bool fd_size(int fd, std::uint64_t &size) {
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    size = static_cast<std::uint64_t>(st.st_size);
    return true;
}

inline bool fd_read_at(int fd, std::uint64_t offset, void *dst, std::size_t len) {
    auto *bytes = static_cast<unsigned char *>(dst);
    std::size_t done = 0;
    while (done < len) {
        const ssize_t got =
                ::pread(fd, bytes + done, len - done, static_cast<off_t>(offset + done));
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (got == 0) {
            return false;
        }
        done += static_cast<std::size_t>(got);
    }
    return true;
}

inline bool same_image_fd(int a, int b) {
    std::uint64_t sa = 0;
    std::uint64_t sb = 0;
    return fd_size(a, sa) && fd_size(b, sb) && sa == sb;
}

inline bool looks_complete_fd(int fd) {
    std::uint64_t total = 0;
    if (!fd_size(fd, total)) {
        return false;
    }
    const auto read_at = [&](std::uint64_t offset, void *dst, std::size_t len) {
        return offset <= total && len <= total - offset && fd_read_at(fd, offset, dst, len);
    };
    unsigned char ident[16] = {};
    if (!read_at(0, ident, sizeof(ident))) {
        return false;
    }
    if (ident[0] != 0x7f || ident[1] != 'E' || ident[2] != 'L' || ident[3] != 'F') {
        return true;
    }
    if (ident[4] != 2 || ident[5] != 1) {
        return true;
    }
    std::uint64_t phoff = 0;
    std::uint64_t shoff = 0;
    std::uint16_t phentsize = 0;
    std::uint16_t phnum = 0;
    std::uint16_t shentsize = 0;
    std::uint16_t shnum = 0;
    if (!read_at(32, &phoff, sizeof(phoff)) || !read_at(40, &shoff, sizeof(shoff)) ||
        !read_at(54, &phentsize, sizeof(phentsize)) || !read_at(56, &phnum, sizeof(phnum)) ||
        !read_at(58, &shentsize, sizeof(shentsize)) || !read_at(60, &shnum, sizeof(shnum))) {
        return false;
    }
    if (phnum != 0 &&
        (phentsize < 56 || phoff > total ||
         static_cast<std::uint64_t>(phnum) * phentsize > total - phoff)) {
        return false;
    }
    for (std::uint16_t i = 0; i < phnum; ++i) {
        const auto base = phoff + static_cast<std::uint64_t>(i) * phentsize;
        std::uint32_t type = 0;
        std::uint64_t offset = 0;
        std::uint64_t filesz = 0;
        if (!read_at(base, &type, sizeof(type)) || !read_at(base + 8, &offset, sizeof(offset)) ||
            !read_at(base + 32, &filesz, sizeof(filesz))) {
            return false;
        }
        if (type == 1 && (offset > total || filesz > total - offset)) {
            return false;
        }
    }
    if (shnum != 0 &&
        (shentsize < 64 || shoff > total ||
         static_cast<std::uint64_t>(shnum) * shentsize > total - shoff)) {
        return false;
    }
    return true;
}
#endif

} // namespace detail

// Identity of a real directory (no symlink/reparse point followed).
inline ds::plugin::PackRootIdentity pack_root_identity(const std::filesystem::path &root) {
    return detail::pack_root_identity_impl(root);
}

// Replace `dest` with `src` in one step where the platform allows it, so a concurrent
// reader sees either the old or the new file — never a missing or half-written one.
// Fails (returns false) when `dest` is mapped by another process; the caller keeps it.
inline bool atomic_replace(const std::filesystem::path &src, const std::filesystem::path &dest) {
#if defined(_WIN32)
    if (MoveFileExW(src.wstring().c_str(), dest.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {
        return true;
    }
    return false;
#else
    std::error_code ec;
    std::filesystem::rename(src, dest, ec);
    return !ec;
#endif
}

// Containment-safe materializer: materialize `filename` from `<filename>.pkg` inside
// `root_dir`, keeping the directory pinned for every lookup/write/publish so a path
// swap between admission and copy cannot redirect the write. `expected_root` (when
// valid) must match the directory actually opened. Returns true when the canonical
// file is present as a regular non-link file after the call.
inline bool materialize_in_root(
        const std::filesystem::path &root_dir, const std::filesystem::path &filename,
        const ds::plugin::PackRootIdentity *expected_root = nullptr) {
    if (root_dir.empty() || filename.empty() || filename.has_parent_path() ||
        filename.filename() != filename) {
        return false;
    }
    const std::string name_utf8 = util::path_to_utf8(filename);
    if (!detail::is_single_component_name(name_utf8)) {
        return false;
    }
#if defined(_WIN32)
    const std::wstring canon_name = filename.native();
    if (canon_name.find_first_of(L"\\/:") != std::wstring::npos) {
        return false;
    }
    const std::wstring twin_name = canon_name + L".pkg";
    const std::wstring tmp_name = detail::unique_temp_path(filename).native();
    // No FILE_SHARE_DELETE: holding this handle pins root_dir against rename/delete
    // for the whole materialization.
    HANDLE root = CreateFileW(
            root_dir.c_str(),
            FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_TRAVERSE | FILE_READ_ATTRIBUTES |
                    SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (root == INVALID_HANDLE_VALUE) {
        return false;
    }
    struct HandleGuard {
        HANDLE handle = INVALID_HANDLE_VALUE;
        explicit HandleGuard(HANDLE value) : handle(value) {}
        ~HandleGuard() {
            if (handle != INVALID_HANDLE_VALUE) {
                CloseHandle(handle);
            }
        }
    } root_guard{root};
    BY_HANDLE_FILE_INFORMATION root_info{};
    if (!GetFileInformationByHandle(root, &root_info) ||
        (root_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (root_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;
    }
    if (expected_root != nullptr && expected_root->valid) {
        const auto actual_device = root_info.dwVolumeSerialNumber;
        const auto actual_file = (static_cast<std::uint64_t>(root_info.nFileIndexHigh) << 32) |
                                 static_cast<std::uint64_t>(root_info.nFileIndexLow);
        if (actual_device != expected_root->device || actual_file != expected_root->file) {
            return false;
        }
    }
    const auto open_relative = [&](const std::wstring &name, ACCESS_MASK access, ULONG share,
                                   ULONG disposition, ULONG options, LONG &status) -> HANDLE {
        return detail::win_open_relative(root, name, access, share, disposition, options, status);
    };
    const ULONG share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const auto inspect_regular = [](HANDLE handle, BY_HANDLE_FILE_INFORMATION &info) -> bool {
        return GetFileInformationByHandle(handle, &info) &&
               (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
               (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
    };
    LONG open_status = 0;
    HANDLE twin = open_relative(twin_name, GENERIC_READ, share, FILE_OPEN,
                                FILE_NON_DIRECTORY_FILE, open_status);
    if (twin == INVALID_HANDLE_VALUE) {
        bool present = false;
        if (detail::nt_missing_status(open_status)) {
            HANDLE canonical = open_relative(canon_name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, share,
                                             FILE_OPEN, FILE_NON_DIRECTORY_FILE, open_status);
            if (canonical != INVALID_HANDLE_VALUE) {
                BY_HANDLE_FILE_INFORMATION info{};
                present = inspect_regular(canonical, info);
                CloseHandle(canonical);
            }
        }
        return present;
    }
    HandleGuard twin_guard{twin};
    BY_HANDLE_FILE_INFORMATION twin_info{};
    if (!inspect_regular(twin, twin_info)) {
        return false;
    }
    const auto canonical_state = [&]() -> int {
        LONG status = 0;
        HANDLE canonical = open_relative(canon_name, GENERIC_READ, share, FILE_OPEN,
                                         FILE_NON_DIRECTORY_FILE, status);
        if (canonical == INVALID_HANDLE_VALUE) {
            return detail::nt_missing_status(status) ? 0 : -1;
        }
        BY_HANDLE_FILE_INFORMATION info{};
        int result = -1;
        if (inspect_regular(canonical, info)) {
            result = detail::same_image_handles(canonical, twin) ? 1 : 0;
        }
        CloseHandle(canonical);
        return result;
    };
    int state = canonical_state();
    if (state == 1) {
        return true;
    }
    if (state < 0) {
        return false;
    }
    HANDLE temp = INVALID_HANDLE_VALUE;
    bool staged = false;
    std::vector<unsigned char> buffer(1u << 20);
    for (int attempt = 0; attempt < 2 && !staged; ++attempt) {
        detail::win_unlink_open(temp);
        LARGE_INTEGER zero{};
        SetFilePointerEx(twin, zero, nullptr, FILE_BEGIN);
        LONG temp_status = 0;
        temp = open_relative(tmp_name, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ,
                             FILE_CREATE, FILE_NON_DIRECTORY_FILE, temp_status);
        if (temp == INVALID_HANDLE_VALUE) {
            break;
        }
        bool copied = true;
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(twin, buffer.data(), static_cast<DWORD>(buffer.size()), &got, nullptr)) {
                copied = false;
                break;
            }
            if (got == 0) {
                break;
            }
            DWORD written_total = 0;
            while (written_total < got) {
                DWORD wrote = 0;
                if (!WriteFile(temp, buffer.data() + written_total, got - written_total, &wrote,
                               nullptr) ||
                    wrote == 0) {
                    copied = false;
                    break;
                }
                written_total += wrote;
            }
            if (!copied) {
                break;
            }
        }
        if (!copied) {
            continue;
        }
        LONG fresh_status = 0;
        HANDLE fresh = open_relative(twin_name, GENERIC_READ, share, FILE_OPEN,
                                     FILE_NON_DIRECTORY_FILE, fresh_status);
        BY_HANDLE_FILE_INFORMATION fresh_info{};
        const bool fresh_ok = fresh != INVALID_HANDLE_VALUE && inspect_regular(fresh, fresh_info);
        const bool valid = fresh_ok && detail::looks_complete_win(temp) &&
                           detail::same_image_handles(temp, fresh);
        if (fresh != INVALID_HANDLE_VALUE) {
            CloseHandle(fresh);
        }
        if (!valid) {
            continue;
        }
        staged = true;
    }
    if (!staged) {
        detail::win_unlink_open(temp);
        return false;
    }
    state = canonical_state();
    if (state == 1) {
        detail::win_unlink_open(temp);
        return true;
    }
    if (state < 0) {
        detail::win_unlink_open(temp);
        return false;
    }
    BY_HANDLE_FILE_INFORMATION root_now{};
    const bool root_same =
            GetFileInformationByHandle(root, &root_now) &&
            root_now.dwVolumeSerialNumber == root_info.dwVolumeSerialNumber &&
            root_now.nFileIndexHigh == root_info.nFileIndexHigh &&
            root_now.nFileIndexLow == root_info.nFileIndexLow;
    if (!root_same) {
        detail::win_unlink_open(temp);
        return false;
    }
    const bool renamed = detail::win_rename_relative(temp, root, canon_name);
    if (!renamed) {
        const bool peer_won = canonical_state() == 1;
        detail::win_unlink_open(temp);
        return peer_won;
    }
    CloseHandle(temp);
    temp = INVALID_HANDLE_VALUE;
    LONG published_status = 0;
    HANDLE published = open_relative(canon_name, GENERIC_READ, share, FILE_OPEN,
                                     FILE_NON_DIRECTORY_FILE, published_status);
    bool okay = false;
    if (published != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION info{};
        okay = inspect_regular(published, info) &&
               detail::same_image_handles(published, twin);
        CloseHandle(published);
    }
    return okay;
#else
    const std::string canon_name = filename.native();
    if (canon_name.find('/') != std::string::npos) {
        return false;
    }
    const std::string twin_name = canon_name + ".pkg";
    const std::string tmp_name = detail::unique_temp_path(filename).native();
    detail::UniqueFd root_fd{
            ::open(root_dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (root_fd.get() < 0) {
        return false;
    }
    struct stat root_st{};
    if (::fstat(root_fd.get(), &root_st) != 0 || !S_ISDIR(root_st.st_mode)) {
        return false;
    }
    if (expected_root != nullptr && expected_root->valid &&
        (expected_root->device != static_cast<std::uint64_t>(root_st.st_dev) ||
         expected_root->file != static_cast<std::uint64_t>(root_st.st_ino))) {
        return false;
    }
    detail::UniqueFd twin{::openat(root_fd.get(), twin_name.c_str(),
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (twin.get() < 0) {
        bool present = false;
        if (errno == ENOENT) {
            struct stat canon_st{};
            present = ::fstatat(root_fd.get(), canon_name.c_str(), &canon_st,
                                AT_SYMLINK_NOFOLLOW) == 0 &&
                      S_ISREG(canon_st.st_mode);
        }
        return present;
    }
    struct stat twin_st{};
    if (::fstat(twin.get(), &twin_st) != 0 || !S_ISREG(twin_st.st_mode)) {
        return false;
    }
    const auto canonical_state = [&]() -> int {
        detail::UniqueFd canonical{::openat(root_fd.get(), canon_name.c_str(),
                                            O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
        if (canonical.get() < 0) {
            return errno == ENOENT ? 0 : -1;
        }
        struct stat st{};
        int result = -1;
        if (::fstat(canonical.get(), &st) == 0 && S_ISREG(st.st_mode)) {
            result = detail::same_image_fd(canonical.get(), twin.get()) ? 1 : 0;
        }
        return result;
    };
    int state = canonical_state();
    if (state == 1) {
        return true;
    }
    if (state < 0) {
        return false;
    }
    detail::UniqueFd temp;
    bool staged = false;
    std::vector<unsigned char> buffer(1u << 20);
    for (int attempt = 0; attempt < 2 && !staged; ++attempt) {
        if (temp.get() >= 0) {
            temp.reset();
            ::unlinkat(root_fd.get(), tmp_name.c_str(), 0);
        }
        if (::lseek(twin.get(), 0, SEEK_SET) < 0) {
            break;
        }
        temp.reset(::openat(root_fd.get(), tmp_name.c_str(),
                            O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (temp.get() < 0) {
            break;
        }
        bool copied = true;
        for (;;) {
            const ssize_t got = ::read(twin.get(), buffer.data(), buffer.size());
            if (got < 0) {
                if (errno == EINTR) {
                    continue;
                }
                copied = false;
                break;
            }
            if (got == 0) {
                break;
            }
            std::size_t written = 0;
            while (written < static_cast<std::size_t>(got)) {
                const ssize_t put = ::write(temp.get(), buffer.data() + written,
                                            static_cast<std::size_t>(got) - written);
                if (put < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    copied = false;
                    break;
                }
                if (put == 0) {
                    copied = false;
                    break;
                }
                written += static_cast<std::size_t>(put);
            }
            if (!copied) {
                break;
            }
        }
        if (!copied) {
            continue;
        }
        detail::UniqueFd fresh{::openat(root_fd.get(), twin_name.c_str(),
                                        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
        struct stat fresh_st{};
        const bool fresh_ok =
                fresh.get() >= 0 && ::fstat(fresh.get(), &fresh_st) == 0 &&
                S_ISREG(fresh_st.st_mode);
        const bool valid = fresh_ok && detail::looks_complete_fd(temp.get()) &&
                           detail::same_image_fd(temp.get(), fresh.get());
        if (!valid) {
            continue;
        }
        staged = true;
    }
    if (!staged) {
        temp.reset();
        ::unlinkat(root_fd.get(), tmp_name.c_str(), 0);
        return false;
    }
    state = canonical_state();
    if (state == 1) {
        temp.reset();
        ::unlinkat(root_fd.get(), tmp_name.c_str(), 0);
        return true;
    }
    if (state < 0) {
        temp.reset();
        ::unlinkat(root_fd.get(), tmp_name.c_str(), 0);
        return false;
    }
    const int temp_fd = temp.release();
    if (::close(temp_fd) != 0) {
        ::unlinkat(root_fd.get(), tmp_name.c_str(), 0);
        return false;
    }
    struct stat root_now{};
    const bool root_same =
            ::fstat(root_fd.get(), &root_now) == 0 &&
            root_now.st_dev == root_st.st_dev && root_now.st_ino == root_st.st_ino;
    if (!root_same) {
        ::unlinkat(root_fd.get(), tmp_name.c_str(), 0);
        return false;
    }
    if (::renameat(root_fd.get(), tmp_name.c_str(), root_fd.get(), canon_name.c_str()) != 0) {
        const bool peer_won = canonical_state() == 1;
        ::unlinkat(root_fd.get(), tmp_name.c_str(), 0);
        return peer_won;
    }
    detail::UniqueFd published{::openat(root_fd.get(), canon_name.c_str(),
                                        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    bool okay = false;
    if (published.get() >= 0) {
        struct stat st{};
        okay = ::fstat(published.get(), &st) == 0 && S_ISREG(st.st_mode) &&
               detail::same_image_fd(published.get(), twin.get());
    }
    return okay;
#endif
}

// Materialize the canonical name from its ".pkg" twin when they differ.
// Returns true only when the canonical file was (re)written by this call.
//
// Concurrency: several processes of the same install (client + Master + Caves) may run this
// for the same module at the same time. It is safe because every writer uses a private temp
// file and only the atomic replace publishes it; a replace that loses the race against a
// peer that already promoted the same build is dropped, and a replace that hits a canonical
// another process has mapped fails and keeps the existing file.
inline bool materialize(const std::filesystem::path &canonical) {
    std::error_code ec;
    const auto from = packaged_path(canonical);
    if (!detail::is_regular(from)) {
        return false; // dev/zip layout: the canonical file is the shipped file
    }
    if (detail::is_regular(canonical) && detail::same_image(canonical, from)) {
        return false; // already current
    }
    if (!canonical.parent_path().empty()) {
        std::filesystem::create_directories(canonical.parent_path(), ec);
        ec.clear();
    }

    // Copy into a private temp; retry once when the twin moved under us (an item update
    // rewriting "<name>.pkg" while this boot reads it) or the copy came out incomplete.
    const auto tmp = detail::unique_temp_path(canonical);
    bool staged = false;
    for (int attempt = 0; attempt < 2 && !staged; ++attempt) {
        std::filesystem::remove(tmp, ec);
        ec.clear();
        std::filesystem::copy_file(from, tmp, std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            break;
        }
        staged = detail::looks_complete(tmp) && detail::same_image(tmp, from);
    }
    if (!staged) {
        std::error_code rm_ec;
        std::filesystem::remove(tmp, rm_ec);
        std::fprintf(stderr, "[PackagedModule] stage_failed: %s\n",
                     util::path_to_utf8(from).c_str());
        return false;
    }

    // Publishing: exclusive create when the canonical is absent (the rename fails instead of
    // clobbering a peer's just-promoted file), atomic replace when it is present.
    if (!detail::is_regular(canonical)) {
        std::error_code rn_ec;
        std::filesystem::rename(tmp, canonical, rn_ec); // no replace: loses the race cleanly
        if (!rn_ec) {
            std::fprintf(stderr, "[PackagedModule] materialized: %s\n",
                         util::path_to_utf8(canonical).c_str());
            return true;
        }
        if (detail::is_regular(canonical) && detail::same_image(canonical, from)) {
            std::error_code rm_ec;
            std::filesystem::remove(tmp, rm_ec); // a peer promoted the same build
            return false;
        }
    }

    // A peer may have published the very same build after our first check.
    if (detail::is_regular(canonical) && detail::same_image(canonical, from)) {
        std::error_code rm_ec;
        std::filesystem::remove(tmp, rm_ec);
        return false;
    }

    if (atomic_replace(tmp, canonical)) {
        std::fprintf(stderr, "[PackagedModule] materialized: %s\n",
                     util::path_to_utf8(canonical).c_str());
        return true;
    }
    std::error_code rm_ec;
    std::filesystem::remove(tmp, rm_ec);
    std::fprintf(stderr,
                 "[PackagedModule] kept existing %s (mapped by another process)\n",
                 util::path_to_utf8(canonical).c_str());
    return false;
}

// True when the canonical file is present after trying to materialize it.
//
// The twin is always compared, never taken as "already done" because a canonical file
// exists: replacing "<name>.pkg" (Steam item update, a manual copy) must refresh the
// derivative left behind by the previous build. `materialize` is the cheap no-op here —
// one stat for the twin, then a PE stamp/size compare when both files exist.
inline bool exists_or_materialize(const std::filesystem::path &canonical) {
    (void)materialize(canonical);
    return detail::is_regular(canonical);
}

// Materialize every "<name>.pkg" directly inside `dir` (used for deps/).
inline size_t materialize_directory(const std::filesystem::path &dir) {
    std::error_code ec;
    if (dir.empty() || !std::filesystem::is_directory(dir, ec)) {
        return 0;
    }
    size_t written = 0;
    for (std::filesystem::directory_iterator it(dir, ec), end; it != end; it.increment(ec)) {
        if (ec) {
            break;
        }
        std::error_code probe_ec;
        if (!it->is_regular_file(probe_ec)) {
            continue;
        }
        const auto name = util::path_to_utf8(it->path().filename());
        const std::string suffix{kPackageSuffix};
        if (name.size() <= suffix.size() || name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
            continue;
        }
        // Strip ".pkg" natively: the stem may hold characters the ANSI code page
        // cannot represent, and rebuilding it from text would throw.
        std::filesystem::path canonical = it->path();
        canonical.replace_extension();
        if (materialize(canonical)) {
            ++written;
        }
    }
    return written;
}

// True when `tree` (a plugins root) ships packaged modules for this platform.
inline bool tree_is_packaged(const std::filesystem::path &tree) {
    std::error_code ec;
    if (tree.empty() || detail::is_link_path(tree) || !std::filesystem::is_directory(tree, ec)) {
        return false;
    }
    for (std::filesystem::recursive_directory_iterator it(tree, std::filesystem::directory_options::none, ec), end;
         it != end; it.increment(ec)) {
        if (ec) {
            return false;
        }
        if (detail::is_link_path(it->path())) {
            it.disable_recursion_pending();
            continue;
        }
        std::error_code probe_ec;
        if (!it->is_regular_file(probe_ec)) {
            continue;
        }
        if (detail::is_platform_package_twin(util::path_to_utf8(it->path().filename()))) {
            return true;
        }
    }
    return false;
}

// Drop a module this process materialized for a package member that the published
// item no longer ships. Gated on `tree` being packaged: outside one there are no
// ".pkg" twins at all, and a developer's build is never touched.
inline bool prune_unpackaged_module(const std::filesystem::path &tree,
                                   const std::filesystem::path &canonical) {
    if (detail::is_link_path(tree) || detail::is_link_path(canonical) ||
        detail::is_link_path(canonical.parent_path()) ||
        detail::is_link_path(packaged_path(canonical))) {
        return false;
    }
    if (!tree_is_packaged(tree)) {
        return false;
    }
    if (detail::is_regular(packaged_path(canonical))) {
        return false;
    }
    std::error_code ec;
    if (!std::filesystem::is_regular_file(canonical, ec)) {
        return false;
    }
    std::filesystem::remove(canonical, ec);
    if (ec) {
        return false; // mapped by a live process: keep it, next boot retries
    }
    std::fprintf(stderr, "[PackagedModule] dropped stale derivative (no .pkg): %s\n",
                 util::path_to_utf8(canonical).c_str());
    return true;
}

// Drop every materialized canonical shared library inside
// `<plugins_root>/plugin_*/` whose `.pkg` twin no longer exists. Covers plugin
// entries, co-located SDK providers and plugin-private dependencies such as
// dj_backend/Jolt. Only inside a packaged tree: a source tree has no ".pkg"
// twins and a developer's build is never deleted.
inline std::size_t prune_stale_packaged_modules(const std::filesystem::path &plugins_root) {
    if (detail::is_link_path(plugins_root) || !tree_is_packaged(plugins_root)) {
        return 0;
    }
    std::error_code ec;
#if defined(_WIN32)
    constexpr const char *module_exts[] = {".dll"};
#elif defined(__APPLE__)
    constexpr const char *module_exts[] = {".dylib", ".so"};
#else
    constexpr const char *module_exts[] = {".so"};
#endif
    std::size_t dropped = 0;
    for (std::filesystem::directory_iterator it(plugins_root, std::filesystem::directory_options::none, ec), end;
         !ec && it != end; it.increment(ec)) {
        if (detail::is_link_path(it->path())) {
            continue;
        }
        std::error_code dir_ec;
        if (!it->is_directory(dir_ec)) {
            continue;
        }
        const auto dir_name = util::path_to_utf8(it->path().filename());
        if (dir_name.rfind("plugin_", 0) != 0) {
            continue;
        }
        for (std::filesystem::directory_iterator child(it->path(), std::filesystem::directory_options::none, dir_ec),
             child_end;
             !dir_ec && child != child_end; child.increment(dir_ec)) {
            if (detail::is_link_path(child->path())) {
                continue;
            }
            std::error_code probe_ec;
            if (!child->is_regular_file(probe_ec)) {
                continue;
            }
            const auto name = util::path_to_utf8(child->path().filename());
            bool is_module = false;
            for (const char *ext : module_exts) {
                const std::string suffix{ext};
                if (name.size() > suffix.size() &&
                    name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0) {
                    is_module = true;
                    break;
                }
            }
            if (is_module && prune_unpackaged_module(plugins_root, child->path())) {
                ++dropped;
            }
        }
    }
    return dropped;
}

} // namespace ds::packaged
