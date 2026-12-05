#include "ExternalPackFs.hpp"

#include "util/PathText.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#if defined(_WIN32)
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <Windows.h>
#else
#  include <cerrno>
#  include <fcntl.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

namespace ds::plugin {
namespace {

bool split_components(std::string_view relpath, std::vector<std::string> *out) {
    if (relpath.empty() || relpath.size() > 4096) {
        return false;
    }
    if (relpath.find('\0') != std::string_view::npos) {
        return false;
    }
    if (relpath.front() == '/' || relpath.front() == '\\') {
        return false;
    }
    std::size_t start = 0;
    while (start <= relpath.size()) {
        const std::size_t sep = relpath.find('/', start);
        const std::size_t end = sep == std::string_view::npos ? relpath.size() : sep;
        const std::string_view part = relpath.substr(start, end - start);
        if (part.empty() || part == "." || part == "..") {
            return false;
        }
        // Backslash is a separator on Windows and an ordinary byte on POSIX; a
        // colon is a drive designator or an NTFS alternate data stream. Neither
        // is a legitimate pack path byte.
        if (part.find('\\') != std::string_view::npos ||
            part.find(':') != std::string_view::npos) {
            return false;
        }
        out->emplace_back(part);
        if (sep == std::string_view::npos) {
            break;
        }
        start = sep + 1;
    }
    return !out->empty();
}

#if defined(_WIN32)

std::wstring strip_extended_prefix(std::wstring path) {
    if (path.rfind(L"\\\\?\\UNC\\", 0) == 0) {
        return L"\\\\" + path.substr(8);
    }
    if (path.rfind(L"\\\\?\\", 0) == 0) {
        return path.substr(4);
    }
    return path;
}

std::wstring final_path_of(HANDLE handle) {
    const DWORD needed =
        GetFinalPathNameByHandleW(handle, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (needed == 0) {
        return {};
    }
    std::wstring buffer(static_cast<std::size_t>(needed), L'\0');
    const DWORD written = GetFinalPathNameByHandleW(handle, buffer.data(), needed,
                                                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (written == 0 || written >= needed) {
        return {};
    }
    buffer.resize(written);
    return strip_extended_prefix(std::move(buffer));
}

bool path_is_under(const std::wstring &root, const std::wstring &file) {
    if (root.empty() || file.empty() || file.size() <= root.size()) {
        return false;
    }
    if (CompareStringOrdinal(file.c_str(), static_cast<int>(root.size()), root.c_str(),
                             static_cast<int>(root.size()), TRUE) != CSTR_EQUAL) {
        return false;
    }
    const wchar_t separator = file[root.size()];
    return separator == L'\\' || separator == L'/';
}

HANDLE open_root(const std::filesystem::path &root) {
    // Reparse points are opened as links and then rejected, so an admitted root
    // replaced by a junction cannot silently redirect every later read.
    return CreateFileW(root.c_str(), FILE_READ_ATTRIBUTES,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                       OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                       nullptr);
}

HANDLE open_component(const std::filesystem::path &path, bool directory, bool read) {
    const DWORD access = read ? GENERIC_READ : FILE_READ_ATTRIBUTES;
    const DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT |
                        (directory ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL);
    return CreateFileW(path.c_str(), access,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                       OPEN_EXISTING, flags, nullptr);
}

PackRootIdentity identity_from(const BY_HANDLE_FILE_INFORMATION &info) {
    PackRootIdentity id;
    id.device = info.dwVolumeSerialNumber;
    id.file = (static_cast<std::uint64_t>(info.nFileIndexHigh) << 32) |
              static_cast<std::uint64_t>(info.nFileIndexLow);
    id.valid = true;
    return id;
}

PackFileRead read_impl(const std::filesystem::path &root, std::string_view relpath,
                       std::size_t max_bytes, bool metadata_only,
                       const PackRootIdentity *expected) {
    PackFileRead out;
    std::vector<std::string> components;
    if (!split_components(relpath, &components)) {
        out.reason = "rejected_path";
        return out;
    }
    if (root.empty()) {
        out.reason = "empty_root";
        return out;
    }

    HANDLE root_handle = open_root(root);
    if (root_handle == INVALID_HANDLE_VALUE) {
        out.reason = "root_open_failed";
        return out;
    }
    BY_HANDLE_FILE_INFORMATION root_info{};
    if (!GetFileInformationByHandle(root_handle, &root_info)) {
        CloseHandle(root_handle);
        out.reason = "root_unverifiable";
        return out;
    }
    if ((root_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        CloseHandle(root_handle);
        out.reason = "symlink_rejected";
        return out;
    }
    if (expected != nullptr && expected->valid) {
        const auto actual = identity_from(root_info);
        if (actual.device != expected->device || actual.file != expected->file) {
            CloseHandle(root_handle);
            out.reason = "root_replaced";
            return out;
        }
    }
    const std::wstring root_final = final_path_of(root_handle);
    CloseHandle(root_handle);
    if (root_final.empty()) {
        out.reason = "root_unverifiable";
        return out;
    }

    std::filesystem::path current = root;
    for (std::size_t i = 0; i < components.size(); ++i) {
        current /= std::filesystem::path(util::path_from_utf8(components[i]));
        const bool last = i + 1 == components.size();
        HANDLE handle = open_component(current, !last, last && !metadata_only);
        if (handle == INVALID_HANDLE_VALUE) {
            out.status = PackFileStatus::NotFound;
            out.reason = last ? "not_found" : "component_missing";
            return out;
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(handle, &info)) {
            CloseHandle(handle);
            out.reason = "component_unverifiable";
            return out;
        }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            CloseHandle(handle);
            out.reason = "symlink_rejected";
            return out;
        }
        if (last) {
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                CloseHandle(handle);
                out.reason = "not_regular";
                return out;
            }
            const std::wstring file_final = final_path_of(handle);
            if (file_final.empty() || !path_is_under(root_final, file_final)) {
                CloseHandle(handle);
                out.reason = "outside_root";
                return out;
            }
            out.status = PackFileStatus::Ok;
            if (metadata_only) {
                CloseHandle(handle);
                return out;
            }
            LARGE_INTEGER size{};
            if (!GetFileSizeEx(handle, &size) || size.QuadPart < 0 ||
                static_cast<std::uint64_t>(size.QuadPart) > max_bytes) {
                CloseHandle(handle);
                out.status = PackFileStatus::TooLarge;
                out.reason = "too_large";
                return out;
            }
            out.bytes.resize(static_cast<std::size_t>(size.QuadPart));
            std::size_t offset = 0;
            while (offset < out.bytes.size()) {
                DWORD got = 0;
                const DWORD want = static_cast<DWORD>(
                    std::min<std::size_t>(out.bytes.size() - offset, 1u << 20));
                if (!ReadFile(handle, out.bytes.data() + offset, want, &got, nullptr) || got == 0) {
                    CloseHandle(handle);
                    out.status = PackFileStatus::Rejected;
                    out.reason = "read_failed";
                    out.bytes.clear();
                    return out;
                }
                offset += got;
            }
            CloseHandle(handle);
            return out;
        }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            CloseHandle(handle);
            out.reason = "not_a_directory";
            return out;
        }
        CloseHandle(handle);
    }
    out.reason = "rejected_path";
    return out;
}

#else // POSIX

PackRootIdentity identity_from(const struct stat &st) {
    PackRootIdentity id;
    id.device = static_cast<std::uint64_t>(st.st_dev);
    id.file = static_cast<std::uint64_t>(st.st_ino);
    id.valid = true;
    return id;
}

int open_root(const std::filesystem::path &root) {
    // O_NOFOLLOW: an admitted root replaced by a symlink is not followed.
    return ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
}

PackFileRead read_impl(const std::filesystem::path &root, std::string_view relpath,
                       std::size_t max_bytes, bool metadata_only,
                       const PackRootIdentity *expected) {
    PackFileRead out;
    std::vector<std::string> components;
    if (!split_components(relpath, &components)) {
        out.reason = "rejected_path";
        return out;
    }
    if (root.empty()) {
        out.reason = "empty_root";
        return out;
    }
    const int root_fd = open_root(root);
    if (root_fd < 0) {
        const int open_errno = errno;
        struct stat link_st{};
        const bool is_link =
            ::lstat(root.c_str(), &link_st) == 0 && S_ISLNK(link_st.st_mode);
        out.reason = is_link ? "symlink_rejected" : "root_open_failed";
        (void)open_errno;
        return out;
    }
    struct stat root_st{};
    if (::fstat(root_fd, &root_st) != 0 || !S_ISDIR(root_st.st_mode)) {
        ::close(root_fd);
        out.reason = "root_unverifiable";
        return out;
    }
    if (expected != nullptr && expected->valid) {
        const auto actual = identity_from(root_st);
        if (actual.device != expected->device || actual.file != expected->file) {
            ::close(root_fd);
            out.reason = "root_replaced";
            return out;
        }
    }

    int fd = root_fd;
    for (std::size_t i = 0; i < components.size(); ++i) {
        const bool last = i + 1 == components.size();
        // O_NONBLOCK: a FIFO named like a manifest must not block the reader; the
        // type check below rejects it before any data is read.
        const int flags = last
                              ? (O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
                              : (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        const int next = ::openat(fd, components[i].c_str(), flags);
        if (next < 0) {
            const int open_errno = errno;
            // Classify before dropping the parent descriptor: O_NOFOLLOW reports
            // a link as ELOOP (final component) or ENOTDIR (link used as a dir).
            struct stat link_st{};
            const bool is_link =
                ::fstatat(fd, components[i].c_str(), &link_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(link_st.st_mode);
            if (fd != root_fd) {
                ::close(fd);
            }
            ::close(root_fd);
            out.status =
                open_errno == ENOENT ? PackFileStatus::NotFound : PackFileStatus::Rejected;
            out.reason = open_errno == ENOENT
                             ? "not_found"
                             : (is_link ? "symlink_rejected"
                                        : (open_errno == ENOTDIR ? "not_a_directory"
                                                                 : "open_failed"));
            return out;
        }
        // The parent is no longer needed once the child is open (and never close
        // it twice: the parent fd is closed exactly once, the root exactly once).
        if (fd != root_fd) {
            ::close(fd);
        }
        fd = next;
        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            ::close(fd);
            ::close(root_fd);
            out.reason = "stat_failed";
            return out;
        }
        if (last) {
            if (!S_ISREG(st.st_mode)) {
                ::close(fd);
                ::close(root_fd);
                out.reason = "not_regular";
                return out;
            }
            out.status = PackFileStatus::Ok;
            if (metadata_only) {
                ::close(fd);
                ::close(root_fd);
                return out;
            }
            if (static_cast<std::uint64_t>(st.st_size) > max_bytes) {
                ::close(fd);
                ::close(root_fd);
                out.status = PackFileStatus::TooLarge;
                out.reason = "too_large";
                return out;
            }
            out.bytes.resize(static_cast<std::size_t>(st.st_size));
            std::size_t offset = 0;
            while (offset < out.bytes.size()) {
                const ssize_t got = ::read(fd, out.bytes.data() + offset, out.bytes.size() - offset);
                if (got < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    out.status = PackFileStatus::Rejected;
                    out.reason = "read_failed";
                    out.bytes.clear();
                    break;
                }
                if (got == 0) {
                    out.bytes.resize(offset);
                    break;
                }
                offset += static_cast<std::size_t>(got);
            }
            ::close(fd);
            ::close(root_fd);
            return out;
        }
        if (!S_ISDIR(st.st_mode)) {
            ::close(fd);
            ::close(root_fd);
            out.reason = "not_a_directory";
            return out;
        }
    }
    ::close(fd);
    ::close(root_fd);
    out.reason = "rejected_path";
    return out;
}

#endif

} // namespace

PackRootIdentity external_pack_root_identity(const std::filesystem::path &root) {
    PackRootIdentity id;
    if (root.empty()) {
        return id;
    }
#if defined(_WIN32)
    HANDLE handle = open_root(root);
    if (handle == INVALID_HANDLE_VALUE) {
        return id;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileInformationByHandle(handle, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        id = identity_from(info);
    }
    CloseHandle(handle);
#else
    const int fd = open_root(root);
    if (fd >= 0) {
        struct stat st{};
        if (::fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
            id = identity_from(st);
        }
        ::close(fd);
    }
#endif
    return id;
}

PackFileRead external_pack_read_file(const std::filesystem::path &root, std::string_view relpath,
                                    std::size_t max_bytes, const PackRootIdentity *expected) {
    return read_impl(root, relpath, max_bytes, /*metadata_only=*/false, expected);
}

bool external_pack_file_is_regular(const std::filesystem::path &root, std::string_view relpath,
                                   std::string *reason, const PackRootIdentity *expected) {
    PackFileRead result = read_impl(root, relpath, 0, /*metadata_only=*/true, expected);
    if (result.status != PackFileStatus::Ok) {
        if (reason != nullptr) {
            *reason = result.reason;
        }
        return false;
    }
    return true;
}

bool external_pack_name_is_single_component(std::string_view name) {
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

} // namespace ds::plugin
