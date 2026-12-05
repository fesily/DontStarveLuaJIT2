#pragma once
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

namespace ds::plugin {

// Strict reads inside one external pack root. A pack root may contain no
// symbolic link or reparse point at all: POSIX walks the path with openat
// O_NOFOLLOW from the root directory fd (itself opened O_NOFOLLOW), Windows opens
// every component with FILE_FLAG_OPEN_REPARSE_POINT and compares
// GetFinalPathNameByHandleW paths. Lexical fallbacks are intentionally absent:
// an unverifiable path is rejected.
enum class PackFileStatus { Ok, Rejected, NotFound, TooLarge };

struct PackFileRead {
    PackFileStatus status = PackFileStatus::Rejected;
    std::string bytes;
    std::string reason;
};

// Identity of the admitted pack root. A read verifies the root it opens is still
// the same directory object, so replacing the admitted root with a symlink or
// another directory between admission and read cannot move the jail.
struct PackRootIdentity {
    std::uint64_t device = 0; // st_dev / volume serial
    std::uint64_t file = 0;   // st_ino / file index
    bool valid = false;
};
DS_INJECTOR_CXX_API PackRootIdentity
external_pack_root_identity(const std::filesystem::path &root);

// `relpath` is a pack-relative slash path (e.g. "modinfo.lua",
// "scripts/foo.lua"). Absolute paths, drive-relative paths, "..", empty
// components, backslashes, ':' and NUL bytes are rejected. `expected` (when
// valid) must match the root that is actually opened.
DS_INJECTOR_CXX_API PackFileRead external_pack_read_file(const std::filesystem::path &root,
                                                         std::string_view relpath,
                                                         std::size_t max_bytes,
                                                         const PackRootIdentity *expected = nullptr);

// Same strict walk, but only verifies that the final component is a regular
// file inside root (used before handing a native module to the loader).
DS_INJECTOR_CXX_API bool external_pack_file_is_regular(const std::filesystem::path &root,
                                                       std::string_view relpath,
                                                       std::string *reason = nullptr,
                                                       const PackRootIdentity *expected = nullptr);

// A single pack-relative component (file or directory name), no separators.
DS_INJECTOR_CXX_API bool external_pack_name_is_single_component(std::string_view name);

} // namespace ds::plugin
