#pragma once

// Platform-independent PE64 / Mach-O image layout helpers shared by the
// Windows/macOS host backends and Linux offline tests. Keeping these pure
// makes the section-table, import-table and Mach-O coordinate rules testable
// without a Windows or macOS runtime.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ds::platform {

inline bool checked_add_size(std::size_t a, std::size_t b, std::size_t &out) {
    if (b > std::numeric_limits<std::size_t>::max() - a) return false;
    out = a + b;
    return true;
}

inline bool checked_mul_size(std::size_t a, std::size_t b, std::size_t &out) {
    if (a != 0 && b > std::numeric_limits<std::size_t>::max() / a) return false;
    out = a * b;
    return true;
}

struct PeSectionInfo {
    std::uint16_t index = 0;
    std::string name;
    std::uint32_t virtual_address = 0;
    std::uint32_t virtual_size = 0;
    std::uint32_t raw_size = 0;
    std::uint32_t raw_offset = 0;
    std::uint32_t characteristics = 0;
};

struct PeImageInfo {
    std::uint16_t machine = 0;
    std::uint16_t characteristics = 0;
    std::uint16_t optional_magic = 0;
    std::uint16_t optional_header_size = 0;
    std::uint32_t image_size = 0;
    std::uint32_t headers_size = 0;
    std::uint32_t entry_point = 0;
    std::uint64_t image_base = 0;
    std::uint32_t section_table_offset = 0;
    std::uint16_t section_count = 0;
    std::uint32_t import_rva = 0;
    std::uint32_t import_size = 0;
    std::uint32_t export_rva = 0;
    std::uint32_t export_size = 0;
    std::vector<PeSectionInfo> sections;
};

class ByteView {
public:
    ByteView(const std::uint8_t *data, std::size_t size) : data_(data), size_(size) {}

    const std::uint8_t *data() const { return data_; }
    std::size_t size() const { return size_; }

    bool range(std::size_t offset, std::size_t width) const {
        return offset <= size_ && width <= size_ - offset;
    }
    bool read_u16(std::size_t offset, std::uint16_t &out) const {
        if (!range(offset, 2)) return false;
        std::memcpy(&out, data_ + offset, 2);
        return true;
    }
    bool read_u32(std::size_t offset, std::uint32_t &out) const {
        if (!range(offset, 4)) return false;
        std::memcpy(&out, data_ + offset, 4);
        return true;
    }
    bool read_u64(std::size_t offset, std::uint64_t &out) const {
        if (!range(offset, 8)) return false;
        std::memcpy(&out, data_ + offset, 8);
        return true;
    }
    bool read_bytes(std::size_t offset, std::size_t width, const std::uint8_t *&out) const {
        if (!range(offset, width)) return false;
        out = data_ + offset;
        return true;
    }
    bool read_cstring(std::size_t offset, std::string &out) const {
        if (offset >= size_) return false;
        const auto limit = size_ - offset;
        const auto *begin = reinterpret_cast<const char *>(data_ + offset);
        const std::size_t len = strnlen(begin, limit);
        if (len == limit) return false;
        out.assign(begin, len);
        return true;
    }

private:
    const std::uint8_t *data_ = nullptr;
    std::size_t size_ = 0;
};

inline std::string pe_section_name(const std::uint8_t *raw) {
    std::size_t len = 0;
    while (len < 8 && raw[len] != 0) ++len;
    return std::string(reinterpret_cast<const char *>(raw), len);
}

// Parses a PE64 (x64) NT header and its real section table from the original
// image bytes. The section table offset is computed from
// e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + SizeOfOptionalHeader
// and every read is bounds-checked; no macro is applied to a stack-local header.
inline bool parse_pe64_headers(const std::uint8_t *bytes, std::size_t size,
                               PeImageInfo &out, std::string &error) {
    out = {};
    if (!bytes || size < 64) {
        error = "truncated PE DOS header";
        return false;
    }
    ByteView view(bytes, size);
    std::uint16_t dos_magic = 0;
    std::uint32_t lfanew = 0;
    if (!view.read_u16(0, dos_magic) || dos_magic != 0x5A4D || !view.read_u32(0x3C, lfanew)) {
        error = "invalid PE DOS header";
        return false;
    }
    constexpr std::size_t kNtOptionalOffset = 4 + 20; // signature + IMAGE_FILE_HEADER
    std::size_t nt_offset = 0;
    if (!checked_add_size(lfanew, kNtOptionalOffset, nt_offset) || nt_offset > size) {
        error = "PE NT header outside image";
        return false;
    }
    std::uint32_t signature = 0;
    if (!view.read_u32(lfanew, signature) || signature != 0x00004550) {
        error = "invalid PE signature";
        return false;
    }
    const std::size_t file_header = static_cast<std::size_t>(lfanew) + 4;
    std::uint16_t section_count = 0;
    std::uint16_t optional_size = 0;
    std::uint16_t characteristics = 0;
    if (!view.read_u16(file_header + 2, section_count) ||
        !view.read_u16(file_header + 16, optional_size) ||
        !view.read_u16(file_header + 18, characteristics)) {
        error = "truncated PE file header";
        return false;
    }
    std::size_t optional_offset = 0;
    if (!checked_add_size(file_header, 20, optional_offset) ||
        !checked_add_size(optional_offset, optional_size, optional_offset) ||
        optional_offset > size) {
        error = "truncated PE optional header";
        return false;
    }
    std::uint16_t optional_magic = 0;
    if (!view.read_u16(static_cast<std::size_t>(lfanew) + kNtOptionalOffset, optional_magic) ||
        optional_magic != 0x020B) {
        error = "expected PE64 optional header";
        return false;
    }
    if (optional_size < 64) {
        error = "PE optional header too small";
        return false;
    }
    const std::size_t opt = static_cast<std::size_t>(lfanew) + kNtOptionalOffset;
    std::uint32_t image_size = 0, headers_size = 0, entry_point = 0, directory_count = 0;
    std::uint16_t machine = 0;
    std::uint64_t image_base = 0;
    if (!view.read_u16(file_header, machine) ||
        !view.read_u32(opt + 16, entry_point) ||
        !view.read_u64(opt + 24, image_base) ||
        !view.read_u32(opt + 56, image_size) ||
        !view.read_u32(opt + 60, headers_size) ||
        !view.read_u32(opt + 108, directory_count)) {
        error = "truncated PE optional header fields";
        return false;
    }
    if (image_size == 0) {
        error = "PE image size is zero";
        return false;
    }
    std::uint32_t import_rva = 0, import_size = 0, export_rva = 0, export_size = 0;
    if (directory_count > 0) {
        if (optional_size < 112 + 8) {
            error = "PE optional header data directories truncated";
            return false;
        }
        std::uint32_t rva = 0, dir_size = 0;
        if (!view.read_u32(opt + 112, rva) || !view.read_u32(opt + 116, dir_size)) {
            error = "truncated PE export directory";
            return false;
        }
        export_rva = rva;
        export_size = dir_size;
    }
    if (directory_count > 1) {
        if (optional_size < 112 + 16) {
            error = "PE optional header data directories truncated";
            return false;
        }
        if (!view.read_u32(opt + 120, import_rva) || !view.read_u32(opt + 124, import_size)) {
            error = "truncated PE import directory";
            return false;
        }
    }
    std::size_t table_offset = 0;
    std::size_t table_bytes = 0;
    std::size_t table_end = 0;
    if (!checked_mul_size(section_count, 40, table_bytes) ||
        !checked_add_size(optional_offset, table_bytes, table_end) || table_end > size) {
        error = "truncated PE section table";
        return false;
    }
    out.machine = machine;
    out.characteristics = characteristics;
    out.optional_magic = optional_magic;
    out.optional_header_size = optional_size;
    out.image_size = image_size;
    out.image_base = image_base;
    out.headers_size = headers_size;
    out.entry_point = entry_point;
    out.section_table_offset = static_cast<std::uint32_t>(optional_offset);
    out.section_count = section_count;
    out.import_rva = import_rva;
    out.import_size = import_size;
    out.export_rva = export_rva;
    out.export_size = export_size;
    out.sections.reserve(section_count);
    for (std::uint16_t i = 0; i < section_count; ++i) {
        const std::size_t off = optional_offset + static_cast<std::size_t>(i) * 40;
        const std::uint8_t *raw = nullptr;
        if (!view.read_bytes(off, 40, raw)) {
            error = "truncated PE section table";
            return false;
        }
        PeSectionInfo sec;
        sec.index = i;
        sec.name = pe_section_name(raw);
        std::memcpy(&sec.virtual_size, raw + 8, 4);
        std::memcpy(&sec.virtual_address, raw + 12, 4);
        std::memcpy(&sec.raw_size, raw + 16, 4);
        std::memcpy(&sec.raw_offset, raw + 20, 4);
        std::memcpy(&sec.characteristics, raw + 36, 4);
        out.sections.push_back(std::move(sec));
    }
    return true;
}

// Converts parsed PE section records into readable/executable ranges relative
// to the beginning of an image of `image_size` bytes. Every section range is
// checked against that span before being emitted.
inline bool collect_pe64_ranges(const PeImageInfo &info, std::size_t image_size,
                                std::vector<std::pair<std::size_t, std::size_t>> &readable,
                                std::vector<std::pair<std::size_t, std::size_t>> &executable,
                                std::string &error) {
    readable.clear();
    executable.clear();
    if (!image_size) {
        error = "PE image span is empty";
        return false;
    }
    for (const auto &sec : info.sections) {
        const std::size_t begin = sec.virtual_address;
        const std::size_t virtual_size = sec.virtual_size ? sec.virtual_size : sec.raw_size;
        if (!virtual_size) continue;
        if (begin > image_size || virtual_size > image_size - begin) {
            error = "PE section outside image: " + sec.name;
            return false;
        }
        const auto range = std::make_pair(begin, begin + virtual_size);
        if (sec.characteristics & 0x40000000u) readable.push_back(range);  // IMAGE_SCN_MEM_READ
        if (sec.characteristics & 0x20000000u) executable.push_back(range); // IMAGE_SCN_MEM_EXECUTE
    }
    return true;
}

// Verifies an x86-64 build-type accessor candidate returning a string.
// Supported return forms:
//   48 8D 05 <disp32> C3  LEA rax, [rip+disp]  -> direct "release\0" string
//   48 8B 05 <disp32> C3  MOV rax, [rip+disp]  -> pointer slot holding a VA
// The MOV form reads the slot's 8-byte absolute pointer, rebases it through
// `image_base` (the runtime address of bytes[0]) and requires both the slot and
// the dereferenced string to lie inside mapped readable ranges.
inline bool verify_release_string_candidate(
    const std::uint8_t *bytes, std::size_t size, std::uint64_t image_base,
    std::size_t candidate_offset,
    const std::vector<std::pair<std::size_t, std::size_t>> &readable) {
    constexpr std::size_t kInstructionSize = 7;
    constexpr std::size_t kReleaseStringSize = 8; // "release\0"
    if (!bytes || candidate_offset > size ||
        candidate_offset > static_cast<std::size_t>(std::numeric_limits<std::int64_t>::max()) ||
        kInstructionSize > size - candidate_offset)
        return false;
    const auto *code = bytes + candidate_offset;
    const bool is_lea = code[0] == 0x48 && code[1] == 0x8D && code[2] == 0x05;
    const bool is_mov = code[0] == 0x48 && code[1] == 0x8B && code[2] == 0x05;
    if (!is_lea && !is_mov) return false;
    std::int32_t displacement = 0;
    std::memcpy(&displacement, code + 3, sizeof(displacement));
    const auto target = static_cast<std::int64_t>(candidate_offset) + kInstructionSize + displacement;
    if (target < 0 || static_cast<std::uint64_t>(target) >= size) return false;
    const auto target_offset = static_cast<std::size_t>(target);
    const auto mapped = [&](std::size_t offset, std::size_t width) {
        for (const auto &[begin, end] : readable)
            if (offset >= begin && offset <= end && width <= end - offset) return true;
        return false;
    };
    if (is_lea) {
        if (target_offset > size || kReleaseStringSize > size - target_offset) return false;
        if (!mapped(target_offset, kReleaseStringSize)) return false;
        return std::memcmp(bytes + target_offset, "release", kReleaseStringSize) == 0;
    }
    if (target_offset > size || sizeof(std::uint64_t) > size - target_offset) return false;
    if (!mapped(target_offset, sizeof(std::uint64_t))) return false;
    std::uint64_t pointer_va = 0;
    std::memcpy(&pointer_va, bytes + target_offset, sizeof(pointer_va));
    if (pointer_va < image_base) return false;
    const std::uint64_t rva = pointer_va - image_base;
    if (rva > size) return false;
    const auto string_offset = static_cast<std::size_t>(rva);
    if (kReleaseStringSize > size - string_offset) return false;
    if (!mapped(string_offset, kReleaseStringSize)) return false;
    return std::memcmp(bytes + string_offset, "release", kReleaseStringSize) == 0;
}

struct PeImportRef {
    std::string dll;
    std::string name;
    std::uint16_t ordinal = 0;
    bool by_ordinal = false;
    std::size_t iat_rva = 0;
};

// Bounds-checked walk of a mapped PE64 Import Directory. Used after
// LoadLibraryExW to patch SDK IAT slots in the OS-mapped module image.
inline bool parse_pe64_imports(const std::uint8_t *base, std::size_t size,
                               const PeImageInfo &info, std::vector<PeImportRef> &out,
                               std::string &error) {
    out.clear();
    if (!info.import_rva || info.import_rva >= size) return true;
    ByteView view(base, size);
    const std::size_t import_off = info.import_rva;
    std::size_t desc_off = import_off;
    constexpr std::size_t kDescriptorSize = 20;
    constexpr std::size_t kMaxDescriptors = 4096;
    bool terminated = false;
    for (std::size_t descriptor = 0; descriptor < kMaxDescriptors; ++descriptor) {
        std::size_t desc_end = 0;
        if (!checked_add_size(desc_off, kDescriptorSize, desc_end) || desc_end > size) {
            error = "unterminated PE import directory";
            return false;
        }
        std::uint32_t original = 0, name_rva = 0, first = 0;
        if (!view.read_u32(desc_off + 0, original) ||
            !view.read_u32(desc_off + 12, name_rva) ||
            !view.read_u32(desc_off + 16, first)) {
            error = "truncated PE import descriptor";
            return false;
        }
        if (!original && !name_rva && !first) {
            terminated = true;
            break;
        }
        if (!name_rva || !first) {
            error = "invalid PE import descriptor";
            return false;
        }
        std::string dll;
        if (!view.read_cstring(name_rva, dll) || dll.empty()) {
            error = "PE import DLL name outside image";
            return false;
        }
        const std::size_t thunk_table = original ? original : first;
        const std::size_t iat_table = first;
        constexpr std::size_t kMaxThunks = 65536;
        bool thunk_terminated = false;
        for (std::size_t index = 0; index < kMaxThunks; ++index) {
            std::size_t lookup_off = 0, iat_off = 0;
            if (!checked_add_size(thunk_table, index * 8, lookup_off) ||
                !checked_add_size(iat_table, index * 8, iat_off) ||
                lookup_off > size || iat_off > size || size - lookup_off < 8 || size - iat_off < 8) {
                error = "PE import thunk table outside image";
                return false;
            }
            std::uint64_t thunk = 0;
            if (!view.read_u64(lookup_off, thunk)) {
                error = "truncated PE import thunk";
                return false;
            }
            if (!thunk) {
                thunk_terminated = true;
                break;
            }
            PeImportRef ref;
            ref.dll = dll;
            ref.iat_rva = iat_off;
            if (thunk & (1ull << 63)) {
                ref.by_ordinal = true;
                ref.ordinal = static_cast<std::uint16_t>(thunk & 0xffff);
            } else {
                const auto name_offset = static_cast<std::size_t>(thunk & 0x7fffffffULL);
                if (name_offset + 2 > size || !view.read_cstring(name_offset + 2, ref.name) ||
                    ref.name.empty()) {
                    error = "PE import name outside image";
                    return false;
                }
            }
            out.push_back(std::move(ref));
        }
        if (!thunk_terminated) {
            error = "unterminated PE import thunk table";
            return false;
        }
        desc_off = desc_end;
    }
    if (!terminated) {
        error = "unterminated PE import directory";
        return false;
    }
    return true;
}

inline bool pe64_imported_dll_is(const std::string &actual, std::string_view contract) {
    if (contract.empty()) return false;
    std::string expected(contract);
    expected += ".dll";
    if (actual.size() != expected.size()) return false;
#if defined(_WIN32)
    return _stricmp(actual.c_str(), expected.c_str()) == 0;
#else
    for (std::size_t i = 0; i < actual.size(); ++i) {
        const unsigned char a = static_cast<unsigned char>(actual[i]);
        const unsigned char b = static_cast<unsigned char>(expected[i]);
        const unsigned char al = (a >= 'A' && a <= 'Z') ? static_cast<unsigned char>(a + 32) : a;
        const unsigned char bl = (b >= 'A' && b <= 'Z') ? static_cast<unsigned char>(b + 32) : b;
        if (al != bl) return false;
    }
    return true;
#endif
}

// Mach-O file vm_address coordinates are based on the preferred __TEXT
// virtual address (e.g. 0x100000000 for x86_64 executables), while
// NativeImage.bytes starts at the runtime image base. Convert section addresses
// to relative span offsets with overflow-safe bounds checks.
inline bool macho_vmaddr_to_span_offset(std::uint64_t vm_address,
                                        std::uint64_t preferred_text_vmaddr,
                                        std::uint64_t section_size,
                                        std::uint64_t span_size,
                                        std::uint64_t &out_offset) {
    if (vm_address < preferred_text_vmaddr) return false;
    const std::uint64_t offset = vm_address - preferred_text_vmaddr;
    if (offset > span_size || section_size > span_size - offset) return false;
    out_offset = offset;
    return true;
}

// Matches GumImports.cpp's Mach-O collector rule: strip exactly one platform
// leading underscore (C `_foo` -> `foo`, C++ `__ZN...` -> `_ZN...`).
inline std::string normalize_macho_symbol_name(std::string_view raw) {
    if (!raw.empty() && raw.front() == '_') raw.remove_prefix(1);
    return std::string(raw);
}

// Selects the preferred __TEXT segment base from a list of Mach-O segment
// (name, vm_address) pairs; falls back to the module's preferred_address.
inline std::uint64_t macho_preferred_text_base(const std::vector<std::pair<std::string, std::uint64_t>> &segments,
                                               std::uint64_t module_preferred_address) {
    for (const auto &[name, vmaddr] : segments) {
        if (name == "__TEXT") return vmaddr;
    }
    return module_preferred_address;
}

} // namespace ds::platform
