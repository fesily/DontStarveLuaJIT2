// Offline unit tests for platform-independent PE64/Mach-O layout helpers used
// by the Windows/macOS Native SDK host backends.
#include "PlatformModuleLayout.hpp"

#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>
#include <utility>
#include <vector>

using namespace ds::platform;

namespace {

void put16(std::vector<std::uint8_t> &b, std::size_t off, std::uint16_t v) {
    std::memcpy(b.data() + off, &v, 2);
}
void put32(std::vector<std::uint8_t> &b, std::size_t off, std::uint32_t v) {
    std::memcpy(b.data() + off, &v, 4);
}
void put64(std::vector<std::uint8_t> &b, std::size_t off, std::uint64_t v) {
    std::memcpy(b.data() + off, &v, 8);
}
void puts_at(std::vector<std::uint8_t> &b, std::size_t off, const char *s) {
    std::memcpy(b.data() + off, s, std::strlen(s) + 1);
}

struct PeBuilder {
    std::vector<std::uint8_t> bytes;
    std::size_t nt = 0x80;
    std::size_t opt = 0x80 + 24;
    std::size_t sections = 0x80 + 24 + 240;
    PeBuilder() : bytes(0x2000, 0) {
        put16(bytes, 0, 0x5A4D); // MZ
        put32(bytes, 0x3C, static_cast<std::uint32_t>(nt));
        put32(bytes, nt, 0x00004550); // PE\0\0
        put16(bytes, nt + 4 + 0, 0x8664); // IMAGE_FILE_MACHINE_AMD64
        put16(bytes, nt + 4 + 2, 3);
        put16(bytes, nt + 4 + 16, 240);
        put16(bytes, nt + 4 + 18, 0x2022); // DLL | EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        put16(bytes, opt + 0, 0x020B);
        put32(bytes, opt + 16, 0x1000); // entry point
        put32(bytes, opt + 56, 0x10000); // SizeOfImage
        put32(bytes, opt + 60, 0x400); // SizeOfHeaders
        put32(bytes, opt + 108, 16);
        put32(bytes, opt + 112, 0x3000); // export RVA
        put32(bytes, opt + 116, 0x80);
        put32(bytes, opt + 120, 0x1000); // import RVA
        put32(bytes, opt + 124, 0x100);
    }
    void section(std::size_t idx, const char *name, std::uint32_t vsize, std::uint32_t vaddr,
                 std::uint32_t rsize, std::uint32_t roff, std::uint32_t characteristics) {
        const std::size_t off = sections + idx * 40;
        std::memcpy(bytes.data() + off, name, std::strlen(name));
        put32(bytes, off + 8, vsize);
        put32(bytes, off + 12, vaddr);
        put32(bytes, off + 16, rsize);
        put32(bytes, off + 20, roff);
        put32(bytes, off + 36, characteristics);
    }
    // Add a single import descriptor for CoreVmSdk.dll importing by name.
    void import_rva() {
        // descriptor array at 0x1000: one descriptor + terminator
        put32(bytes, 0x1000 + 0, 0x1060); // OriginalFirstThunk
        put32(bytes, 0x1000 + 12, 0x1100); // Name RVA
        put32(bytes, 0x1000 + 16, 0x1080); // FirstThunk (IAT)
        put32(bytes, 0x1000 + 20, 0); // terminator descriptor
        puts_at(bytes, 0x1100, "CoreVmSdk.dll");
        puts_at(bytes, 0x1200, "GetCoreVm");
        put16(bytes, 0x1200 - 2, 0); // Hint in IMAGE_IMPORT_BY_NAME
        put64(bytes, 0x1060, 0x11FE); // INT entry points to IMAGE_IMPORT_BY_NAME at RVA 0x11FE
        put64(bytes, 0x1068, 0);
        put64(bytes, 0x1080, 0);
    }
};

bool expect(bool cond, const char *message) {
    if (!cond) std::cerr << "FAIL: " << message << "\n";
    return cond;
}

bool test_pe_valid_and_rejects() {
    PeBuilder pe;
    pe.section(0, ".text", 0x700, 0x1000, 0x700, 0x400, 0x60000020);
    pe.import_rva();
    pe.section(1, ".rdata", 0x200, 0x2000, 0x200, 0xB00, 0x40000040);
    pe.section(2, ".data", 0x100, 0x3000, 0x100, 0xD00, 0xC0000040);
    PeImageInfo info;
    std::string error;
    if (!expect(parse_pe64_headers(pe.bytes.data(), pe.bytes.size(), info, error),
                "valid synthetic PE64 headers parse")) {
        std::cerr << "  error=" << error << "\n";
        return false;
    }
    if (!expect(info.machine == 0x8664 && info.section_count == 3 &&
                    info.section_table_offset == pe.sections &&
                    info.sections.size() == 3 && info.sections[0].name == ".text" &&
                    info.sections[0].virtual_address == 0x1000 &&
                    info.sections[0].raw_offset == 0x400 &&
                    info.sections[1].name == ".rdata" &&
                    info.sections[2].virtual_address == 0x3000 &&
                    info.import_rva == 0x1000 && info.export_rva == 0x3000,
                "PE header/section fields come from the real section table")) {
        return false;
    }
    std::vector<std::pair<std::size_t, std::size_t>> readable, executable;
    if (!expect(collect_pe64_ranges(info, 0x10000, readable, executable, error),
                "valid PE range collection")) {
        std::cerr << "  error=" << error << "\n";
        return false;
    }
    if (!expect(readable.size() == 3 && executable.size() == 1 &&
                    readable[0] == std::make_pair<std::size_t, std::size_t>(0x1000, 0x1700) &&
                    executable[0] == std::make_pair<std::size_t, std::size_t>(0x1000, 0x1700) &&
                    readable[2] == std::make_pair<std::size_t, std::size_t>(0x3000, 0x3100),
                "PE readable/executable ranges")) {
        return false;
    }
    std::vector<PeImportRef> imports;
    if (!expect(parse_pe64_imports(pe.bytes.data(), pe.bytes.size(), info, imports, error),
                "valid PE import directory parses")) {
        std::cerr << "  error=" << error << "\n";
        return false;
    }
    if (!expect(imports.size() == 1 && imports[0].dll == "CoreVmSdk.dll" &&
                    imports[0].name == "GetCoreVm" && imports[0].iat_rva == 0x1080,
                "PE import reference fields")) {
        return false;
    }

    // Truncated section table must be rejected, never read past the buffer.
    {
        PeImageInfo bad;
        error.clear();
        const std::size_t cut = pe.sections + 3 * 40 - 1;
        if (!expect(!parse_pe64_headers(pe.bytes.data(), cut, bad, error) &&
                        error.find("section table") != std::string::npos,
                    "truncated PE section table rejected")) {
            return false;
        }
    }
    // e_lfanew outside the image must be rejected without overflow.
    {
        PeBuilder bad = pe;
        put32(bad.bytes, 0x3C, 0xFFFFFFF0u);
        PeImageInfo out;
        error.clear();
        if (!expect(!parse_pe64_headers(bad.bytes.data(), bad.bytes.size(), out, error),
                    "out-of-range e_lfanew rejected")) {
            return false;
        }
    }
    // Section virtual range beyond the supplied span must be rejected.
    {
        error.clear();
        std::vector<std::pair<std::size_t, std::size_t>> r, e;
        if (!expect(!collect_pe64_ranges(info, 0x2000, r, e, error) &&
                        error.find("outside image") != std::string::npos,
                    "PE section outside image rejected")) {
            return false;
        }
    }
    // Truncated import name must be rejected.
    {
        std::vector<std::uint8_t> cut(pe.bytes.begin(), pe.bytes.begin() + 0x1202);
        std::vector<PeImportRef> out;
        error.clear();
        if (!expect(!parse_pe64_imports(cut.data(), cut.size(), info, out, error),
                    "truncated PE import name rejected")) {
            return false;
        }
    }
    // Import descriptor table truncated before its terminator must be rejected.
    {
        PeImageInfo bad_info = info;
        bad_info.import_rva = static_cast<std::uint32_t>(pe.bytes.size() - 4);
        std::vector<PeImportRef> out;
        error.clear();
        if (!expect(!parse_pe64_imports(pe.bytes.data(), pe.bytes.size(), bad_info, out, error) &&
                        error.find("unterminated PE import directory") != std::string::npos,
                    "unterminated PE import directory rejected")) {
            return false;
        }
    }
    return true;
}

bool test_verify_release_string() {
    constexpr std::uint64_t kImageBase = 0x140000000ULL;
    PeBuilder pe;
    put64(pe.bytes, pe.opt + 24, kImageBase); // nonzero PE ImageBase
    pe.section(0, ".text", 0x700, 0x1000, 0x700, 0x400, 0x60000020);
    pe.section(1, ".rdata", 0x200, 0x2000, 0x200, 0xB00, 0x40000040);
    PeImageInfo info;
    std::string error;
    if (!expect(parse_pe64_headers(pe.bytes.data(), pe.bytes.size(), info, error) &&
                    info.image_base == kImageBase,
                "synthetic PE64 with nonzero ImageBase parses")) {
        std::cerr << "  error=" << error << "\n";
        return false;
    }
    std::vector<std::pair<std::size_t, std::size_t>> readable, executable;
    if (!expect(collect_pe64_ranges(info, 0x10000, readable, executable, error),
                "synthetic PE64 ranges for release-string filter")) {
        std::cerr << "  error=" << error << "\n";
        return false;
    }

    // Mapped image bytes are RVA-indexed, matching NativeImage in the host.
    std::vector<std::uint8_t> image(0x10000, 0);
    const auto emit_access = [&](std::size_t offset, std::uint8_t opcode, std::int32_t disp) {
        image[offset] = 0x48;
        image[offset + 1] = opcode;
        image[offset + 2] = 0x05;
        std::memcpy(image.data() + offset + 3, &disp, sizeof(disp));
        image[offset + 7] = 0xC3;
    };
    const auto verify = [&](std::size_t offset) {
        return verify_release_string_candidate(image.data(), image.size(), kImageBase, offset,
                                               readable);
    };
    const auto write_string = [&](std::size_t offset, const char *text) {
        std::memcpy(image.data() + offset, text, std::strlen(text) + 1);
    };

    // (a) 48 8D 05 LEA directly references the "release" string.
    constexpr std::size_t kLeaOffset = 0x1010;
    constexpr std::size_t kLeaTarget = 0x2100;
    emit_access(kLeaOffset, 0x8D, static_cast<std::int32_t>(kLeaTarget - (kLeaOffset + 7)));
    write_string(kLeaTarget, "release");
    if (!expect(verify(kLeaOffset), "48 8D 05 direct release string accepted")) return false;
    write_string(kLeaTarget, "dev");
    if (!expect(!verify(kLeaOffset), "48 8D 05 non-release string rejected")) return false;
    write_string(kLeaTarget, "release");

    // (b) 48 8B 05 MOV reads the address from an absolute pointer slot.
    constexpr std::size_t kMovOffset = 0x1030;
    constexpr std::size_t kSlotOffset = 0x21F0;
    constexpr std::size_t kReleaseOffset = 0x2120;
    emit_access(kMovOffset, 0x8B, static_cast<std::int32_t>(kSlotOffset - (kMovOffset + 7)));
    put64(image, kSlotOffset, kImageBase + kReleaseOffset);
    write_string(kReleaseOffset, "release");
    if (!expect(verify(kMovOffset), "48 8B 05 pointer slot to release string accepted")) {
        return false;
    }

    // (c) Pointer slots to other build strings ("dev"/"768999") are rejected.
    constexpr std::size_t kDevOffset = 0x2140;
    constexpr std::size_t kRevisionOffset = 0x2160;
    write_string(kDevOffset, "dev");
    write_string(kRevisionOffset, "768999");
    put64(image, kSlotOffset, kImageBase + kDevOffset);
    if (!expect(!verify(kMovOffset), "48 8B 05 pointer slot to dev rejected")) return false;
    put64(image, kSlotOffset, kImageBase + kRevisionOffset);
    if (!expect(!verify(kMovOffset), "48 8B 05 pointer slot to 768999 rejected")) return false;

    // (d) Out-of-bounds slot/pointer targets are rejected.
    put64(image, kSlotOffset, kImageBase + image.size() + 0x100);
    if (!expect(!verify(kMovOffset), "pointer slot target beyond image rejected")) return false;
    put64(image, kSlotOffset, kImageBase - 1);
    if (!expect(!verify(kMovOffset), "pointer slot target below image base rejected")) return false;

    constexpr std::size_t kUnmappedSlotOffset = 0x1050;
    emit_access(kUnmappedSlotOffset, 0x8B,
                static_cast<std::int32_t>(0x1FF0 - (kUnmappedSlotOffset + 7)));
    if (!expect(!verify(kUnmappedSlotOffset), "pointer slot outside readable ranges rejected")) {
        return false;
    }
    constexpr std::size_t kOverflowSlotOffset = 0x1070;
    emit_access(kOverflowSlotOffset, 0x8B, std::numeric_limits<std::int32_t>::max());
    if (!expect(!verify(kOverflowSlotOffset), "pointer slot instruction outside image rejected")) {
        return false;
    }
    return true;
}

bool test_macho_helpers() {
    std::uint64_t offset = 0;
    if (!expect(macho_vmaddr_to_span_offset(0x100001000ULL, 0x100000000ULL, 0x200, 0x5000, offset) &&
                    offset == 0x1000,
                "Mach-O preferred base subtraction")) {
        return false;
    }
    if (!expect(!macho_vmaddr_to_span_offset(0x0FFFFF000ULL, 0x100000000ULL, 0x10, 0x5000, offset),
                "Mach-O vmaddr below preferred __TEXT base rejected")) {
        return false;
    }
    if (!expect(!macho_vmaddr_to_span_offset(0x100004F00ULL, 0x100000000ULL, 0x200, 0x5000, offset),
                "Mach-O section overflow past span rejected")) {
        return false;
    }
    const auto base = macho_preferred_text_base(
        {{"__PAGEZERO", 0}, {"__TEXT", 0x100000000ULL}, {"__DATA", 0x100010000ULL}}, 0);
    if (!expect(base == 0x100000000ULL &&
                    macho_preferred_text_base({{"__DATA", 0x55}}, 0x1234) == 0x1234,
                "Mach-O preferred __TEXT selection and fallback")) {
        return false;
    }
    if (!expect(normalize_macho_symbol_name("_foo") == "foo" &&
                    normalize_macho_symbol_name("__ZN3dst6sdk_v16CoreVm10lua_moduleEv") ==
                        "_ZN3dst6sdk_v16CoreVm10lua_moduleEv" &&
                    normalize_macho_symbol_name("__ZN12InjectorHost15GetInjectorHostEv") ==
                        "_ZN12InjectorHost15GetInjectorHostEv" &&
                    normalize_macho_symbol_name("__ZN9CoreVmSdk9GetCoreVmEv") ==
                        "_ZN9CoreVmSdk9GetCoreVmEv" &&
                    normalize_macho_symbol_name("foo") == "foo" &&
                    normalize_macho_symbol_name("_") == "",
                "Mach-O prefix underscore normalization (C, HostTarget, provider accessor)")) {
        return false;
    }
    return true;
}

} // namespace

int main() {
    if (!test_pe_valid_and_rejects()) return 1;
    if (!test_verify_release_string()) return 1;
    if (!test_macho_helpers()) return 1;
    std::cout << "platform layout helpers ok\n";
    return 0;
}
