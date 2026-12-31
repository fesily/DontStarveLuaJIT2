#include "GumElf.hpp"

#include "GumImage.hpp"

namespace native_sdk::elf {
    ModuleInspection inspect(ModuleImage &image, const ContractSymbols &catalog) {
        static const bool initialized = [] { gum_init(); return true; }();
        (void) initialized;
        const auto &bytes = image.bytes;
        if (bytes.size() < 64) throw std::runtime_error("truncated ELF");
        gum::Image snapshot(bytes);
        auto module = snapshot.elf();
        auto *elf = module.get();
        ModuleInspection result{};
        result.format = PluginFormat::Elf;
        result.architecture = gum::elf_architecture(elf);
        if (const auto *name = gum_elf_module_get_soname(elf); name && *name) image.soname = name;
        result.file_sha256 = snapshot.sha256();

        std::map<std::string, Section> sections;
        bool unsupported = false;
        gum::enumerate(elf, gum_elf_module_enumerate_sections, [&](const GumElfSectionDetails &s) {
            if (!(s.flags & GUM_ELF_SECTION_FLAG_ALLOC) || s.type == GUM_ELF_SECTION_NOBITS) return;
            if (s.offset > bytes.size() || s.size > bytes.size() - s.offset)
                throw std::runtime_error("invalid ELF section bounds");
            const std::string_view name(s.name);
            if (s.type == GUM_ELF_SECTION_REL || s.type == 0x60000001 || s.type == 0x60000002) unsupported = true;
            if (s.type == GUM_ELF_SECTION_RELA && (s.entry_size != 24 || s.size % 24))
                throw std::runtime_error("invalid ELF RELA");
            if (name != ".natsdk" && name != ".dynsym" && name != ".dynstr" &&
                name != ".rela.plt" && name != ".got.plt" && name != ".rela.dyn" && name != ".got") return;
            if ((name == ".dynsym" && (s.type != GUM_ELF_SECTION_DYNSYM || s.entry_size != 24 || s.size % 24)) ||
                (name == ".dynstr" && s.type != GUM_ELF_SECTION_STRTAB) ||
                ((name == ".rela.plt" || name == ".rela.dyn") && s.type != GUM_ELF_SECTION_RELA) ||
                ((name == ".natsdk" || name == ".got.plt" || name == ".got") && s.type != GUM_ELF_SECTION_PROGBITS))
                throw std::runtime_error("invalid ELF section: " + std::string(name));
            Section section{s.name, gum_elf_module_translate_to_offline(elf, s.address), s.offset, s.size};
            if (!sections.emplace(section.name, section).second)
                throw std::runtime_error("duplicate ELF section: " + section.name);
        });
        auto require = [&](const char *name) -> const Section & {
            auto it = sections.find(name);
            if (it == sections.end()) throw std::runtime_error(std::string("missing ELF section: ") + name);
            return it->second;
        };
        const auto &descriptor = require(".natsdk");
        const auto &symbols = require(".dynsym");
        image.identity = {descriptor, symbols, require(".dynstr")};
        result.descriptor = bytes.substr(descriptor.offset, descriptor.size);
        // Gum skips STN_UNDEF (index 0) and omits st_other from its public symbol details.
        std::size_t index = 1;
        gum::enumerate(elf, gum_elf_module_enumerate_dynamic_symbols, [&](const GumElfSymbolDetails &s) {
            if (index >= symbols.size / 24) throw std::runtime_error("invalid dynamic symbol count");
            const unsigned visibility = bytes[symbols.offset + 24 * index++ + 5] & 3;
            const bool defined = s.shdr_index != GUM_ELF_SHDR_INDEX_UNDEF;
            const bool exported = defined && s.section && (s.bind == GUM_ELF_BIND_GLOBAL || s.bind == GUM_ELF_BIND_WEAK)
                                  && (visibility == 0 || visibility == 3);
            const std::string_view name(s.name);
            if (name == "NativeModuleInitialize" || name == "NativeModuleShutdown") {
                auto &flag = name == "NativeModuleInitialize" ? result.initialize : result.shutdown;
                if (!exported || flag || s.type != GUM_ELF_SYMBOL_FUNC)
                    throw std::runtime_error("invalid lifecycle export: " + std::string(name));
                flag = true;
            } else if (legacy_entrypoint(name)) {
                result.legacy = true;
            } else if (catalog.recognizes(name)) {
                if (!defined) {
                    const auto expected = catalog.globals.contains(name) ? GUM_ELF_SYMBOL_OBJECT : GUM_ELF_SYMBOL_FUNC;
                    if (s.bind != GUM_ELF_BIND_GLOBAL || (s.type != GUM_ELF_SYMBOL_NOTYPE && s.type != expected)
                        || !result.symbols.imports.emplace(name).second)
                        throw std::runtime_error("invalid SDK import: " + std::string(name));
                } else if (exported) result.symbols.exports.emplace(name);
            }
        });
        if (index != symbols.size / 24) throw std::runtime_error("incomplete ELF dynamic symbol enumeration");
        if (result.symbols.imports.empty()) return result;
        if (unsupported) throw std::runtime_error("unsupported ELF relocation encoding");
        const bool arm = result.architecture == ModuleArch::Arm64;
        const guint32 jump = arm ? guint32(GUM_ELF_ARM64_JUMP_SLOT) : guint32(GUM_ELF_X64_JUMP_SLOT);
        const guint32 global = arm ? guint32(GUM_ELF_ARM64_GLOB_DAT) : guint32(GUM_ELF_X64_GLOB_DAT);
        std::map<std::size_t, std::size_t> remaining;
        for (auto name: {".rela.plt", ".rela.dyn"}) {
            if (!sections.contains(name)) continue;
            const auto &section = require(name);
            image.identity.push_back(section);
            if (!remaining.emplace(section.offset, section.size / 24).second)
                throw std::runtime_error("overlapping ELF relocation tables");
        }
        gum::enumerate(elf, gum_elf_module_enumerate_relocations, [&](const GumElfRelocationDetails &r) {
            if (r.parent && remaining.contains(r.parent->offset)) {
                auto &count = remaining.at(r.parent->offset);
                if (!count) throw std::runtime_error("unexpected ELF relocation count");
                --count;
            }
            if (!r.symbol || !r.symbol->name || !result.symbols.imports.contains(r.symbol->name)) return;
            const bool data = catalog.globals.contains(r.symbol->name);
            const auto *plt_rela = sections.contains(".rela.plt") ? &sections.at(".rela.plt") : nullptr;
            const auto *dyn_rela = sections.contains(".rela.dyn") ? &sections.at(".rela.dyn") : nullptr;
            const bool in_plt = r.parent && plt_rela && r.parent->offset == plt_rela->offset;
            const bool in_dyn = r.parent && dyn_rela && r.parent->offset == dyn_rela->offset;
            // Functions import both call targets (JUMP_SLOT) and address references (GLOB_DAT).
            const auto *rela = data ? (in_dyn ? dyn_rela : nullptr)
                                 : in_plt ? plt_rela : in_dyn ? dyn_rela : nullptr;
            const auto *got = !rela ? nullptr
                              : (rela == plt_rela ? (sections.contains(".got.plt") ? &sections.at(".got.plt") : nullptr)
                                                  : (sections.contains(".got") ? &sections.at(".got") : nullptr));
            const std::size_t reserved = rela == plt_rela ? 24 : 0;
            const guint32 expected_relocation = rela == plt_rela ? jump : global;
            const auto offset = gum_elf_module_translate_to_offline(elf, r.address);
            if (!rela || !got || !r.parent || r.parent->offset != rela->offset || r.type != expected_relocation ||
                r.addend || r.symbol->shdr_index != GUM_ELF_SHDR_INDEX_UNDEF ||
                offset % 8 || got->size < reserved + 8 || offset < got->address || offset - got->address < reserved ||
                offset - got->address > got->size - 8)
                throw std::runtime_error(std::string("unsupported SDK relocation: ") + r.symbol->name);
            image.slots[r.symbol->name].push_back(offset);
        });
        for (const auto &[offset, count]: remaining)
            if (count) throw std::runtime_error("incomplete ELF relocations");
        if (image.slots.size() != result.symbols.imports.size())
            throw std::runtime_error("incomplete SDK relocations");
        return result;
    }
}// namespace native_sdk::elf
