#include "DontStarveSignature.hpp"
#include "SignatureJson.hpp"
#include "Signature.hpp"
#include "FunctionRanges.hpp"
#include "MemorySignature.hpp"
#include "ModuleSections.hpp"
#include "ctx.hpp"
#include "disasm.h"
#include "UniqueSignature.hpp"
#include "ProviderDesc.hpp"
#include "signature_providers.hpp"

#include <elf.h>
#include <sys/mman.h>
#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <type_traits>
#include <vector>
#include <spdlog/spdlog.h>

namespace {

    // Map data only: no game code, constructors, Steam, or game-directory writes.
    class ElfImage {
        std::vector<uint8_t> file;
        uint8_t *mapping = nullptr;
        size_t mapping_size = 0;
        uintptr_t preferred_base = 0;

        template<class T>
        T read(size_t offset) const {
            if (offset > file.size() || sizeof(T) > file.size() - offset) throw std::runtime_error("truncated ELF");
            T result;
            std::memcpy(&result, file.data() + offset, sizeof(T));
            return result;
        }

        template<bool Is64>
        void load_image(const char *path) {
            using Ehdr = std::conditional_t<Is64, Elf64_Ehdr, Elf32_Ehdr>;
            using Phdr = std::conditional_t<Is64, Elf64_Phdr, Elf32_Phdr>;
            using Shdr = std::conditional_t<Is64, Elf64_Shdr, Elf32_Shdr>;
            using Sym = std::conditional_t<Is64, Elf64_Sym, Elf32_Sym>;
            const auto header = read<Ehdr>(0);
            if (std::memcmp(header.e_ident, ELFMAG, SELFMAG) ||
                header.e_ident[EI_CLASS] != (Is64 ? ELFCLASS64 : ELFCLASS32) ||
                header.e_ident[EI_DATA] != ELFDATA2LSB ||
                header.e_machine != (Is64 ? EM_X86_64 : EM_386) ||
                header.e_phentsize != sizeof(Phdr) || header.e_shentsize != sizeof(Shdr)) {
                throw std::runtime_error(Is64 ? "need ELF x64" : "need ELF x86");
            }
            preferred_base = UINTPTR_MAX;
            uint64_t end = 0;
            for (size_t i = 0; i < header.e_phnum; ++i) {
                const auto ph = read<Phdr>(header.e_phoff + i * header.e_phentsize);
                if (ph.p_type != PT_LOAD) continue;
                const auto page = static_cast<uintptr_t>(ph.p_vaddr & ~uint64_t{0xfff});
                preferred_base = std::min(preferred_base, page);
                end = std::max<uint64_t>(end, static_cast<uint64_t>(ph.p_vaddr) + ph.p_memsz);
            }
            if (preferred_base == UINTPTR_MAX || end <= preferred_base || end - preferred_base > 512 * 1024 * 1024)
                throw std::runtime_error("invalid ELF mapping");
            mapping_size = end - preferred_base;
            mapping = static_cast<uint8_t *>(mmap(nullptr, mapping_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
            if (mapping == MAP_FAILED) throw std::runtime_error("mmap failed");
            for (size_t i = 0; i < header.e_phnum; ++i) {
                const auto ph = read<Phdr>(header.e_phoff + i * header.e_phentsize);
                if (ph.p_type != PT_LOAD) continue;
                if (ph.p_offset > file.size() || ph.p_filesz > file.size() - ph.p_offset || ph.p_filesz > ph.p_memsz)
                    throw std::runtime_error("invalid ELF segment");
                std::memcpy(mapping + (ph.p_vaddr - preferred_base), file.data() + ph.p_offset, ph.p_filesz);
            }
            const uintptr_t bias = reinterpret_cast<uintptr_t>(mapping) - preferred_base;

            std::vector<Shdr> shdrs(header.e_shnum);
            for (size_t i = 0; i < header.e_shnum; ++i) {
                shdrs[i] = read<Shdr>(header.e_shoff + i * header.e_shentsize);
            }
            const auto names = header.e_shstrndx < shdrs.size()
                                       ? shdrs[header.e_shstrndx]
                                       : Shdr{};
            std::vector<std::string> section_names(header.e_shnum);
            for (size_t i = 0; i < header.e_shnum; ++i) {
                const auto &sh = shdrs[i];
                if (names.sh_offset + sh.sh_name >= file.size())
                    throw std::runtime_error("invalid ELF section name");
                section_names[i] = std::string{
                        reinterpret_cast<const char *>(file.data() + names.sh_offset + sh.sh_name)};
                if (sh.sh_flags & SHF_ALLOC) {
                    GumMemoryRange range{bias + sh.sh_addr, static_cast<gsize>(sh.sh_size)};
                    module.sections[section_names[i]] = range;
                    if (section_names[i] == ".text") module.text = range;
                    else if (section_names[i] == ".rodata") module.rodata = range;
                    else if (section_names[i] == ".plt") module.plt = range;
                    else if (section_names[i] == ".got.plt") module.got_plt = range;
                    else if (section_names[i] == ".bss") module.bss = range;
                }
            }
            module.got_base = 0;
            if (module.got_plt.base_address != 0) {
                module.got_base = module.got_plt.base_address;
            } else if (const auto got = module.sections.find(".got"); got != module.sections.end()) {
                module.got_base = got->second.base_address;
            }

            const auto load_symbols = [&](const Shdr &sh, bool dynamic) {
                const auto strings = sh.sh_link < shdrs.size() ? shdrs[sh.sh_link] : Shdr{};
                if (sh.sh_entsize == 0 || sh.sh_offset > file.size()) return;
                for (size_t off = 0; off + sizeof(Sym) <= sh.sh_size; off += sh.sh_entsize) {
                    const auto sym = read<Sym>(sh.sh_offset + off);
                    if (sym.st_name >= strings.sh_size) continue;
                    const std::string symbol{
                            reinterpret_cast<const char *>(file.data() + strings.sh_offset + sym.st_name)};
                    const auto type = Is64 ? ELF64_ST_TYPE(sym.st_info) : ELF32_ST_TYPE(sym.st_info);
                    const auto bind = Is64 ? ELF64_ST_BIND(sym.st_info) : ELF32_ST_BIND(sym.st_info);
                    if (type != STT_FUNC || sym.st_shndx == SHN_UNDEF) continue;
                    const auto address = bias + sym.st_value;
                    module.symbol_names[address] = symbol;
                    if (bind == STB_GLOBAL || bind == STB_WEAK) {
                        if (module.own_symbol_addresses.empty() || true) {
                            module.own_symbol_addresses.try_emplace(symbol, address);
                        }
                    }
                    if (dynamic && is_lua_signature_export(symbol)) {
                        exports.emplace_back(symbol, address);
                    }
                }
            };

            for (size_t i = 0; i < shdrs.size(); ++i) {
                if (shdrs[i].sh_type == SHT_SYMTAB || shdrs[i].sh_type == SHT_DYNSYM) {
                    load_symbols(shdrs[i], shdrs[i].sh_type == SHT_DYNSYM);
                }
            }

            const auto sym_for = [&](uint32_t index, const Shdr &symbols, Sym &out) -> bool {
                if (symbols.sh_entsize == 0) return false;
                const auto off = static_cast<size_t>(index) * symbols.sh_entsize;
                if (off + sizeof(Sym) > symbols.sh_size || symbols.sh_offset + off + sizeof(Sym) > file.size())
                    return false;
                out = read<Sym>(symbols.sh_offset + off);
                return true;
            };
            auto apply_relocation = [&](const Shdr &sh, const Shdr &symbols, uint64_t r_offset,
                                        uint32_t type, uint32_t sym_index, int64_t addend,
                                        const char *sym_name, bool sym_defined, uintptr_t sym_value) {
                const size_t width = Is64 ? 8 : 4;
                if (r_offset < preferred_base || r_offset - preferred_base + width > mapping_size)
                    throw std::runtime_error("invalid ELF relocation");
                uint64_t value = 0;
                bool write = false;
                if constexpr (Is64) {
                    if (type == R_X86_64_RELATIVE) {
                        value = bias + addend;
                        write = true;
                    } else if (type == R_X86_64_JUMP_SLOT || type == R_X86_64_GLOB_DAT ||
                               type == R_X86_64_64) {
                        if (sym_defined) value = bias + sym_value + addend;
                        write = true;
                    }
                } else {
                    if (type == R_386_RELATIVE) {
                        uint32_t existing = 0;
                        std::memcpy(&existing, mapping + (r_offset - preferred_base), sizeof(existing));
                        value = bias + existing;
                        write = true;
                    } else if (type == R_386_JMP_SLOT || type == R_386_GLOB_DAT) {
                        if (sym_defined) value = bias + sym_value;
                        write = true;
                    } else if (type == R_386_32) {
                        if (sym_defined) {
                            uint32_t existing = 0;
                            std::memcpy(&existing, mapping + (r_offset - preferred_base), sizeof(existing));
                            value = bias + sym_value + existing;
                            write = true;
                        }
                    }
                }
                if (!write) return;
                std::memcpy(mapping + (r_offset - preferred_base), &value, width);
                const bool is_plt = sh.sh_type == SHT_RELA || sh.sh_type == SHT_REL;
                const bool is_jump = Is64 ? (type == R_X86_64_JUMP_SLOT)
                                          : (type == R_386_JMP_SLOT);
                if (is_plt && is_jump) {
                    const auto slot = bias + r_offset;
                    if (sym_name != nullptr && sym_name[0] != '\0') {
                        module.import_slot_names.try_emplace(slot, sym_name);
                    }
                    module.import_slot_by_index.push_back(slot);
                }
            };

            for (size_t si = 0; si < shdrs.size(); ++si) {
                const auto &sh = shdrs[si];
                if (sh.sh_type != SHT_RELA && sh.sh_type != SHT_REL) continue;
                if (sh.sh_link >= shdrs.size()) continue;
                const auto &symbols = shdrs[sh.sh_link];
                if (symbols.sh_link >= shdrs.size()) continue;
                const auto strings = shdrs[symbols.sh_link];
                const bool is_plt_section = section_names[si].ends_with(".rel.plt") ||
                                            section_names[si].ends_with(".rela.plt");
                if (sh.sh_type == SHT_RELA) {
                    using Rela = std::conditional_t<Is64, Elf64_Rela, Elf32_Rela>;
                    if (sh.sh_entsize != sizeof(Rela)) continue;
                    for (size_t off = 0; off + sizeof(Rela) <= sh.sh_size; off += sh.sh_entsize) {
                        const auto reloc = read<Rela>(sh.sh_offset + off);
                        const auto info = static_cast<uint64_t>(reloc.r_info);
                        const auto type = Is64 ? static_cast<uint32_t>(ELF64_R_TYPE(info))
                                               : static_cast<uint32_t>(ELF32_R_TYPE(info));
                        const auto sym_index = Is64 ? ELF64_R_SYM(info) : ELF32_R_SYM(info);
                        Sym sym{};
                        bool have_sym = sym_for(static_cast<uint32_t>(sym_index), symbols, sym);
                        std::string name;
                        if (have_sym && sym.st_name < strings.sh_size && strings.sh_offset + sym.st_name < file.size()) {
                            name = reinterpret_cast<const char *>(file.data() + strings.sh_offset + sym.st_name);
                        }
                        const bool defined = have_sym && sym.st_shndx != SHN_UNDEF;
                        apply_relocation(sh, symbols, reloc.r_offset, type,
                                         static_cast<uint32_t>(sym_index),
                                         static_cast<int64_t>(reloc.r_addend), name.c_str(), defined,
                                         have_sym ? static_cast<uintptr_t>(sym.st_value) : 0);
                        if (is_plt_section && !name.empty() && defined) {
                            // self-import name maps to its own definition below
                        }
                    }
                } else {
                    using Rel = std::conditional_t<Is64, Elf64_Rel, Elf32_Rel>;
                    if (sh.sh_entsize != sizeof(Rel)) continue;
                    for (size_t off = 0; off + sizeof(Rel) <= sh.sh_size; off += sh.sh_entsize) {
                        const auto reloc = read<Rel>(sh.sh_offset + off);
                        const auto info = static_cast<uint64_t>(reloc.r_info);
                        const auto type = Is64 ? static_cast<uint32_t>(ELF64_R_TYPE(info))
                                               : static_cast<uint32_t>(ELF32_R_TYPE(info));
                        const auto sym_index = Is64 ? ELF64_R_SYM(info) : ELF32_R_SYM(info);
                        Sym sym{};
                        bool have_sym = sym_for(static_cast<uint32_t>(sym_index), symbols, sym);
                        std::string name;
                        if (have_sym && sym.st_name < strings.sh_size && strings.sh_offset + sym.st_name < file.size()) {
                            name = reinterpret_cast<const char *>(file.data() + strings.sh_offset + sym.st_name);
                        }
                        const bool defined = have_sym && sym.st_shndx != SHN_UNDEF;
                        apply_relocation(sh, symbols, reloc.r_offset, type,
                                         static_cast<uint32_t>(sym_index), 0, name.c_str(), defined,
                                         have_sym ? static_cast<uintptr_t>(sym.st_value) : 0);
                    }
                }
            }
            mprotect(mapping, mapping_size, PROT_READ);
            module.details = {std::filesystem::path{path}.filename().string(),
                              {reinterpret_cast<uintptr_t>(mapping), static_cast<gsize>(mapping_size)}, path};
            std::ranges::sort(exports, [](const auto &a, const auto &b) { return a.second > b.second; });
        }

    public:
        function_relocation::ModuleSections module;
        ListExports_t exports;

        explicit ElfImage(const char *path) {
            std::ifstream stream(path, std::ios::binary);
            file.assign(std::istreambuf_iterator<char>(stream), {});
            if (file.size() < EI_NIDENT || std::memcmp(file.data(), ELFMAG, SELFMAG) != 0)
                throw std::runtime_error("need ELF x86 or x64");
            if (file[EI_CLASS] == ELFCLASS64) load_image<true>(path);
            else if (file[EI_CLASS] == ELFCLASS32) load_image<false>(path);
            else throw std::runtime_error("need ELF x86 or x64");
        }

        ~ElfImage() {
            if (mapping && mapping != MAP_FAILED) munmap(mapping, mapping_size);
        }
        ElfImage(const ElfImage &) = delete;

        void analyze() {
            if (!function_relocation::discover_module_functions(module) ||
                !function_relocation::scan_module_function_features(module))
                throw std::runtime_error("function analysis failed");
        }
    };

    // Every Linux definition that the runtime resolves, taken from the SAME
    // provider tables the Injector and plugins use — the verifier keeps no
    // pattern list of its own.
    struct LinuxEntry {
        const char *provider;
        const ds::sig::ProviderDesc *desc;
        const ds::sig::EntryDef *def;
    };

    std::vector<LinuxEntry> linux_entries() {
        std::vector<LinuxEntry> entries;
        const auto host = ds::sig::host_platform();
        for (const auto &binding : ds::sig::repository_providers()) {
            const auto *desc = &binding.desc();
            if (desc->prepare) {
                desc->prepare();
            }
            for (size_t i = 0; i < desc->entry_count; ++i) {
                const auto &def = desc->entries[i];
                if ((def.platform_mask & host) == 0 || def.patterns[0] == nullptr) {
                    continue;
                }
                entries.push_back(LinuxEntry{desc->owner, desc, &def});
            }
        }
        return entries;
    }

    // Verifies one Linux definition against the mapped image: presence, the
    // definition's own hit rule, and (for FDE entries) that the hit maps to an
    // instruction boundary in an exact FDE range. The entry's decode verifier is
    // deliberately not run here: it decodes the *live* module (gum ranges), and this
    // tool deliberately runs without the game process.
    // Offline twin of verify_build_type_linux: FilteredLowest candidates are
    // accepted only when the lea resolves to the "release" literal in .rodata.
    bool verify_release_lea(ElfImage &image, uintptr_t raw) {
        auto insn = function_relocation::disasm::get_insn(reinterpret_cast<void *>(raw), 16);
        if (!insn || insn->id != X86_INS_LEA || !insn->detail) return false;
        const auto &x86 = insn->detail->x86;
        if (x86.op_count != 2 || x86.operands[0].type != X86_OP_REG ||
            x86.operands[1].type != X86_OP_MEM)
            return false;
        uintptr_t string_address = function_relocation::read_operand_rip_mem(*insn, x86.operands[1]);
#if defined(__i386__)
        if (string_address == 0 && x86.operands[1].mem.segment == X86_REG_INVALID &&
            x86.operands[1].mem.index == X86_REG_INVALID && image.module.got_base != 0) {
            string_address = image.module.got_base + static_cast<intptr_t>(x86.operands[1].mem.disp);
        }
#endif
        if (string_address == 0 || !image.module.in_rodata(string_address) ||
            !image.module.in_rodata(string_address + sizeof("release") - 1))
            return false;
        return std::memcmp(reinterpret_cast<const void *>(string_address), "release", sizeof("release") - 1) == 0;
    }

    uintptr_t verify_pattern(ElfImage &image, const ds::sig::EntryDef &def) {
        function_relocation::MemorySignature sig{def.patterns[0], 0, /*only_one=*/false};
        sig.log = false;
        if (def.prot_flag & GUM_PAGE_EXECUTE) {
            sig.scan(image.module.text.base_address, image.module.text.size);
        } else {
            sig.scan(image.module.details.range.base_address, image.module.details.range.size);
        }
        if (sig.targets.empty()) throw std::runtime_error(std::string{def.name} + " is missing");
        if (def.hits_policy == static_cast<int32_t>(ds::sig::HitsPolicy::Unique) && sig.targets.size() != 1)
            throw std::runtime_error(std::string{def.name} + " is ambiguous");
        std::ranges::sort(sig.targets);
        const bool filtered_lowest = def.hits_policy == static_cast<int32_t>(ds::sig::HitsPolicy::FilteredLowest);
        for (const auto raw : sig.targets) {
            const auto hit = static_cast<uintptr_t>(raw) - static_cast<intptr_t>(def.pattern_offset);
            uintptr_t target = 0;
            if (def.resolve_kind == static_cast<int32_t>(ds::sig::ResolveKind::FdeEntry)) {
                target = function_relocation::resolve_function_entry(image.module, hit);
                if (target == 0) continue;
            } else {
                target = hit;
            }
            if (filtered_lowest && std::string_view{def.name} == "core.vm.build_type" &&
                !verify_release_lea(image, raw)) {
                continue;
            }
            std::cout << def.name << " entry RVA=0x" << std::hex
                      << target - image.module.details.range.base_address << std::dec
                      << " hits=" << sig.targets.size() << '\n';
            return target;
        }
        if (filtered_lowest)
            throw std::runtime_error(std::string{def.name} + " has no candidate passing its verifier");
        throw std::runtime_error(std::string{def.name} + " is not at an instruction boundary in an FDE");
    }

}// namespace

int main(int argc, char **argv) {
    if (argc < 3 || argc > 4) {
        std::cerr << "usage: verify_linux_signatures lua51.so game_binary [output.json|--check-cache]\n";
        return 2;
    }
    gum_init_embedded();
    if (!function_relocation::init_ctx()) return 1;
    spdlog::set_level(std::getenv("DS_VERIFY_TRACE") ? spdlog::level::info : spdlog::level::warn);
    const bool check_cache = argc == 4 && std::string_view{argv[3]} == "--check-cache";
    try {
        ElfImage train{argv[1]}, game{argv[2]};
        // Provider patterns first: the same definitions the runtime resolves.
        uintptr_t base = 0;
        for (const auto &entry : linux_entries()) {
            const auto address = verify_pattern(game, *entry.def);
            if (std::string_view{entry.def->name} == "core.vm.lua_module") base = address;
        }
        if (base == 0) throw std::runtime_error("core.vm.lua_module did not resolve");
        const auto scan_range = function_relocation::signature_search_range(game.module, base);
        train.analyze();
        game.analyze();
        if (std::getenv("DS_SIGNATURE_DEBUG")) {
            for (const auto &[name, address]: train.exports) {
                const auto *fn = train.module.find_function(address);
                std::cout << "train " << name << " RVA=" << std::hex << address - train.module.details.range.base_address
                          << std::dec << " size=" << (fn ? fn->size : 0) << '\n';
            }
        }
        Signatures signatures{};
        for (const auto &[name, address]: train.exports) signatures.funcs[name] = {};
        auto error = resolve_lua_signatures_from_modules(signatures, base, train.exports, train.module, game.module);
        if (!error.empty()) throw std::runtime_error(error);
        if (check_cache) {
            const auto expected = signatures.funcs;
            // A legacy cache can be locally correct at its RVA yet ambiguous
            // elsewhere. Inject that case and require update to certify/repair
            // it instead of accepting the narrow local match.
            auto &legacy = signatures.funcs.at("lua_gettop");
            const uintptr_t entry = base + legacy.offset;
            const auto first = *reinterpret_cast<const uint8_t *>(entry);
            constexpr char hex[] = "0123456789abcdef";
            legacy.pattern = std::string{hex[first >> 4], hex[first & 15]};
            legacy.pattern_offset = 0;
            function_relocation::MemorySignature local{legacy.pattern.c_str(), 0};
            local.log = false;
            if (local.scan(entry, 1) != entry ||
                function_relocation::validate_unique_signature({&scan_range, 1}, legacy, entry))
                throw std::runtime_error("invalid ambiguous-cache regression fixture");
            // A new update starts with no target labels. Rebuild both module
            // tables so the fresh pass cannot mask a missing registration.
            train.analyze();
            game.analyze();
            error = resolve_lua_signatures_from_modules(signatures, base, train.exports, train.module, game.module);
            if (!error.empty()) throw std::runtime_error(error);
            for (const auto &[name, previous]: expected) {
                const auto &updated = signatures.funcs.at(name);
                if (updated.offset != previous.offset) {
                    throw std::runtime_error("cached update changed " + name + " offset " +
                                             std::to_string(previous.offset) + " -> " + std::to_string(updated.offset));
                }
            }
            std::cout << "cached update preserved " << expected.size() << " Lua entry offsets\n";
            std::cout << "ambiguous legacy cache repaired and verified from Lua base\n";
        }
        for (const auto &[name, sig]: signatures.funcs) {
            const uintptr_t entry = base + sig.offset;
            if (!function_relocation::validate_unique_signature({&scan_range, 1}, sig, entry)) {
                std::cerr << name << " offset=" << sig.offset << " pattern_offset=" << sig.pattern_offset << " pattern=" << sig.pattern << '\n';
                throw std::runtime_error("pattern is missing, ambiguous or targets another entry: " + name);
            }
            if (function_relocation::resolve_function_entry(game.module, entry) != entry) throw std::runtime_error("not an FDE entry: " + name);
        }
        std::cout << "resolved and verified " << signatures.funcs.size() << " Lua export patterns unique from Lua base\n";
        if (argc == 4 && !check_cache) {
            // Same writer as the shipped DBs: it stamps format_version and puts
            // the entries in this platform's section (other platforms kept).
            const auto version_file = std::filesystem::path{argv[2]}.parent_path().parent_path() / "version.txt";
            std::ifstream version(version_file);
            uintptr_t value = 0;
            if (!(version >> value)) throw std::runtime_error("cannot read game version");
            signatures.version = value;
            const auto version_path = version_file.string();
            SignatureJson::version_path = version_path.c_str();
            SignatureJson json{/*isClient=*/true};
            json.file_path = argv[3];
            json.update_signatures(signatures);
            if (!std::filesystem::exists(argv[3])) throw std::runtime_error("cannot write signatures");
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    function_relocation::deinit_ctx();
    gum_deinit_embedded();
}
