#include "ModuleSections.hpp"
#include "GraphSeed.hpp"

#include <unordered_set>
#include <ranges>
#include <algorithm>
#include <cassert>
#include <cstring>
#include <memory>

#ifdef _WIN32
#include <pe-parse/parse.h>
#else

#include <dlfcn.h>

#endif

#include <range/v3/all.hpp>
#include <spdlog/spdlog.h>

#include "ctx.hpp"
#include "disasm.h"
#include "ScanCtx.hpp"
#include "config.hpp"
#include "FunctionTable.hpp"
#include "FunctionDiscovery.hpp"
#ifdef _WIN32
#include <windows.h>
#include <filesystem>
#else
#include "../DontStarveInjector/util/platform.hpp"
#endif

#include <thread>

struct SignatureInfo;

template<typename T>
size_t hash_vector(const std::vector<T> &vec) {
    auto seed = vec.size();
    for (const auto &v: vec) {
        seed ^= std::hash<T>{}(v) + 0x9e3779b9 + (seed << 6) + (seed >> 2);
    }
    return seed;
}

template<>
struct std::hash<function_relocation::CodeBlock> {
    size_t operator()(const function_relocation::CodeBlock &block) noexcept {
        return hash_vector(block.consts);
    }
};

namespace function_relocation {
#if defined(__linux__)
    // JUMP_SLOT relocation type of the host architecture (ELF PLT/GOT table).
    static bool is_jump_slot_relocation(uint32_t type) {
#if defined(__x86_64__)
        return type == GUM_ELF_X64_JUMP_SLOT;
#elif defined(__i386__)
        return type == GUM_ELF_IA32_JMP_SLOT;
#elif defined(__aarch64__)
        return type == GUM_ELF_ARM64_JUMP_SLOT;
#elif defined(__arm__)
        return type == GUM_ELF_ARM_JUMP_SLOT;
#elif defined(__mips__)
        return type == GUM_ELF_MIPS_JUMP_SLOT;
#else
        (void) type;
        return false;
#endif
    }
#endif
    using namespace std::literals;


    CodeBlock *Function::get_block(size_t index) const {
        const auto address = blocks[index];
        return module->address_blocks[address];
    }

    void *
    fix_func_address_by_signature(ModuleSections &target, const Function &original, uintptr_t limit_address,
                                  SignatureInfo *signature);

    static GumModule *get_module(const char *path) {
        if (path == nullptr) {
            return gum_process_get_main_module();
        }
        GumModule *out_details = nullptr;
        auto fn = [&](GumModule *module) -> gboolean {
            auto module_path = gum_module_get_path(module);
            if (strcmp(module_path, path) == 0 || std::string_view(module_path).ends_with(path)) {
                out_details = module;
                return FALSE;
            }
            return TRUE;
        };
        gum_process_enumerate_modules(+[](GumModule *module,
                                          gpointer user_data) -> gboolean { return (*static_cast<decltype(fn) *>(user_data))(module);
        }, (void *) &fn);
        return out_details;
    }

    bool get_module_sections(const char *path, ModuleSections &sections) {
        const auto module = get_module(path);
        if (module == nullptr) {
            // Unresolvable path (mixed separators, unloaded module): report it
            // instead of dereferencing a module handle that does not exist.
            return false;
        }
        auto module_path = gum_module_get_path(module);
#ifdef _WIN32
        const auto pe = peparse::ParsePEFromFile(module_path);
        if (pe)
        {
            auto module_range = gum_module_get_range(module);
            auto args = std::tuple{&sections, module_range->base_address};
            IterSec(pe, +[](void* user_data,
                            const peparse::VA& secBase,
                            const std::string& secName,
                            const peparse::image_section_header& s,
                            const peparse::bounded_buffer* data)
            {
                auto& [sections, base_address] = *static_cast<decltype(args)*>(user_data);
                auto real_address = s.VirtualAddress + base_address;
                auto len = data->bufLen;
                if (secName == ".text")
                    sections->text = { real_address, len };
                else if (secName == ".rdata")
                    sections->rodata = { real_address, len };
                else if (secName == ".data")
                    sections->bss = { real_address, len };
                sections->sections[secName] = { real_address, len };
                return 0;
            }, (void*)&args);
            DestructParsedPE(pe);
        }
#else

        gum_module_enumerate_sections(module, +[](const GumSectionDetails *details, gpointer user_data) -> gboolean {
            auto& msec = *(ModuleSections *) user_data;
            if (details->name == ".text"sv || details->name == "__text"sv)
                msec.text = {details->address, details->size};
            else if (details->name == ".rodata"sv || details->name == "__cstring"sv)
                msec.rodata = {details->address, details->size};
            else if (details->name == ".plt"sv || details->name == "__stubs"sv)
                msec.plt = {details->address, details->size};
            else if (details->name == ".got.plt"sv || details->name == "__got"sv)
                msec.got_plt = {details->address, details->size};
            else if (details->name == ".bss"sv || details->name == "__bss"sv)
                msec.bss = {details->address, details->size};
            else if (details->name == ".eh_frame" || details->name == "__eh_frame")
                msec.ehframe = {details->address, details->size};
            msec.sections[details->name] = {details->address, details->size};
            return TRUE;
        }, (void *) &sections);
#endif
        sections.got_base = 0;
        if (sections.got_plt.base_address != 0) {
            sections.got_base = sections.got_plt.base_address;
        } else if (const auto got_it = sections.sections.find(".got"); got_it != sections.sections.end()) {
            sections.got_base = got_it->second.base_address;
        }
        sections.details = {
                .name = gum_module_get_name(module),
                .range = *gum_module_get_range(module),
                .path = module_path
        };
        return true;
    }

    bool init_module_signature(const char *path, uintptr_t scan_start_address, ModuleSections &sections) {
        (void) scan_start_address;
        if (!get_module_sections(path, sections)) {
            spdlog::get(logger_name)->error("cannot get_module_sections: {}", path);
            return false;
        }
        // Sections + symbol names only. Function start|end come from
        // discover_module_functions. Do not run CALL/FDE/ret heuristics here.
#ifdef _WIN32
        static auto loadflag = std::once_flag{};
        std::call_once(loadflag, [] {
            (void) LoadLibraryA("dbghelp.dll");
        });
         gum_load_symbols(std::filesystem::path{path}.filename().string().c_str());
#endif
        const auto module = get_module(path);
        sections.symbol_names.clear();
        // Static GOT/PLT slot -> symbol name table (file semantics, interposition-proof).
        sections.import_slot_names.clear();
        sections.import_slot_by_index.clear();
        sections.own_symbol_addresses.clear();
#if defined(__linux__)
        // ELF: enumerate every JUMP_SLOT relocation. Self-references matter here —
        // the training library imports its OWN luaL_loadbuffer through its PLT, and
        // those entries are exactly what the training-library call graph needs.
        // gum_module_enumerate_imports only reports UNDEFINED symbols, so it misses
        // them; it stays as the PE/Mach-O path below.
        if (GumElfModule *elf = gum_elf_module_new_from_memory(
                    path, sections.details.range.base_address, nullptr)) {
            gum_elf_module_enumerate_relocations(
                    elf,
                    +[](const GumElfRelocationDetails *details, gpointer data) -> gboolean {
                        auto *secs = static_cast<ModuleSections *>(data);
                        if (!is_jump_slot_relocation(details->type) || details->symbol == nullptr ||
                            details->symbol->name == nullptr || details->symbol->name[0] == '\0') {
                            return TRUE;
                        }
                        const auto slot_va = static_cast<uintptr_t>(details->address);
                        secs->import_slot_names.try_emplace(slot_va, details->symbol->name);
                        if (details->parent != nullptr && details->parent->name != nullptr &&
                            (std::string_view{details->parent->name}.ends_with(".rel.plt") ||
                             std::string_view{details->parent->name}.ends_with(".rela.plt"))) {
                            secs->import_slot_by_index.push_back(slot_va);
                        }
                        // This relocation references a particular dynamic symbol.
                        // Prefer its own definition to any same-name .symtab entry.
                        const auto &symbol = *details->symbol;
                        if (symbol.type == GUM_ELF_SYMBOL_FUNC && symbol.section != nullptr && symbol.address != 0 &&
                            (symbol.bind == GUM_ELF_BIND_GLOBAL || symbol.bind == GUM_ELF_BIND_WEAK)) {
                            secs->own_symbol_addresses.try_emplace(symbol.name, static_cast<uintptr_t>(symbol.address));
                        }
                        return TRUE;
                    },
                    &sections);
            g_object_unref(elf);
        }
#endif
#if defined(_WIN32) || defined(__APPLE__)
        gum_module_enumerate_imports(module, +[](const GumImportDetails *details, gpointer data) -> gboolean {
            auto *secs = static_cast<ModuleSections *>(data);
            if (details->name != nullptr && details->name[0] != '\0' && details->slot != 0) {
                secs->import_slot_names.try_emplace(static_cast<uintptr_t>(details->slot),
                                                    details->name);
            }
            return TRUE;
        }, &sections);
#endif
        gum_module_enumerate_symbols(module, +[](const GumSymbolDetails *details, gpointer data) -> gboolean {
            auto *secs = static_cast<ModuleSections *>(data);
            // LOCAL definitions cannot satisfy a dynamic import, even if their
            // .symtab names match. Keep only externally visible function definitions.
            bool function_symbol = details->type == GUM_SYMBOL_FUNCTION;
#ifdef __APPLE__
            function_symbol |= details->type == GUM_SYMBOL_SECTION && details->section != nullptr &&
                               (details->section->protection & GUM_PAGE_EXECUTE) != 0;
#endif
            if (details->is_global && function_symbol && details->section != nullptr && details->address != 0 && details->name != nullptr &&
                details->name[0] != '\0') {
                secs->own_symbol_addresses.try_emplace(details->name,
                                                       static_cast<uintptr_t>(details->address));
            }
            if (details->type == GUM_SYMBOL_FUNCTION || details->type == GUM_SYMBOL_OBJECT
#if defined(__MACH__) && defined(__APPLE__)
                || details->type == GUM_SYMBOL_SECTION
#endif
                    ) {
                if (secs->in_text(details->address) && details->name != nullptr && details->name[0] != '\0') {
                    secs->symbol_names.try_emplace(details->address, details->name);
                }
            }
            return true;
        }, &sections);
        return true;
    }

    uintptr_t
    ModuleSections::try_fix_func_address(const Function &original, SignatureInfo *signature, uintptr_t limit_address) {
        return (uintptr_t) fix_func_address_by_signature(*this, original, limit_address, signature);
    }

    namespace {
        inline uint64_t load_le64(const uint8_t *p) {
            uint64_t v = 0;
            std::memcpy(&v, p, sizeof(v));
            return v;
        }

        inline size_t mix64(uint64_t v) {
            v ^= v >> 33;
            v *= 0xff51afd7ed558ccdULL;
            v ^= v >> 33;
            v *= 0xc4ceb9fe1a85ec53ULL;
            v ^= v >> 33;
            return static_cast<size_t>(v);
        }
    }// namespace

    const ModuleSections::Window8Index *
    ModuleSections::window8_index(uintptr_t start, size_t size) {
        for (const auto &cached: window8_cache) {
            if (cached && cached->base == start && cached->size == size) return cached.get();
        }
        // 32-bit offsets in the table: refuse ranges that cannot be addressed.
        if (size < 8 || start == 0 || size > static_cast<size_t>(UINT32_MAX)) return nullptr;
        auto index = std::make_unique<Window8Index>();
        index->base = start;
        index->size = size;
        const size_t windows = size - 7;
        size_t cap = 64;
        while (cap < windows * 2) cap <<= 1;
        index->mask = cap - 1;
        index->keys.assign(cap, 0);
        index->hits.assign(cap, 0);
        index->occupied.assign(cap, 0);
        const auto *bytes = reinterpret_cast<const uint8_t *>(start);
        for (size_t i = 0; i < windows; ++i) {
            const uint64_t value = load_le64(bytes + i);
            size_t slot = mix64(value) & index->mask;
            while (index->occupied[slot] != 0 && index->keys[slot] != value) {
                slot = (slot + 1) & index->mask;
            }
            if (index->occupied[slot] == 0) {
                index->occupied[slot] = 1;
                index->keys[slot] = value;
                index->hits[slot] = static_cast<uint32_t>(i);
            } else {
                index->hits[slot] = Window8Index::kMultiple;
            }
        }
        window8_cache.push_back(std::move(index));
        return window8_cache.back().get();
    }

    const ModuleSections::Window4Index *
    ModuleSections::window4_index(uintptr_t start, size_t size) {
        for (const auto &cached: window4_cache) {
            if (cached && cached->base == start && cached->size == size) return cached.get();
        }
        if (size < 4 || start == 0 || size > static_cast<size_t>(UINT32_MAX)) return nullptr;
        auto index = std::make_unique<Window4Index>();
        index->base = start;
        index->size = size;
        const size_t windows = size - 3;
        index->entries.resize(windows);
        const auto *bytes = reinterpret_cast<const uint8_t *>(start);
        for (size_t i = 0; i < windows; ++i) {
            uint32_t value = 0;
            std::memcpy(&value, bytes + i, sizeof(value));
            index->entries[i] = (static_cast<uint64_t>(value) << 32) | static_cast<uint32_t>(i);
        }
        std::sort(index->entries.begin(), index->entries.end());
        window4_cache.push_back(std::move(index));
        return window4_cache.back().get();
    }

    std::vector<uintptr_t>
    ModuleSections::find_window4(uintptr_t start, size_t size, uint32_t value) {
        std::vector<uintptr_t> hits;
        const auto *index = window4_index(start, size);
        if (!index) return hits;
        const uint64_t key = static_cast<uint64_t>(value) << 32;
        const auto low = std::lower_bound(index->entries.begin(), index->entries.end(), key);
        for (auto it = low; it != index->entries.end() && (*it >> 32) == value; ++it) {
            hits.push_back(index->base + static_cast<uint32_t>(*it));
        }
        return hits;
    }

    std::optional<uintptr_t>
    ModuleSections::find_unique_window8(uintptr_t start, size_t size, uint64_t value) {
        const auto *index = window8_index(start, size);
        if (!index) return std::nullopt;
        size_t slot = mix64(value) & index->mask;
        while (index->occupied[slot] != 0) {
            if (index->keys[slot] == value) {
                if (index->hits[slot] == Window8Index::kMultiple) return std::nullopt;
                return index->base + index->hits[slot];
            }
            slot = (slot + 1) & index->mask;
        }
        return std::nullopt;
    }

    namespace detail {
    bool install_function_spans(ModuleSections &sections,
                                std::vector<FunctionSpan> spans,
                                std::vector<FunctionFragment> fragments) {
        auto log = spdlog::get(logger_name);
        sections.function_table.clear();
        sections.functions.clear();
        sections.blocks.clear();
        sections.Consts.clear();
        sections.address_functions.clear();
        sections.address_blocks.clear();
        sections.known_functions.clear();

        if (spans.empty()) {
            if (log) {
                log->error("install_function_spans: empty span table for {}",
                           sections.details.path);
            }
            return false;
        }
        sections.function_table.assign(std::move(spans), std::move(fragments));

        // One Function per installed entry. Bodies that start outside .text
        // cannot be scanned by this module's Capstone window. The start check is
        // half-open: an entry at the exclusive end has no .text byte to decode.
        const uint64_t text_begin = sections.text.base_address;
        const uint64_t text_end = text_begin + sections.text.size;
        for (const auto &sp: sections.function_table.spans()) {
            if (sp.end <= sp.start || sp.start < text_begin || sp.start >= text_end) {
                continue;
            }
            // Clamp size to remaining .text so feature scan cannot walk off.
            const uint64_t clamped_end = (std::min)(sp.end, text_end);
            if (clamped_end <= sp.start) {
                continue;
            }
            Function fn;
            fn.address = sp.start;
            fn.size = static_cast<size_t>(clamped_end - sp.start);
            fn.module = &sections;
            if (auto it = sections.symbol_names.find(sp.start); it != sections.symbol_names.end()) {
                fn.name = it->second;
            }
            sections.functions.push_back(std::move(fn));
        }

        for (auto &func: sections.functions) {
            sections.address_functions[func.address] = &func;
            if (!func.name.empty()) {
                sections.known_functions[func.name] = &func;
            }
        }

        if (log) {
            log->info("install_function_spans: {} spans, {} fragments, {} functions, {} named ({})",
                      sections.function_table.size(), sections.function_table.fragments().size(),
                      sections.functions.size(), sections.known_functions.size(),
                      sections.details.path);
        }
        return !sections.functions.empty();
    }
    }// namespace detail

    size_t function_leaf_size(const Function &fn, size_t cap) {
        if (fn.size == 0 || fn.address == 0) {
            return 0;
        }
        const size_t limit = (std::min)(fn.size, cap == 0 ? fn.size : cap);
        disasm ds{std::span{reinterpret_cast<uint8_t *>(fn.address), limit}};
        for (auto &insn: ds) {
            if (insn.id == X86_INS_RET || insn.id == X86_INS_RETF || insn.id == X86_INS_RETFQ) {
                return static_cast<size_t>(insn.address + insn.size - fn.address);
            }
            if (insn.id == X86_INS_JMP) {
                const auto &op = insn.detail->x86.operands[0];
                if (op.type == X86_OP_IMM) {
                    const uint64_t t = static_cast<uint64_t>(op.imm);
                    if (t < fn.address || t >= fn.address + fn.size) {
                        return static_cast<size_t>(insn.address + insn.size - fn.address);
                    }
                }
            }
        }
        return limit;
    }

    static void finish_function_feature_hashes(Function &fn) {
        if (!fn.module) {
            return;
        }
        for (const auto &block_address: fn.blocks) {
            auto *block = fn.module->address_blocks[block_address];
            if (!block) {
                continue;
            }
            for (const auto &c: block->consts) {
                auto &constV = fn.module->Consts.at(c);
                if (constV.ref == 1 &&
                    (fn.const_key == nullptr || constV.value.size() > fn.const_key->size())) {
                    fn.const_key = &constV.value;
                }
            }
        }
        fn.consts_hash = hash_vector(fn.blocks);
    }

    bool ensure_function_features(Function &fn) {
        if (fn.features_ready) {
            return true;
        }
        if (!fn.module || fn.address == 0 || fn.size == 0) {
            fn.features_ready = true;
            return true;
        }
        // Include taken branches after an early RET. Bound feature work to
        // 256B while retaining the full authoritative size on Function.
        const size_t leaf = (std::min)(fn.size, size_t{256});
        if (leaf == 0) {
            fn.features_ready = true;
            return true;
        }
        ScanCtx ctx{*fn.module, fn.module->text.base_address};
        ctx.body_hard_end = fn.address + leaf;
        ctx.function_limit = ctx.body_hard_end - 1;
        ctx.cur = nullptr;
        fn.blocks.clear();
        fn.insn_count = 0;
        fn.const_key = nullptr;
        fn.consts_hash = 0;
        ctx.scan_function(fn.address);
        finish_function_feature_hashes(fn);
        fn.features_ready = true;
        return true;
    }

    const std::string *ModuleSections::import_name_for_plt_target(uintptr_t target) const {
        if (target == 0 || import_slot_names.empty() || !in_plt(target)) {
            return nullptr;
        }
        uintptr_t current = target;
        for (int hop = 0; hop < 4; ++hop) {
            const auto *code = reinterpret_cast<const uint8_t *>(current);
            size_t size = 32;
            while (size != 0 && !gum_memory_is_readable(code, size)) {
                --size;
            }
            if (size == 0) {
                return nullptr;
            }
            uint64_t address = current;
            const auto hcs = get_ctx().hcs;
            auto insn = disasm::malloc_insn(hcs);
            uintptr_t next_stub = 0;
            const std::string *name = nullptr;
            while (cs_disasm_iter(hcs, &code, &size, &address, insn.get())) {
                if (insn->id == X86_INS_ENDBR64 || insn->id == X86_INS_ENDBR32 || insn->id == X86_INS_NOP) {
                    continue;
                }
                const auto &x86 = insn->detail->x86;
#if defined(__i386__) || defined(_M_IX86)
                // i386 lazy PLT stubs are `endbr32; push $reloc_index; jmp plt0`.
                // The push operand is the .rel.plt entry index, resolved through
                // the same static import table used by .plt.sec.
                if (insn->id == X86_INS_PUSH && x86.op_count == 1 &&
                    x86.operands[0].type == X86_OP_IMM) {
                    const auto index = static_cast<uint64_t>(x86.operands[0].imm);
                    if (index < import_slot_by_index.size()) {
                        const auto it = import_slot_names.find(import_slot_by_index[index]);
                        if (it != import_slot_names.end()) {
                            name = &it->second;
                            break;
                        }
                    }
                    break;
                }
#endif
                if (insn->id != X86_INS_JMP || x86.op_count != 1) {
                    break;
                }
                const auto &op = x86.operands[0];
                if (op.type == X86_OP_IMM) {
                    next_stub = static_cast<uintptr_t>(op.imm);
                } else if (op.type == X86_OP_MEM) {
                    // Slot address only — deliberately NOT the slot's runtime value.
                    uintptr_t slot = 0;
#if defined(__i386__) || defined(_M_IX86)
                    // i386 PIC PLT stubs jump through the module GOT: `jmp *disp(%ebx)`.
                    if (op.mem.base == X86_REG_EBX && op.mem.index == X86_REG_INVALID &&
                        got_base != 0) {
                        slot = got_base + static_cast<intptr_t>(op.mem.disp);
                    } else
#endif
                    {
                        slot = read_operand_rip_mem(*insn, op);
                    }
                    const auto it = import_slot_names.find(slot);
                    if (it != import_slot_names.end()) {
                        name = &it->second;
                    }
                }
                break;
            }
            if (name != nullptr) {
                return name;
            }
            if (next_stub == 0 || next_stub == current || !in_plt(next_stub)) {
                return nullptr;
            }
            current = next_stub;
        }
        return nullptr;
    }

    bool body_calls_entry(const ModuleSections &mod, uint64_t start, size_t size,
                          uint64_t callee_entry) {
        if (start == 0 || size < 5 || callee_entry == 0) {
            return false;
        }
        for (const auto target: collect_rel32_call_targets(mod, start, size)) {
            if (mod.in_plt(target)) continue;
            if (target == callee_entry) {
                return true;
            }
            if (!mod.function_table.empty()) {
                const uint64_t entry = mod.function_table.containing(target);
                if (entry == callee_entry) {
                    return true;
                }
            }
        }
        return false;
    }

    bool scan_module_function_features(ModuleSections &sections) {
        if (sections.function_table.empty()) {
            if (auto log = spdlog::get(logger_name)) {
                log->error("scan_module_function_features: empty FunctionTable for {}",
                           sections.details.path);
            }
            return false;
        }
        const bool has_names = !sections.known_functions.empty();
        if (has_names) {
            // Train: eager leaf-clamped scan of named exports only.
            sections.blocks.clear();
            sections.address_blocks.clear();
            sections.Consts.clear();
            for (auto &fn: sections.functions) {
                fn.blocks.clear();
                fn.insn_count = 0;
                fn.const_key = nullptr;
                fn.consts_hash = 0;
                fn.features_ready = false;
            }
            size_t scanned = 0;
            for (const auto &[name, fn]: sections.known_functions) {
                (void) name;
                if (fn && fn->size > 0) {
                    ensure_function_features(*fn);
                    ++scanned;
                }
            }
            if (auto log = spdlog::get(logger_name)) {
                log->info("scan_module_function_features: eager named {} / {} functions, {} blocks ({})",
                          scanned, sections.functions.size(), sections.blocks.size(),
                          sections.details.path);
            }
            return true;
        }

        // Game / no symbols: P0 lazy — Function shells only; soft/graph call
        // ensure_function_features on demand.
        for (auto &fn: sections.functions) {
            fn.features_ready = false;
        }
        if (auto log = spdlog::get(logger_name)) {
            log->info("scan_module_function_features: lazy mode, {} functions deferred ({})",
                      sections.functions.size(), sections.details.path);
        }
        return true;
    }

    size_t Function::consts_count() const {
        return ranges::accumulate(blocks | ranges::views::transform(
                [this](uintptr_t address) { return module->address_blocks[address]->consts.size(); }), 0);
    }

    size_t Function::calls_count() const {
        return ranges::accumulate(blocks | ranges::views::transform(
                [this](uintptr_t address) { return module->address_blocks[address]->call_functions.size(); }), 0);
    }

    size_t Function::const_count() const {
        return ranges::accumulate(blocks | ranges::views::transform(
                [this](uintptr_t address) { return module->address_blocks[address]->const_numbers.size(); }), 0);
    }

    size_t Function::const_offset_count() const {
        return ranges::accumulate(blocks | ranges::views::transform(
                [this](uintptr_t address) { return module->address_blocks[address]->const_offset_numbers.size(); }), 0);
    }
}
