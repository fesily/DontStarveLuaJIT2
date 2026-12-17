#include <string>
#include <chrono>
#include <expected>
#include <optional>
#include <algorithm>
#include <future>
#include <coroutine>
#include <unordered_set>
#include <vector>
#include <limits>

#include <frida-gum.h>
#include <spdlog/spdlog.h>

#include "util/platform.hpp"
#include "config/InjectorHostConfig.hpp"
#include "DontStarveSignature.hpp"

#include "MemorySignature.hpp"
#include "ctx.hpp"
#include "ModuleSections.hpp"
#include "FunctionRanges.hpp"
#include "CallTargetResolver.hpp"
#include "Signature.hpp"
#include "GraphSeed.hpp"
#include "LuaLibRegistry.hpp"
#include "InstructionPattern.hpp"
#include "UniqueSignature.hpp"
#include "SignatureJson.hpp"
#include "disasm.h"
#include "missfunc.h"
#include "range/v3/range/conversion.hpp"
#include "util/gum_platform.hpp"

#include <ranges>
#include "util/inlinehook.hpp"
#include "Progress.hpp"

using namespace std::literals;

bool is_lua_signature_export(std::string_view name) {
    return !get_missfuncs().contains(name) &&
           (name.starts_with("lua_") || name.starts_with("luaL_") || name.starts_with("luaopen_"));
}

static gboolean ListLuaFuncCb(const GumExportDetails *details,
                              void *user_data) {
    if (details->type != GumExportType::GUM_EXPORT_FUNCTION) {
        return true;
    }
    const auto name = std::string_view{details->name};
    if (!is_lua_signature_export(name))
        return true;

    auto &exports = *(ListExports_t *) user_data;
    exports.emplace_back(details->name, (GumAddress) details->address);
    return true;
}

static auto get_lua51_exports() {
    ListExports_t exports;
    auto m = gum_process_find_module_by_name(lua51_name);
    gum_module_enumerate_exports(m, ListLuaFuncCb, &exports);
    std::sort(exports.begin(), exports.end(), [](auto &l, auto &r) { return l.second > r.second; });
    return exports;
}

static std::string rank_order_violations(const Signatures &signatures, const ListExports_t &exports);

static std::expected<std::tuple<ListExports_t, Signatures>, std::string>
create_signature(uintptr_t targetLuaModuleBase, const std::function<void(const Signatures &)> &updated) {
    spdlog::warn("try create all signatures");
    auto exports = get_lua51_exports();
    Signatures signatures;
    for (auto &[name, address]: exports) {
        signatures.funcs[name] = {};
    }
    auto errormsg = update_signatures_from_disasm(signatures, targetLuaModuleBase, exports);
    if (!errormsg.empty()) {
        return std::unexpected(errormsg);
    }
    signatures.version = SignatureJson::current_version();
    if (const auto violations = rank_order_violations(signatures, exports); !violations.empty()) {
        return std::unexpected("signature rank order violation (matcher mis-pair): " + violations);
    }
    updated(signatures);
    for (auto &[name, signature]: signatures.funcs) {
        spdlog::info("create signature [{}]: {}", name, signature.offset);
    }
    return std::make_tuple(std::move(exports), std::move(signatures));
}

// The matcher pairs training-module symbols with game addresses, and a mis-pair still passes
// `validate_unique_signature` (the wrong bytes match uniquely at the wrong place). The training
// export table is address-ordered, so the resolved game addresses must be order-preserving; a
// violation names the entries the pairing got wrong. Observed once on macOS: luaL_checktype
// resolved to an engine function 47 KB past the Lua block (and would have been hooked).
static std::string rank_order_violations(const Signatures &signatures, const ListExports_t &exports) {
    std::vector<std::pair<uint64_t, std::string_view>> train;
    train.reserve(exports.size());
    for (const auto &[name, address]: exports) {
        if (signatures.funcs.contains(name)) {
            train.emplace_back(static_cast<uint64_t>(address), std::string_view{name});
        }
    }
    std::sort(train.begin(), train.end());
    std::string violations;
    for (size_t i = 1; i < train.size(); ++i) {
        const auto &prev = signatures.funcs.at(std::string{train[i - 1].second}).offset;
        const auto &cur = signatures.funcs.at(std::string{train[i].second}).offset;
        if (cur < prev) {
            if (!violations.empty()) {
                violations += "; ";
            }
            violations += std::string{train[i - 1].second} + "=" + std::to_string(prev) + " > " +
                          std::string{train[i].second} + "=" + std::to_string(cur);
        }
    }
    return violations;
}

static std::expected<ListExports_t, std::string>
get_signatures(Signatures &signatures, uintptr_t targetLuaModuleBase,
               const std::function<void(const Signatures &)> &updated, bool force_update = false) {
    auto &funcs = signatures.funcs;
    auto exports = get_lua51_exports();
    const auto removed = std::erase_if(funcs, [](const auto &entry) { return !is_lua_signature_export(entry.first); });

    // Stale signature DBs (or a richer lua51.dll export set) must refresh —
    // do not showError with a raw "name;name;..." list and abort the game.
    bool need_update = removed != 0 || force_update || SignatureJson::current_version() != signatures.version;
    function_relocation::ModuleSections game_sections{};
    if (!need_update && !function_relocation::get_module_sections(
                                gum_module_get_path(gum_process_get_main_module()), game_sections)) need_update = true;
    const auto scan_range = function_relocation::signature_search_range(game_sections, targetLuaModuleBase);
    for (auto &[name, address] : exports) {
        (void)address;
        if (!funcs.contains(name)) {
            funcs[name] = {};
            need_update = true;
            spdlog::warn("signature DB missing export {}; will refresh", name);
        }
        if (!need_update) {
            const auto &sig = funcs.at(name);
            const uintptr_t entry = targetLuaModuleBase + sig.offset;
            need_update = sig.offset == 0 || !function_relocation::validate_unique_signature({&scan_range, 1}, sig, entry);
            if (need_update) spdlog::warn("stored signature {} is missing, ambiguous or targets another entry; will refresh", name);
        }
    }

    if (need_update) {
        if (force_update) {
            spdlog::warn("try fix all signatures (forced: re-resolve every stored entry)");
        } else {
            spdlog::warn("try fix all signatures (version, exports or stored bytes changed)");
        }
        auto errormsg =
            update_signatures_from_disasm(signatures, targetLuaModuleBase, exports);
        if (!errormsg.empty()) {
            return std::unexpected(errormsg);
        }
        signatures.version = SignatureJson::current_version();
        if (const auto violations = rank_order_violations(signatures, exports); !violations.empty()) {
            return std::unexpected("signature rank order violation (matcher mis-pair): " + violations);
        }
        updated(signatures);
    }
    return exports;
}

std::expected<SignatureUpdater, std::string> SignatureUpdater::create(uintptr_t luaModuleBaseAddress) {
    SignatureUpdater updater;
    auto res = create_signature(luaModuleBaseAddress, [](auto &v) {});
    if (!res) {
        return std::unexpected(res.error());
    }
    updater.exports = std::move(std::get<0>(res.value()));
    updater.signatures = std::move(std::get<1>(res.value()));
    return updater;
}

std::expected<SignatureUpdater, std::string>
SignatureUpdater::create_or_update(bool isClient, uintptr_t luaModuleBaseAddress,
                                   std::string signatures_path, SignatureMode mode) {
    SignatureUpdater updater;
    SignatureJson json{isClient};
    if (!signatures_path.empty()) {
        json.file_path = std::move(signatures_path);
    }
    // Create ignores the stored DB on purpose: every entry is rebuilt from the
    // live module, which is what the `create` tool target is for.
    std::optional<Signatures> stored;
    if (mode != SignatureMode::Create) {
        stored = json.read_from_signatures();
    }
    if (!stored) {
        if (mode == SignatureMode::Update && json.last_read_status == SignatureJson::ReadStatus::Missing) {
            return std::unexpected(
                    fmt::format("SignatureMode::Update needs an existing signature DB (nothing readable at {})",
                                json.file_path.empty() ? "<default path>" : json.file_path));
        }
        if (mode == SignatureMode::Update) {
            // A DB from another format version, without this platform's section
            // or structurally broken is rebuilt from scratch: that is exactly
            // what the format/per-platform layout is for.
            spdlog::warn("signature DB is unusable for platform {} (format_version {}); rebuilding from scratch",
                         SignatureJson::platform_name(), SignatureJson::format_version);
        }
        auto res = create_signature(luaModuleBaseAddress, [&json](auto &v) { json.update_signatures(v); });
        if (!res) {
            return std::unexpected(res.error());
        }
        updater.exports = std::move(std::get<0>(res.value()));
        updater.signatures = std::move(std::get<1>(res.value()));
    } else {
        auto res = get_signatures(stored.value(), luaModuleBaseAddress,
                                  [&json](auto &v) { json.update_signatures(v); },
                                  /*force_update=*/mode == SignatureMode::Update);
        if (!res) {
            return std::unexpected(res.error());
        }
        updater.exports = std::move(res.value());
        updater.signatures = std::move(stored.value());
    }
    return updater;
}

struct update_signatures_exception {
    explicit update_signatures_exception(const char* m) noexcept: msg{m} {};
    explicit update_signatures_exception(const std::string& m) noexcept: msg{m} {};
    std::string msg;
};


Generator<int> update_signatures(Signatures &signatures, uintptr_t targetLuaModuleBase, const ListExports_t &exports,
                                 function_relocation::ModuleSections *prepared_train = nullptr,
                                 function_relocation::ModuleSections *prepared_game = nullptr) {
    function_relocation::ModuleSections train_storage{}, game_storage{};
    auto &modulelua51 = prepared_train ? *prepared_train : train_storage;
    auto &moduleMain = prepared_game ? *prepared_game : game_storage;
    const auto lua51_path = prepared_train ? modulelua51.details.path : get_module_path(lua51_name, 0);
    const auto game_path = prepared_game ? moduleMain.details.path : get_module_path(game_name, targetLuaModuleBase);
    if (!prepared_train || !prepared_game) {
        set_progress(0, "Analyze lua51.dll and game module...");

        // Phase 1: section ranges + symbol names only (no heuristic function starts).
        const auto phase_start = std::chrono::steady_clock::now();
        const auto phase_ms = [&phase_start] {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - phase_start).count();
        };
        if (!init_module_signature(lua51_path.c_str(), 0, modulelua51) ||
            !init_module_signature(game_path.c_str(), targetLuaModuleBase, moduleMain)) {
            throw update_signatures_exception{"init_module_signature failed!"};
        }
        spdlog::info("phase init_module_signature: {} ms", phase_ms());

        // Phase 2: platform entry discovery - PE x64 `.pdata` primaries + seeds +
        // block-scoped recursive descent, ELF `.eh_frame` FDE extents, Mach-O
        // LC_FUNCTION_STARTS. No ScanCtx table cuts.
        {
            set_progress(0, "Discover function entries...");
            if (!function_relocation::discover_module_functions(modulelua51)) {
                throw update_signatures_exception{"discover_module_functions(lua51) failed"};
            }
            spdlog::info("phase discover(lua51): {} ms", phase_ms());
            if (!function_relocation::discover_module_functions(moduleMain)) {
                throw update_signatures_exception{"discover_module_functions(game) failed"};
            }
            spdlog::info("phase discover(game): {} ms", phase_ms());

            // Phase 3: disasm each discovered body for soft-match features.
            set_progress(0, "Scan function features...");
            if (!function_relocation::scan_module_function_features(modulelua51) ||
                !function_relocation::scan_module_function_features(moduleMain)) {
                throw update_signatures_exception{"scan_module_function_features failed"};
            }
            spdlog::info("phase scan_features: {} ms", phase_ms());
        }
    }
    auto lua51_module = prepared_train ? nullptr : gum_process_find_module_by_name(lua51_name);
    const auto export_address = [&](std::string_view name) -> uintptr_t {
        if (!prepared_train) return gum_module_find_export_by_name(lua51_module, std::string{name}.c_str());
        const auto it = std::ranges::find_if(exports, [name](const auto &entry) { return entry.first == name; });
        return it == exports.end() ? 0 : it->second;
    };
#ifndef __APPLE__
    spdlog::info("lua51 module base address:{}", (void*)modulelua51.details.range.base_address);
    spdlog::info("game module base address:{}", (void*)moduleMain.details.range.base_address);
    //明确定位 index2adr
    moduleMain.set_known_function(targetLuaModuleBase, "index2adr");
    auto lua_type_fn = export_address("lua_type");
#if !defined(NDEBUG) && !defined(_WIN32)
    if (auto fn = modulelua51.find_function(lua_type_fn); fn && !fn->blocks.empty() &&
                                                          !fn->get_block(0)->call_functions.empty()) {
        const auto ptr = modulelua51.find_function(lua_type_fn)->get_block(0)->call_functions[0];
        assert(modulelua51.address_functions.contains(ptr) && modulelua51.address_functions[ptr]->name == "index2adr");
    }
#endif
#endif

    set_progress(0, "Find all export functions...");
    co_yield 0;
    for (size_t i = 0; i < exports.size(); i++) {
        auto &[name, _] = exports[i];
        auto original = (void *) export_address(name);

#ifdef _WIN32
        // Entry thunks (`E9 rel32` / `FF 25 [rip+IAT]`) own no body, so an export
        // that points at one is followed to the real function. A `.pdata` primary
        // may itself begin with a jump, though: prefer the address that is already
        // an installed entry instead of chasing it.
        if (original != nullptr &&
            modulelua51.find_function((uintptr_t) original) == nullptr) {
            original = (void *) function_relocation::resolve_pe_discovery_target(
                    modulelua51, (uintptr_t) original);
        }
#endif
        if (original == nullptr || !modulelua51.find_function((uintptr_t) original)) {
            throw update_signatures_exception{fmt::format("can't find address: {}", name)};
        }
        modulelua51.set_known_function((uintptr_t) original, name.c_str());
        auto originalFunc = modulelua51.find_function((uintptr_t) original);
        if (!originalFunc) {
            throw update_signatures_exception{fmt::format("can't find {} at module lua51", name)};
        }
        if (originalFunc->size == 0) {
            throw update_signatures_exception{
                    fmt::format("func[{}] has size 0 after function discovery (no containing span)", name)};
        }
    }
    set_progress(1, "");
    co_yield 1;

    auto &funcs = signatures.funcs;
    std::unordered_map<std::string, uintptr_t> deferred_previous;
    // RVAs already produced by this pass. The duplicate guard below must not read
    // the previous DB's RVAs as claims: every not-yet-processed entry still holds
    // one, and those are precisely the stale values this pass is rewriting.
    std::unordered_map<uintptr_t, std::string> claimed_this_pass;
    // Static-library helpers as callers. A stripped build has no names for
    // luaB_* / tinsert / str_*, but the game still ships the luaL_Reg tables
    // that register them, so the reference module tells us WHICH helper names
    // call an export and the target module gives those same helpers' call
    // targets. This is the only caller channel for exports that no API
    // function calls directly (luaL_checktype), and it does not care that the
    // bodies differ between compilers.
    const auto ref_registry = function_relocation::scan_lua_lib_registry(modulelua51);
    const auto tgt_registry = function_relocation::scan_lua_lib_registry(moduleMain);
    std::unordered_map<std::string, const function_relocation::LuaLibRegEntry *> tgt_registry_by_name;
    tgt_registry_by_name.reserve(tgt_registry.size());
    for (const auto &entry: tgt_registry) {
        tgt_registry_by_name.emplace(entry.name, &entry);
    }
    // macOS links Lua into the game image and the DB base is an interior
    // anchor 0x20000 below the block, so the reference's own text size bounds
    // it. On Windows/Linux the DB base IS the module and this envelope stays
    // off: there a unique shared callee is already convincing.
    const bool linked_lua = targetLuaModuleBase != moduleMain.text.base_address;
    const uintptr_t lua_block_start = linked_lua ? targetLuaModuleBase + 0x20000 : targetLuaModuleBase;
    const uintptr_t lua_block_end = lua_block_start + modulelua51.text.size + 0x1000;
    if (!ref_registry.empty() && !tgt_registry.empty()) {
        spdlog::info("graph-seed: luaL_Reg registry helpers ref={} target={} (linked_lua={})",
                     ref_registry.size(), tgt_registry.size(), linked_lua);
    } else {
        spdlog::info("graph-seed: no luaL_Reg registry (ref={} target={}); helper channel off",
                     ref_registry.size(), tgt_registry.size());
    }

    // Intersection of the call targets of every helper that the REFERENCE
    // registry says calls `name`. The helper names are the only thing that
    // crosses builds here; their bodies and addresses do not. >= 3 helpers
    // are required (measured: one or two helpers can share an engine callee
    // by accident), and with Lua linked into the game image every candidate
    // must sit inside the Lua block.
    struct RegistryConsensus {
        std::vector<uint64_t> candidates;
        size_t callers = 0;
    };
    const auto registry_consensus = [&](const function_relocation::Function *train_fn)
            -> RegistryConsensus {
        RegistryConsensus out;
        if (ref_registry.empty() || tgt_registry.empty() || train_fn == nullptr) return out;
        std::vector<std::unordered_set<uint64_t>> sets;
        for (const auto &ref_entry: ref_registry) {
            if (ref_entry.name == train_fn->name) continue;
            if (!function_relocation::body_calls_entry(modulelua51, ref_entry.function, ref_entry.bound,
                                                       train_fn->address)) {
                continue;
            }
            const auto it = tgt_registry_by_name.find(ref_entry.name);
            if (it == tgt_registry_by_name.end()) continue;
            std::unordered_set<uint64_t> set;
            for (auto target: function_relocation::collect_rel32_call_targets(
                         moduleMain, it->second->function, it->second->bound)) {
                if (!moduleMain.in_text(target) || moduleMain.in_plt(target)) continue;
                if (linked_lua && (target < lua_block_start || target >= lua_block_end)) continue;
                set.insert(target);
            }
            if (set.empty()) continue;
            sets.push_back(std::move(set));
        }
        out.callers = sets.size();
        if (sets.size() < 3) return out;
        out.candidates = function_relocation::intersect_callee_sets(sets);
        return out;
    };

    // fix all signatures
    for (size_t i = 0; i < exports.size(); i++) {
        auto &[name, _] = exports[i];
        auto originalFunc = modulelua51.known_functions.at(name.c_str());
        set_progress(1, "patch:" + name);
        co_yield 1;

        auto &signature = funcs.at(name);
        auto old_offset = GPOINTER_TO_INT(signature.offset);
        if (old_offset == 0)
            spdlog::info("try create signature [{}]", name);
        else
            spdlog::info("try fix signature [{}]: {}", name, old_offset);

        // Resolution is train-feature driven (try_fix_func_address); a stored
        // pattern is only consulted by the last-resort recovery at the end of
        // this function. The probe that used to sit here read `targets` of a
        // freshly constructed MemorySignature, which is empty until scan() runs,
        // so it never executed on any platform.
        auto target =
                moduleMain.try_fix_func_address(*originalFunc, &signature, targetLuaModuleBase);

        if (target != 0 && target >= targetLuaModuleBase) {
            // Byte evidence from a drifted reference body is weaker than it looks:
            // luaL_checktype's short window is absent from the real function and
            // present in an unrelated engine one, so the matcher picks a plausible
            // wrong entry. The registry consensus never compares bytes, so it wins
            // a conflict.
            const auto registry = registry_consensus(originalFunc);
            // Never move an entry onto an address another export already owns;
            // this entry's own stale offset must not count as such an owner.
            std::unordered_set<uintptr_t> claimed;
            for (const auto &[other_name, other_sig]: funcs) {
                if (other_sig.offset != 0) {
                    claimed.insert(targetLuaModuleBase + static_cast<uintptr_t>(other_sig.offset));
                }
            }
            if (signature.offset != 0) {
                claimed.erase(targetLuaModuleBase + static_cast<uintptr_t>(signature.offset));
            }
            if (registry.callers >= 3 && registry.candidates.size() == 1 &&
                registry.candidates.front() != target && !claimed.contains(registry.candidates.front())) {
                spdlog::warn("registry veto [{}]: matcher={:#x} registry={:#x} ({} helpers)", name, target,
                             registry.candidates.front(), registry.callers);
                signature.pattern_offset = 0;
                target = registry.candidates.front();
            }
        }

        if (!target || target < targetLuaModuleBase) {
            if (old_offset != 0) {
                // Zero the offset so the graph-seed passes below can re-infer this
                // entry: both skip any entry whose offset is non-zero, which is how
                // a stale offset used to survive every regeneration unchanged.
                deferred_previous.emplace(name, static_cast<uintptr_t>(old_offset));
                signature.offset = 0;
                spdlog::warn("func[{}] can't fix address; re-entering inference (previous offset={})",
                             name, old_offset);
            } else {
                spdlog::warn("func[{}] has no byte match; deferring to call-graph inference", name);
            }
            continue;
        }
        // Resolve to a Function* when possible. If soft/unique_const refined an
        // entry that is not a discovered span start (coarse over-merge), keep it —
        // do NOT snap back to containing() which can be thousands of bytes away.
        if (moduleMain.find_function(target) == nullptr) {
            if (!moduleMain.function_table.empty()) {
                const auto pattern_address =
                        static_cast<uintptr_t>(static_cast<intptr_t>(target) -
                                               static_cast<intptr_t>(signature.pattern_offset));
                const uint64_t entry = moduleMain.function_table.containing(
                        signature.pattern_offset == 0 ? target : pattern_address);
                if (entry == 0) {
                    // Refined entry outside table still allowed if in text.
                    if (!moduleMain.in_text(target)) {
                        throw update_signatures_exception{
                                fmt::format("func[{}] match not in target FunctionTable", name)};
                    }
                    spdlog::info("keep refined entry [{}] outside discovered span starts",
                                 (void *) target);
                } else {
                    const auto match = signature.pattern_offset == 0
                                               ? target
                                               : pattern_address;
                    const auto dist = target >= entry ? target - entry : entry - target;
                    // Only adopt the discovered entry when we are still in the prologue
                    // region (pattern hit near entry). Far distances mean unique_const
                    // / train-off recovered a real interior export start.
                    if (dist <= 16) {
                        const auto new_po =
                                static_cast<intptr_t>(entry) - static_cast<intptr_t>(match);
                        spdlog::info("refix signature via FunctionTable: [{}]->[{}] entry={}",
                                     signature.pattern_offset, new_po, (void *) entry);
                        signature.pattern_offset = static_cast<int>(new_po);
                        target = static_cast<uintptr_t>(entry);
                    } else {
                        spdlog::info(
                                "keep refined entry [{}] (containing {:#x} dist={})",
                                (void *) target, entry, dist);
                    }
                }
            } else {
                auto all_address =
                        moduleMain.address_functions | std::ranges::views::transform([](auto &p) { return p.first; }) |
                        ranges::to<std::vector>();
                std::ranges::sort(all_address);
                auto pattern_address = target - signature.pattern_offset;
                auto iter = std::ranges::adjacent_find(all_address,
                                                       [pattern_address](auto l, auto r) {
                                                           return l <= pattern_address && pattern_address < r;
                                                       });
                if (iter == all_address.end()) {
                    throw update_signatures_exception{fmt::format("func[{}] can't find the real address", name)};
                }
                const auto fn = moduleMain.find_function(*iter);
                target = fn->address;
                auto pattern_offset = (intptr_t) target - (intptr_t) pattern_address;
                spdlog::info("refix signature pattern offset: [{}]->[{}]", signature.pattern_offset, pattern_offset);
                signature.pattern_offset = pattern_offset;
            }
        }
        // Snap only when the target is a few bytes past a discovered entry
        // (mid-prologue hit). Never pull a refined far entry back into a coarse
        // over-merged span.
        if (!moduleMain.function_table.empty()) {
            const uint64_t entry = moduleMain.function_table.containing(target);
            if (entry != 0 && entry != target) {
                const auto dist = target >= entry ? target - entry : entry - target;
                if (dist <= 16) {
                    const auto pattern_address =
                            static_cast<uintptr_t>(static_cast<intptr_t>(target) -
                                                   static_cast<intptr_t>(signature.pattern_offset));
                    const auto new_po =
                            static_cast<intptr_t>(entry) - static_cast<intptr_t>(pattern_address);
                    spdlog::info("snap signature [{}] {} -> entry {} (pattern_offset {}->{})",
                                 name, (void *) target, (void *) entry,
                                 signature.pattern_offset, new_po);
                    signature.pattern_offset = static_cast<int>(new_po);
                    target = static_cast<uintptr_t>(entry);
                }
            }
        }
        const auto new_offset = target - targetLuaModuleBase;
        // Reject two exports claiming the same RVA (equal-family collisions), but
        // only against RVAs this pass produced: an entry that has not been reached
        // yet still carries the previous DB's RVA, so comparing against it rejected
        // correct matches whenever the stale value happened to collide with a fresh
        // one (Windows luaL_error / lua_dump / lua_gc / lua_getupvalue / lua_load
        // kept wrong offsets that way).
        if (const auto claimed = claimed_this_pass.find(new_offset);
            claimed != claimed_this_pass.end()) {
            spdlog::error("func[{}] offset {} already claimed by [{}], keeping previous", name,
                          new_offset, claimed->second);
            continue;
        }
        spdlog::info("update signatures [{}:{}]: {} to {}", name, (void *) target, old_offset, new_offset);
        signature.offset = new_offset;
        claimed_this_pass.emplace(new_offset, name);
        moduleMain.set_known_function(target, name.c_str());
    }

    // --- Call-graph seed pass -------------------------------------------------
    // Recover unresolved exports from the deterministic Lua caller graph.
    // Game discovery does not split at interior non-PE-export entries (lua_isnumber),
    // so we intersect *raw* E8/E9 CALL targets of every resolved train-caller —
    // not FunctionTable starts. Example: luaL_checknumber ∩ luaL_checkinteger
    // unclaimed callees = lua_isnumber.
    {
        auto collect_named_callees =
                [](function_relocation::Function &fn,
                   function_relocation::ModuleSections &mod)
                -> std::vector<std::pair<std::string, uint64_t>> {
            function_relocation::ensure_function_features(fn);
            std::vector<std::pair<std::string, uint64_t>> out;
            std::unordered_set<uint64_t> seen;
            for (const auto block_addr: fn.blocks) {
                auto *block = mod.address_blocks.contains(block_addr)
                                      ? mod.address_blocks.at(block_addr)
                                      : nullptr;
                if (!block) continue;
                for (const auto ct: block->call_functions) {
                    if (!seen.insert(ct).second) continue;
                    auto *cf = mod.find_function(ct);
                    if (!cf || cf->name.empty()) continue;
                    // Any named symbol can seed the graph: the target side may
                    // identify it without it being an export (index2adr is the
                    // canonical case; resolution filters names the target lacks).
                    out.emplace_back(cf->name, ct);
                }
            }
            return out;
        };

        auto caller_walk = [](function_relocation::ModuleSections &mod,
                              uintptr_t addr) -> std::pair<uint64_t, size_t> {
            auto *fn = mod.find_function(addr);
            if (!fn && !mod.function_table.empty()) {
                const auto e = mod.function_table.containing(addr);
                if (e) {
                    fn = mod.find_function(e);
                }
            }
            if (fn && fn->size > 0) {
                auto leaf = function_relocation::function_leaf_size(*fn, 128);
                if (leaf == 0) {
                    leaf = (std::min)(fn->size, size_t{128});
                }
                return {fn->address, leaf};
            }
            return {addr, 128};
        };

        auto fill_pattern_at = [](uint64_t entry, function_relocation::SignatureInfo &sig) {
            if (entry == 0) {
                return;
            }
            size_t n = 32;
            function_relocation::disasm ds{
                    std::span{reinterpret_cast<uint8_t *>(entry), n}};
            std::string pat;
            for (auto &insn: ds) {
                if (!pat.empty()) pat.push_back(' ');
                const auto &x86 = insn.detail->x86;
                const bool module_immediate =
                        (insn.id == X86_INS_MOV || insn.id == X86_INS_MOVABS) &&
                        x86.op_count == 2 && x86.operands[1].type == X86_OP_IMM &&
                        gum_memory_is_readable(reinterpret_cast<void *>(x86.operands[1].imm), 1);
                pat += function_relocation::instruction_pattern(insn, module_immediate);
            }
            if (!pat.empty()) {
                sig.pattern = std::move(pat);
                sig.pattern_offset = 0;
            }
        };

        auto claimed_addrs = [&]() {
            std::unordered_set<uint64_t> c;
            for (size_t k = 0; k < exports.size(); ++k) {
                auto &os = funcs.at(exports[k].first);
                if (os.offset != 0) {
                    c.insert(targetLuaModuleBase + static_cast<uintptr_t>(os.offset));
                }
            }
            return c;
        };

        auto fingerprint_leaf = [](uint64_t addr, size_t train_leaf) -> int {
            const size_t cap = 128;
            function_relocation::disasm ds{
                    std::span{reinterpret_cast<uint8_t *>(addr), cap}};
            size_t leaf = cap;
            for (auto &insn: ds) {
                if (insn.id == X86_INS_RET || insn.id == X86_INS_RETF ||
                    insn.id == X86_INS_RETFQ) {
                    leaf = static_cast<size_t>(insn.address + insn.size - addr);
                    break;
                }
                if (insn.id == X86_INS_JMP) {
                    const auto &op = insn.detail->x86.operands[0];
                    if (op.type == X86_OP_IMM) {
                        leaf = static_cast<size_t>(insn.address + insn.size - addr);
                        break;
                    }
                }
            }
            const int a = static_cast<int>(leaf);
            const int b = static_cast<int>(std::max<size_t>(1, train_leaf));
            return a > b ? a - b : b - a;
        };

        for (int round = 0; round < 4; ++round) {
            bool any = false;
            const auto claimed = claimed_addrs();
            for (size_t i = 0; i < exports.size(); i++) {
                auto &name = exports[i].first;
                auto &signature = funcs.at(name);
                if (signature.offset != 0) continue;

                auto *train_fn = modulelua51.known_functions.at(name);
                if (!train_fn || train_fn->size == 0) continue;
                const size_t train_leaf =
                        function_relocation::function_leaf_size(*train_fn, 128);

                std::vector<std::unordered_set<uint64_t>> caller_sets;
                std::vector<std::string> caller_names;
                for (size_t j = 0; j < exports.size(); j++) {
                    auto &caller_name = exports[j].first;
                    if (caller_name == name) continue;
                    auto &caller_sig = funcs.at(caller_name);
                    if (caller_sig.offset == 0) continue;
                    auto *train_caller = modulelua51.known_functions.at(caller_name);
                    if (!train_caller) continue;
                    const auto [ts, tlen] = caller_walk(modulelua51, train_caller->address);
                    if (!function_relocation::body_calls_entry(modulelua51, ts, tlen,
                                                               train_fn->address)) {
                        continue;
                    }
                    const uintptr_t tgt_caller =
                            targetLuaModuleBase + static_cast<uintptr_t>(caller_sig.offset);
                    const auto [gs, glen] = caller_walk(moduleMain, tgt_caller);
                    const auto targets = function_relocation::collect_rel32_call_targets(moduleMain, gs, glen);
                    std::unordered_set<uint64_t> set;
                    for (auto target: targets) {
                        if (moduleMain.in_text(target) && !moduleMain.in_plt(target)) set.insert(target);
                    }
                    function_relocation::erase_claimed(set, claimed);
                    if (set.empty()) continue;
                    caller_sets.push_back(std::move(set));
                    caller_names.push_back(caller_name);
                }

                // Registry helpers as extra caller sets: the intersection above
                // then also enforces "every registering helper calls it".
                if (auto registry = registry_consensus(train_fn);
                    registry.callers >= 3 && registry.candidates.size() == 1) {
                    std::unordered_set<uint64_t> set(registry.candidates.begin(), registry.candidates.end());
                    function_relocation::erase_claimed(set, claimed);
                    if (set.size() == 1) {
                        caller_sets.push_back(std::move(set));
                        caller_names.push_back(fmt::format("luaL_Reg x{}", registry.callers));
                    }
                }

                std::vector<uint64_t> common;
                if (caller_sets.size() >= 2) {
                    common = function_relocation::intersect_callee_sets(caller_sets);
                } else if (caller_sets.size() == 1) {
                    common.assign(caller_sets.front().begin(), caller_sets.front().end());
                } else {
                    continue;
                }

                uint64_t chosen = 0;
                if (common.size() == 1) {
                    chosen = common.front();
                } else if (common.size() > 1) {
                    int best = std::numeric_limits<int>::max();
                    int ties = 0;
                    uint64_t best_addr = 0;
                    for (auto cand: common) {
                        if (cand < targetLuaModuleBase) continue;
                        const int diff = fingerprint_leaf(cand, train_leaf);
                        if (diff < best) {
                            best = diff;
                            best_addr = cand;
                            ties = 1;
                        } else if (diff == best) {
                            ++ties;
                        }
                    }
                    if (ties == 1 && best_addr != 0 && best <= 16) {
                        chosen = best_addr;
                    }
                }
                if (chosen == 0 || chosen < targetLuaModuleBase) continue;
                if (linked_lua && (chosen < lua_block_start || chosen >= lua_block_end)) continue;
                const auto new_offset = chosen - targetLuaModuleBase;
                if (claimed.contains(chosen)) continue;

                signature.offset = new_offset;
                fill_pattern_at(chosen, signature);
                moduleMain.set_known_function(chosen, name.c_str());
                spdlog::info(
                        "graph-seed [{}] via {} callers [{}..] common={} -> {:#x} (offset={})",
                        name, caller_names.size(),
                        caller_names.empty() ? "" : caller_names.front(), common.size(), chosen,
                        new_offset);
                any = true;
            }
            if (!any) break;
            spdlog::info("graph-seed round {} filled more exports", round);
        }

        // Reverse seed: unresolved E calls known K → find unclaimed target
        // callers of K with size fingerprint (e.g. loadstring → loadbuffer,
        // loadbuffer → lua_load, isstring → lua_type).
        for (int round = 0; round < 4; ++round) {
            bool any = false;
            for (size_t i = 0; i < exports.size(); i++) {
                auto &name = exports[i].first;
                auto &signature = funcs.at(name);
                if (signature.offset != 0) continue;
                auto *train_fn = modulelua51.known_functions.at(name);
                if (!train_fn || train_fn->size == 0) continue;

                // Direct named callees, plus one-level transitive (target may
                // inline a direct callee: train loadstring→JMP loadbuffer→lua_load
                // becomes game loadstring→CALL lua_load). Names resolve either to
                // a resolved export or to an internal function the target module
                // already identified (index2adr).
                std::vector<std::pair<std::string, uintptr_t>> seed_callees;
                {
                    std::unordered_set<std::string> seen;
                    const auto resolve_target = [&](const std::string &cn) -> uintptr_t {
                        if (funcs.contains(cn)) {
                            const auto off = funcs.at(cn).offset;
                            if (off != 0) return targetLuaModuleBase + static_cast<uintptr_t>(off);
                        }
                        const auto it = moduleMain.known_functions.find(cn);
                        if (it != moduleMain.known_functions.end() && it->second)
                            return it->second->address;
                        return 0;
                    };
                    const auto direct = collect_named_callees(*train_fn, modulelua51);
                    for (const auto &[cn, _ct]: direct) {
                        const auto tgt = resolve_target(cn);
                        if (tgt == 0) continue;
                        if (seen.insert(cn).second) seed_callees.emplace_back(cn, tgt);
                        auto *cfn = modulelua51.known_functions.contains(cn)
                                            ? modulelua51.known_functions.at(cn)
                                            : nullptr;
                        if (!cfn) continue;
                        for (const auto &[cn2, _ct2]: collect_named_callees(*cfn, modulelua51)) {
                            const auto tgt2 = resolve_target(cn2);
                            if (tgt2 == 0) continue;
                            if (seen.insert(cn2).second) seed_callees.emplace_back(cn2, tgt2);
                        }
                    }
                }
                std::unordered_set<std::string> allowed_callees;
                for (const auto &[cn, _tgt]: seed_callees) allowed_callees.insert(cn);
                allowed_callees.insert(name);
                for (const auto &[callee_name, tgt_callee]: seed_callees) {

                    std::vector<uint64_t> candidates;
                    for (auto &fn: moduleMain.functions) {
                        if (fn.address < targetLuaModuleBase || fn.size == 0) continue;
                        bool claimed = false;
                        for (size_t k = 0; k < exports.size(); k++) {
                            auto &os = funcs.at(exports[k].first);
                            if (os.offset != 0 &&
                                targetLuaModuleBase + static_cast<uintptr_t>(os.offset) ==
                                        fn.address) {
                                claimed = true;
                                break;
                            }
                        }
                        if (claimed) continue;
                        // Leaf for size ratio; walk min(span,128) for E8/E9 so
                        // calls after short fall-through still count.
                        const size_t train_leaf =
                                function_relocation::function_leaf_size(*train_fn, 128);
                        const size_t tgt_leaf =
                                function_relocation::function_leaf_size(fn, 128);
                        const double ratio =
                                static_cast<double>(std::max<size_t>(1, tgt_leaf)) /
                                static_cast<double>(std::max<size_t>(1, train_leaf));
                        if (ratio < 0.4 || ratio > 2.5) continue;

                        const size_t walk = std::min(fn.size, size_t{128});
                        if (function_relocation::body_calls_entry(
                                    moduleMain, fn.address, walk, tgt_callee)) {
                            // A short leaf or one shared callee cannot identify
                            // an unrelated Lua wrapper. Reject extra known API
                            // calls absent from the train/one-level-inline graph.
                            bool incompatible = false;
                            for (const auto ct: function_relocation::collect_rel32_call_targets(moduleMain, fn.address, walk)) {
                                const auto *called = moduleMain.find_function(ct);
                                if (called && funcs.contains(called->name) && !allowed_callees.contains(called->name)) {
                                    incompatible = true;
                                    break;
                                }
                            }
                            if (!incompatible) candidates.push_back(fn.address);
                        }
                    }
                    std::sort(candidates.begin(), candidates.end());
                    candidates.erase(std::unique(candidates.begin(), candidates.end()),
                                     candidates.end());
                    uint64_t chosen = 0;
                    if (candidates.size() > 1) {
                        auto first = function_relocation::filter_by_first_rel32_callee(
                                moduleMain, candidates, tgt_callee);
                        if (first.size() == 1) {
                            chosen = first.front();
                            spdlog::info(
                                    "graph-seed-rev [{}] via [{}] disambiguated by first-call "
                                    "(candidates={})",
                                    name, callee_name, candidates.size());
                        } else if (!first.empty()) {
                            candidates.swap(first);
                        }
                        if (chosen == 0 && candidates.size() > 1) {
                            const auto *tb =
                                    reinterpret_cast<const uint8_t *>(train_fn->address);
                            auto pref = function_relocation::filter_by_reloc_free_prefix(
                                    candidates, tb, train_fn->size);
                            if (pref.size() == 1) {
                                chosen = pref.front();
                                spdlog::info(
                                        "graph-seed-rev [{}] via [{}] disambiguated by prefix "
                                        "(candidates={})",
                                        name, callee_name, candidates.size());
                            } else if (!pref.empty()) {
                                candidates.swap(pref);
                            }
                        }
                    }
                    if (chosen == 0 && candidates.size() == 1) {
                        chosen = candidates.front();
                    } else if (chosen == 0 && candidates.size() > 1) {
                        // Disambiguate: closest leaf length to train leaf.
                        // Recompute train leaf via first RET within 128B.
                        size_t want = train_fn->size;
                        {
                            const size_t cap = std::min(train_fn->size, size_t{128});
                            function_relocation::disasm ds{
                                    std::span{reinterpret_cast<uint8_t *>(train_fn->address), cap}};
                            for (auto &insn: ds) {
                                if (insn.id == X86_INS_RET || insn.id == X86_INS_RETF ||
                                    insn.id == X86_INS_RETFQ) {
                                    want = static_cast<size_t>(insn.address + insn.size -
                                                               train_fn->address);
                                    break;
                                }
                                if (insn.id == X86_INS_JMP) {
                                    const auto &op = insn.detail->x86.operands[0];
                                    if (op.type == X86_OP_IMM) {
                                        const uint64_t t = static_cast<uint64_t>(op.imm);
                                        if (t < train_fn->address ||
                                            t >= train_fn->address + train_fn->size) {
                                            want = static_cast<size_t>(
                                                    insn.address + insn.size - train_fn->address);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        size_t best_diff = SIZE_MAX;
                        uint64_t best = 0;
                        size_t ties = 0;
                        for (const auto cand: candidates) {
                            auto *fn = moduleMain.find_function(cand);
                            if (!fn) continue;
                            size_t leaf = fn->size;
                            const size_t cap = std::min(fn->size, size_t{128});
                            function_relocation::disasm ds{
                                    std::span{reinterpret_cast<uint8_t *>(fn->address), cap}};
                            for (auto &insn: ds) {
                                if (insn.id == X86_INS_RET || insn.id == X86_INS_RETF ||
                                    insn.id == X86_INS_RETFQ) {
                                    leaf = static_cast<size_t>(insn.address + insn.size -
                                                               fn->address);
                                    break;
                                }
                                if (insn.id == X86_INS_JMP) {
                                    const auto &op = insn.detail->x86.operands[0];
                                    if (op.type == X86_OP_IMM) {
                                        const uint64_t t = static_cast<uint64_t>(op.imm);
                                        if (t < fn->address || t >= fn->address + fn->size) {
                                            leaf = static_cast<size_t>(insn.address + insn.size -
                                                                       fn->address);
                                            break;
                                        }
                                    }
                                }
                            }
                            const size_t diff = leaf > want ? leaf - want : want - leaf;
                            if (diff < best_diff) {
                                best_diff = diff;
                                best = cand;
                                ties = 1;
                            } else if (diff == best_diff) {
                                ties++;
                            }
                        }
                        // Accept only unique closest and reasonably close (≤16B).
                        if (ties == 1 && best != 0 && best_diff <= 16) {
                            chosen = best;
                            spdlog::info(
                                    "graph-seed-rev [{}] via [{}] disambiguated by leaf "
                                    "(diff={}, candidates={})",
                                    name, callee_name, best_diff, candidates.size());
                        } else {
                            spdlog::info(
                                    "graph-seed-rev [{}] via [{}] ambiguous candidates={} "
                                    "(best_diff={} ties={})",
                                    name, callee_name, candidates.size(), best_diff, ties);
                             continue;
                        }
                    } else if (chosen == 0) {
                        continue;
                    }
                    const auto new_offset = chosen - targetLuaModuleBase;
                    bool claimed = false;
                    for (const auto &[other, osig]: funcs) {
                        if (other != name && osig.offset != 0 &&
                            osig.offset == static_cast<uintptr_t>(new_offset)) {
                            claimed = true;
                            break;
                        }
                    }
                    if (claimed) continue;
                    signature.offset = new_offset;
                    fill_pattern_at(chosen, signature);
                    moduleMain.set_known_function(chosen, name.c_str());
                    spdlog::info("graph-seed-rev [{}] via callee [{}] -> {:#x} (offset={})",
                                 name, callee_name, chosen, new_offset);
                    any = true;
                    break;
                }
            }
            if (!any) break;
            spdlog::info("graph-seed-rev round {} filled more exports", round);
        }

        // Last resort: a stored pattern that is unique in the current binary is
        // still authoritative, but the update path never consults it (that scan is
        // gated to fresh creation), so an entry missed by both soft-match and graph
        // inference would otherwise keep its stale offset forever.
        for (auto &[name, previous]: deferred_previous) {
            auto &signature = funcs.at(name);
            if (signature.offset != 0 || signature.pattern.empty()) continue;
            function_relocation::MemorySignature scan{signature.pattern.c_str(),
                                                      signature.pattern_offset, false};
            // Use the same Lua-base domain as final generation and cached
            // validation. Feature evidence may select a candidate here; its
            // final persisted pattern is separately required to be unique.
            const auto text_range = function_relocation::signature_search_range(moduleMain, targetLuaModuleBase);
            if (text_range.size == 0) continue;
            scan.scan(text_range.base_address, text_range.size);
            const auto found = scan.targets | std::ranges::views::filter(
                                       [targetLuaModuleBase](auto addr) {
                                           return addr > targetLuaModuleBase;
                                       }) |
                               ranges::to<std::vector>();
            uintptr_t entry = 0;
            if (found.size() == 1) {
                entry = found.front();
            } else if (found.size() > 1) {
                auto *train_fn = modulelua51.known_functions.at(name);
                if (!train_fn) continue;
                const size_t want = function_relocation::function_leaf_size(*train_fn, 128);
                int best = std::numeric_limits<int>::max();
                int ties = 0;
                for (auto cand: found) {
                    const int diff = fingerprint_leaf(cand, want);
                    if (diff < best) {
                        best = diff;
                        entry = cand;
                        ties = 1;
                    } else if (diff == best) {
                        ++ties;
                    }
                }
                if (ties != 1 || best > 16) continue;
            } else {
                continue;
            }
#ifdef __linux__
            if (function_relocation::resolve_function_entry(moduleMain, entry) != entry) continue;
#endif
            bool claimed = false;
            for (const auto &[other, sig]: funcs) {
                if (other != name && sig.offset != 0 && targetLuaModuleBase + sig.offset == entry) {
                    claimed = true;
                    break;
                }
            }
            if (claimed) continue;
            signature.offset = entry - targetLuaModuleBase;
            moduleMain.set_known_function(entry, name.c_str());
            spdlog::warn("func[{}] recovered by stored pattern -> {:#x} (offset={})", name, entry,
                         signature.offset);
        }

    }

    std::string unresolved;
    std::unordered_set<uintptr_t> resolved_offsets;
    for (const auto &[name, sig]: funcs) {
        if (sig.offset == 0 || !resolved_offsets.insert(sig.offset).second) {
            if (!unresolved.empty()) unresolved += ", ";
            unresolved += name;
        }
    }
    if (!unresolved.empty()) {
        // Silent degradation is expensive to diagnose: call-graph recovery finds no
        // candidate when the reference module's PLT targets cannot be named (e.g.
        // another library in this process interposes the training library's own
        // symbols, so the runtime GOT no longer points at the module's definition).
        spdlog::warn("unresolved Lua functions after call-graph recovery: {} (inspect "
                     "reference-module PLT/import resolution; symbols may be interposed by "
                     "another loaded library)",
                     unresolved);
        function_relocation::release_signature_cache();
        throw update_signatures_exception{"unresolved Lua functions: " + unresolved};
    }

    // Resolution may use graph/feature evidence and broad byte candidates. The
    // persisted pattern has a stricter contract: one raw hit between Lua base
    // and .text end, before applying pattern_offset or comparing the stored RVA.
    const auto scan_range = function_relocation::signature_search_range(moduleMain, targetLuaModuleBase);
    std::string ambiguous;
    for (auto &[name, signature]: funcs) {
        const uintptr_t entry = targetLuaModuleBase + signature.offset;
        const auto previous_pattern = signature.pattern;
        if (!function_relocation::make_unique_signature(moduleMain, {&scan_range, 1}, entry, signature)) {
            if (!ambiguous.empty()) ambiguous += ", ";
            ambiguous += name;
        } else if (signature.pattern != previous_pattern) {
            spdlog::info("replaced ambiguous signature [{}] with target pattern unique from Lua base", name);
        }
    }
    if (!ambiguous.empty()) {
        function_relocation::release_signature_cache();
        throw update_signatures_exception{"cannot generate signatures unique from Lua base: " + ambiguous};
    }

    function_relocation::release_signature_cache();
    co_return;
}

std::string
update_signatures_from_disasm(Signatures &signatures, uintptr_t targetLuaModuleBase, const ListExports_t &exports) {
    try
    {
        auto gen = update_signatures(signatures, targetLuaModuleBase, exports);
        auto ictx = InjectorCtx::instance();
        if (ictx->config.disable_progress || !ictx->DontStarveInjectorIsClient) {
            NoShowProgressWindow(0, gen);
        } else {
            ShowProgressWindow(exports.size() + 1, gen);
        }
    }
    catch(const update_signatures_exception& e)
    {
        return e.msg;
    }
    catch(const std::exception& e)
    {
        // Anything else (bad_alloc, out_of_range inside the pipeline) used to unwind
        // out of the progress window's timer callback and terminate the game with no
        // log and no dump; report it through the normal failure path instead.
        return std::string{"signature generation threw: "} + e.what();
    }
    catch(...)
    {
        return std::string{"signature generation threw an unknown exception"};
    }
   return "";
}

std::string resolve_lua_signatures_from_modules(Signatures &signatures, uintptr_t base, const ListExports_t &exports,
                                                function_relocation::ModuleSections &train,
                                                function_relocation::ModuleSections &game) {
    try {
        auto generator = update_signatures(signatures, base, exports, &train, &game);
        NoShowProgressWindow(0, generator);
        return {};
    } catch (const update_signatures_exception &error) {
        return error.msg;
    }
}
