#include "MemorySignature.hpp"
#include "FunctionRanges.hpp"
#include <frida-gum.h>
#include <cassert>
#include <cctype>
#include <cstdio>
#include <string>
#include <tuple>
#include <spdlog/spdlog.h>
#include "config.hpp"
namespace function_relocation
{

// Audit line for a hard signature that could not be resolved. Every caller that
// asks for exactly one hit (`only_one`, the default) gets one on failure, from
// the shared "FunctionRelocation" file logger when the context is up, else the
// process default logger, else stderr — a miss must never be silent.
// Pure probes (the matching algorithms) set `log=false` and stay quiet on purpose.
static void log_scan_failure(const MemorySignature &sig, const char *reason, const char *module_path,
                             size_t hits) {
    const char *pattern = (sig.pattern && *sig.pattern) ? sig.pattern : "<null>";
    const char *module = (module_path && *module_path) ? module_path : "<main module>";
    auto log = spdlog::get(logger_name);
    if (!log) {
        log = spdlog::default_logger();
    }
    if (!log) {
        std::fprintf(stderr,
                     "[signature] MISS reason=%s module=\"%s\" hits=%zu expected=\"exactly 1\" "
                     "offset=%d pattern=\"%s\"\n",
                     reason, module, hits, sig.pattern_offset, pattern);
        return;
    }
    log->warn("[signature] MISS reason={} module=\"{}\" hits={} expected=\"exactly 1\" offset={} pattern=\"{}\"",
              reason, module, hits, sig.pattern_offset, pattern);
}

static bool audit_enabled(const MemorySignature &sig) {
    return sig.log && sig.only_one;
}

// Frida-Gum ≥16 rejects patterns that END with wildcard tokens (??). Trailing
// wildcards do not change the match start, so strip them before parse. Also
// collapse runs of spaces. Returns empty if nothing fixed remains.
static std::string normalize_gum_pattern(const char *raw) {
    if (!raw || !*raw) return {};
    std::string s(raw);
    // Trim trailing spaces / '?' so the last token is a fixed byte when possible.
    while (!s.empty() && (s.back() == ' ' || s.back() == '?')) {
        s.pop_back();
    }
    // Collapse internal double spaces (knowns seeds sometimes have them).
    std::string out;
    out.reserve(s.size());
    bool prev_space = false;
    for (char c : s) {
        if (c == ' ') {
            if (!prev_space && !out.empty()) out.push_back(' ');
            prev_space = true;
        } else {
            out.push_back(c);
            prev_space = false;
        }
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    // Require at least one fixed hex nibble so gum has an anchor.
    bool has_fixed = false;
    for (char c : out) {
        if (std::isxdigit(static_cast<unsigned char>(c))) {
            has_fixed = true;
            break;
        }
    }
    if (!has_fixed) return {};
    return out;
}

static gboolean sacnBaseAddrCb(GumAddress address, gsize size, gpointer user_data) {
    auto self = static_cast<MemorySignature*>(user_data);
    self->target_address = address + self->pattern_offset;
    self->targets.push_back(address + self->pattern_offset);
    if (self->log) {
        if (auto logger = spdlog::get(logger_name)) {
            logger->info("\t {}", (void *) self->target_address);
        }
    }
    return true;
}

static gboolean findBaseAddrCb(const GumRangeDetails* details, gpointer user_data) {
    auto p = static_cast<std::pair<MemorySignature*, GumMatchPattern*>*>(user_data);
    gum_memory_scan(details->range, p->second, sacnBaseAddrCb, (void*)p->first);
    return true;
}

static uintptr_t scan_module(MemorySignature *signature, const char *module_name, bool resolve_entry) {
    signature->target_address = 0;
    signature->targets.clear();
    const std::string normalized = normalize_gum_pattern(signature->pattern);
    if (normalized.empty()) {
        if (auto logger = spdlog::get(logger_name)) {
            logger->error("MemorySignature::scan: empty/invalid pattern after normalize: '{}'",
                          signature->pattern ? signature->pattern : "<null>");
        }
        if (audit_enabled(*signature)) log_scan_failure(*signature, "bad_pattern", module_name, 0);
        return 0;
    }
    auto match_pattern = gum_match_pattern_new_from_string(normalized.c_str());
    if (!match_pattern) {
        if (auto logger = spdlog::get(logger_name)) {
            logger->error("MemorySignature::scan: gum parse failed for '{}'", normalized);
        }
        if (audit_enabled(*signature)) log_scan_failure(*signature, "gum_parse_failed", module_name, 0);
        return 0;
    }
    auto ctx = std::pair{signature, match_pattern};
    auto m = module_name ? gum_process_find_module_by_name(module_name) : gum_process_get_main_module();
    if (!m) {
        gum_match_pattern_unref(match_pattern);
        if (audit_enabled(*signature)) log_scan_failure(*signature, "module_not_found", module_name, 0);
        return 0;
    }
    if (signature->log) {
        if (auto logger = spdlog::get(logger_name)) {
            logger->info("{} Signature {}", gum_module_get_path(m), normalized);
        }
    }
    gum_module_enumerate_ranges(m, signature->prot_flag, findBaseAddrCb, (gpointer) &ctx);
    gum_match_pattern_unref(match_pattern);
    if (resolve_entry) {
        ModuleSections sections{};
        if (!get_module_sections(gum_module_get_path(m), sections)) {
            signature->targets.clear();
        } else {
            std::vector<uintptr_t> entries;
            for (const auto raw: signature->targets) {
                const auto entry = resolve_function_entry(sections, raw - static_cast<intptr_t>(signature->pattern_offset));
                if (entry != 0 && std::ranges::find(entries, entry) == entries.end()) entries.push_back(entry);
            }
            signature->targets = std::move(entries);
        }
    }
    if (signature->targets.empty() || (signature->only_one && signature->targets.size() != 1)) {
        signature->target_address = 0;
        if (audit_enabled(*signature)) {
            log_scan_failure(*signature, signature->targets.empty() ? "no_hit" : "ambiguous",
                             gum_module_get_path(m), signature->targets.size());
        }
    } else
        signature->target_address = signature->targets.back();
    return signature->target_address;
}
uintptr_t MemorySignature::scan(const char *module_name) {
    return scan_module(this, module_name, false);
}

uintptr_t MemorySignature::scan_function(const char *module_name) {
    return scan_module(this, module_name, true);
}

uintptr_t MemorySignature::scan(uintptr_t address, size_t size) {
    target_address = 0;
    targets.clear();
    // A wrapped (address+size overflowing) or empty span would turn the page-walk below into an
    // effectively infinite probe loop; callers derive the span from section metadata, so a bad
    // one means the caller's arithmetic is wrong, not that there is anything to scan.
    if (address == 0 || size == 0 || address + size < address) {
        if (auto logger = spdlog::get(logger_name)) {
            logger->error("MemorySignature::scan: bad span [{:#x}, +{:#x})", address, size);
        }
        if (audit_enabled(*this)) log_scan_failure(*this, "bad_range", "<scan range>", 0);
        return 0;
    }
    const std::string normalized = normalize_gum_pattern(pattern);
    if (normalized.empty()) {
        if (auto logger = spdlog::get(logger_name)) {
            logger->error("MemorySignature::scan: empty/invalid pattern after normalize: '{}'",
                          pattern ? pattern : "<null>");
        }
        if (audit_enabled(*this)) log_scan_failure(*this, "bad_pattern", "<scan range>", 0);
        return 0;
    }
    auto match_pattern = gum_match_pattern_new_from_string(normalized.c_str());
    if (!match_pattern) {
        if (auto logger = spdlog::get(logger_name)) {
            logger->error("MemorySignature::scan: gum parse failed for '{}'", normalized);
        }
        if (audit_enabled(*this)) log_scan_failure(*this, "gum_parse_failed", "<scan range>", 0);
        return 0;
    }
    if (log) {
        if (auto logger = spdlog::get(logger_name)) {
            logger->info("Scan [{}, {}] Signature {}", (void *) address, size, normalized);
        }
    }
    GumMemoryRange range{address, size};
    // A logical .text span can contain a page that is not mapped (Mach-O loads
    // the reference image in more than one protection run), and gum_memory_scan
    // reads straight through it. Scan each readable run instead of the raw span.
    {
        const size_t page = 4096;
        size_t offset = 0;
        while (offset < size) {
            const uintptr_t chunk = address + offset;
            const size_t left = size - offset;
            if (!gum_memory_is_readable(reinterpret_cast<gconstpointer>(chunk), 1)) {
                offset += page - (chunk % page);
                continue;
            }
            size_t run = (std::min)(left, page - (chunk % page));
            while (offset + run < size &&
                   gum_memory_is_readable(reinterpret_cast<gconstpointer>(chunk + run), 1)) {
                run += (std::min)(size - offset - run, page);
            }
            const size_t needle = gum_match_pattern_get_size(match_pattern);
            if (run >= needle) { // shorter runs underflow gum's `size - pattern + 1`
                GumMemoryRange part{chunk, run};
                gum_memory_scan(&part, match_pattern, sacnBaseAddrCb, (void *) this);
            }
            offset += run;
        }
    }
    gum_match_pattern_unref(match_pattern);
    if (only_one && targets.size() != 1) {
        target_address = 0;
        if (audit_enabled(*this)) {
            log_scan_failure(*this, targets.empty() ? "no_hit" : "ambiguous", "<scan range>", targets.size());
        }
    }
    return target_address;
}
}// namespace function_relocation
