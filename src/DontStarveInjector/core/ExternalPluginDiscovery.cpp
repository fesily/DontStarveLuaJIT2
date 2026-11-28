#include "ExternalPluginDiscovery.hpp"

#include "EnabledDstMods.hpp"
#include "ExternalOwnerConfig.hpp"
#include "ExternalPluginAdmission.hpp"
#include "PluginPackages.hpp"
#include "config/CascadeEngine.hpp"
#include "util/PathText.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace ds::plugin {
namespace {

bool ieq_ascii(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') {
            ca = static_cast<char>(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = static_cast<char>(cb - 'A' + 'a');
        }
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

std::filesystem::path weakly_canonical_or(const std::filesystem::path &p, std::error_code &ec) {
    auto c = std::filesystem::weakly_canonical(p, ec);
    if (ec) {
        ec.clear();
        return p.lexically_normal();
    }
    return c;
}

void reserve_builtin_identities(std::unordered_set<std::string> &ids,
                                std::unordered_set<std::string> &stems) {
    for (const auto &builtin : builtin_plugin_identities()) {
        ids.insert(builtin.plugin_id);
        if (builtin.dir_stem != nullptr) {
            stems.insert(builtin.dir_stem);
        }
        stems.insert(external_pack_stem(builtin.plugin_id));
    }
}

// Owner view = the package's own defaults, then only that owner's saved values. An
// external owner has no installer env/cmd and no luajit config file, so nothing this
// installation says can turn its gate on.
ConfigView build_owner_config(bool is_client, const std::string &modname,
                              const PluginModinfo &info) {
    ConfigView view;
    const auto schema = owner_option_schema(info);
    for (const auto *entry : schema.all()) {
        view[entry->key] = entry->default_value;
    }
    if (schema.size() == 0) {
        return view;
    }
    ConfigView partial;
    if (read_external_owner_config(is_client, modname, info, &partial)) {
        std::unordered_map<std::string, ::ds::config::ConfigSource> source_of;
        (void)::ds::config::apply_partial(schema, ::ds::config::ConfigSource::SaveFile, partial,
                                         view, source_of);
    }
    return view;
}

} // namespace

bool path_under_root(const std::filesystem::path &root, const std::filesystem::path &candidate) {
    if (root.empty() || candidate.empty()) {
        return false;
    }
    std::error_code ec;
    const auto r = weakly_canonical_or(root, ec);
    const auto c = weakly_canonical_or(candidate, ec);
    auto rs = util::path_to_utf8_generic(r);
    auto cs = util::path_to_utf8_generic(c);
    if (rs.empty()) {
        return false;
    }
    if (ieq_ascii(rs, cs)) {
        return true;
    }
    if (rs.back() != '/') {
        rs.push_back('/');
    }
#if defined(_WIN32)
    // Case-insensitive prefix on Windows.
    if (cs.size() < rs.size()) {
        return false;
    }
    return ieq_ascii(std::string_view(cs).substr(0, rs.size()), rs);
#else
    return cs.rfind(rs, 0) == 0;
#endif
}

ExternalDiscoverReport discover_enabled_external_plugins(bool is_client,
                                                         const std::filesystem::path &this_mod_root) {
    ExternalDiscoverReport report;
    std::error_code ec;
    std::filesystem::path this_root_canon;
    if (!this_mod_root.empty()) {
        this_root_canon = weakly_canonical_or(this_mod_root, ec);
    }

    const auto mods = enumerate_enabled_dst_mods(is_client);
    report.mods_seen = mods.size();
    std::fprintf(stderr, "[plugin-discover] role=%s mods_seen=%zu\n",
                 is_client ? "client" : "server", mods.size());

    std::unordered_set<std::string> reserved_ids;
    std::unordered_set<std::string> reserved_stems;
    reserve_builtin_identities(reserved_ids, reserved_stems);
    // An external pack keeps its identity for the process lifetime; the smallest real
    // modname wins the race because the enabled list is sorted before we get here.

    std::unordered_set<std::string> legacy_warned;

    for (const auto &mod : mods) {
        if (mod.root.empty()) {
            report.skipped.push_back(mod.name + ": empty_root");
            continue;
        }
        std::error_code mod_ec;
        const auto mod_canon = weakly_canonical_or(mod.root, mod_ec);
        const auto mod_text = util::path_to_utf8_generic(mod_canon);
        if (!this_root_canon.empty() &&
            mod_text == util::path_to_utf8_generic(this_root_canon)) {
            std::fprintf(stderr, "[plugin-discover] skip mod=%s reason=this_mod\n",
                         mod.name.c_str());
            continue;
        }

        // A legacy container layout is ignored, not loaded; the root rules are the
        // only ones. Warn once per mod root.
        std::error_code plugins_ec;
        if (std::filesystem::is_directory(mod_canon / "plugins", plugins_ec) &&
            legacy_warned.insert(mod_text).second) {
            std::fprintf(stderr,
                         "[plugin-discover] warn mod=%s reason=legacy_container_layout "
                         "(<mod>/plugins is not scanned; move the module and plugin_main.lua "
                         "to the mod root)\n",
                         mod.name.c_str());
        }

        const auto review = review_external_pack(mod_canon);
        if (!review.root_ok) {
            report.skipped.push_back(mod.name + ": root_unverifiable");
            std::fprintf(stderr, "[plugin-discover] skip mod=%s reason=root_unverifiable\n",
                         mod.name.c_str());
            continue;
        }
        const auto &info = review.info;
        if (!plugin_pack_trust_ok(info)) {
            const std::string reason = !info.ok
                                           ? ("modinfo:" + info.parse_error)
                                           : (!info.luajit_plugin_pack ? "no_luajit_plugin_pack"
                                                                       : "unsafe_plugin_id");
            report.skipped.push_back(mod.name + ": " + reason);
            std::fprintf(stderr, "[plugin-discover] skip mod=%s reason=%s\n", mod.name.c_str(),
                         reason.c_str());
            continue;
        }

        const auto scan = list_pack_modules_under(mod_canon, review.root_id);
        if (!scan.rejected.empty()) {
            const std::string reason = "module_rejected:" + scan.rejected.front();
            report.skipped.push_back(mod.name + ": " + reason);
            std::fprintf(stderr,
                         "[plugin-discover] skip mod=%s reason=%s (a rejected plugin_* file "
                         "invalidates the pack)\n",
                         mod.name.c_str(), reason.c_str());
            continue;
        }
        if (scan.count == ExternalModuleCount::Ambiguous) {
            report.skipped.push_back(mod.name + ": ambiguous_module");
            std::fprintf(stderr,
                         "[plugin-discover] skip mod=%s reason=ambiguous_module (>=2 "
                         "current-platform plugin_* modules at the pack root)\n",
                         mod.name.c_str());
            continue;
        }
        const bool has_module = scan.count == ExternalModuleCount::One;
        if (has_module) {
            // A native pack on the client must be marked client-only; a Lua-only pack
            // is still matched per state against the owner environment.
            if (is_client && !info.client_only_mod) {
                report.skipped.push_back(mod.name + ": client_only_required");
                std::fprintf(stderr,
                             "[plugin-discover] skip mod=%s reason=client_only_required "
                             "(native load needs client_only_mod = true)\n",
                             mod.name.c_str());
                continue;
            }
            if (!info.native.has_value()) {
                report.skipped.push_back(mod.name + ": no_native_manifest");
                std::fprintf(stderr,
                             "[plugin-discover] skip mod=%s reason=no_native_manifest (root "
                             "modinfo.lua declares no native table)\n",
                             mod.name.c_str());
                continue;
            }
        }

        ExternalPluginCandidate candidate;
        candidate.info = info;
        if (!resolve_phase_plan(&candidate.info, review.has_lua_entry, has_module)) {
            report.skipped.push_back(mod.name + ": " + candidate.info.plan_error);
            std::fprintf(stderr, "[plugin-discover] skip mod=%s reason=%s\n", mod.name.c_str(),
                         candidate.info.plan_error.c_str());
            continue;
        }
        if (candidate.info.phase_plan.empty()) {
            report.skipped.push_back(mod.name + ": no_entry");
            std::fprintf(stderr, "[plugin-discover] skip mod=%s reason=no_entry\n",
                         mod.name.c_str());
            continue;
        }

        const auto stem = external_pack_stem(candidate.info.plugin_id);
        if (reserved_ids.count(candidate.info.plugin_id) != 0 || reserved_stems.count(stem) != 0) {
            report.skipped.push_back(mod.name + ": duplicate_stem");
            std::fprintf(stderr,
                         "[plugin-discover] skip mod=%s plugin_id=%s reason=duplicate_stem\n",
                         mod.name.c_str(), candidate.info.plugin_id.c_str());
            continue;
        }

        candidate.modname = mod.name;
        candidate.root = mod_text;
        candidate.root_id = review.root_id;
        candidate.modinfo_bytes = review.modinfo_bytes;
        candidate.plugin_id = candidate.info.plugin_id;
        candidate.stem = stem;
        if (has_module) {
            candidate.module = scan.modules.front();
        }
        if (review.has_lua_entry) {
            candidate.lua_entry = mod_canon / "plugin_main.lua";
        }
        candidate.config = build_owner_config(is_client, mod.name, candidate.info);

        reserved_ids.insert(candidate.plugin_id);
        reserved_stems.insert(stem);

        ++report.plugins_accepted;
        std::fprintf(stderr, "[plugin-discover] accept mod=%s plugin_id=%s module=%s lua=%d\n",
                     mod.name.c_str(), candidate.plugin_id.c_str(),
                     candidate.module.empty() ? "-" : util::path_to_utf8_generic(candidate.module).c_str(),
                     candidate.lua_entry.empty() ? 0 : 1);
        report.candidates.push_back(std::move(candidate));
    }
    // One line the harness can wait for: how many packs this startup admitted and how
    // many of them carry a native module vs only a Lua face.
    size_t lua_only = 0;
    size_t native = 0;
    for (const auto &candidate : report.candidates) {
        if (candidate.module.empty()) {
            ++lua_only;
        } else {
            ++native;
        }
    }
    std::fprintf(stderr, "[plugin-discover] admission bound=%zu lua_only=%zu native=%zu\n",
                 report.candidates.size(), lua_only, native);
    return report;
}

} // namespace ds::plugin
