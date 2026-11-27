#include "ExternalPluginDiscovery.hpp"

#include "EnabledDstMods.hpp"
#include "ExternalPackFs.hpp"
#include "ExternalPluginAdmission.hpp"
#include "PluginModinfo.hpp"
#include "util/PathText.hpp"

#include <cstdio>
#include <cstring>
#include <string_view>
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

ExternalDiscoverReport
discover_and_load_external_plugins(PluginHost &host, bool is_client,
                                   const std::filesystem::path &this_mod_root,
                                   ExternalModuleLoadFn load_fn) {
    ExternalDiscoverReport report;
    set_external_admission_role(is_client);

    std::error_code ec;
    std::filesystem::path this_root_canon;
    if (!this_mod_root.empty()) {
        this_root_canon = std::filesystem::weakly_canonical(this_mod_root, ec);
        if (ec) {
            this_root_canon = this_mod_root.lexically_normal();
            ec.clear();
        }
    }

    const auto mods = enumerate_enabled_dst_mods(is_client);
    report.mods_seen = mods.size();
    std::fprintf(stderr, "[plugin-discover] role=%s mods_seen=%zu\n",
                 is_client ? "client" : "server", mods.size());

    std::unordered_set<std::string> reserved_ids;
    std::unordered_set<std::string> reserved_stems;
    reserve_builtin_identities(reserved_ids, reserved_stems);
    for (const auto &admission : external_startup_admissions()) {
        reserved_ids.insert(admission.plugin_id);
        reserved_stems.insert(admission.stem);
    }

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
            std::fprintf(stderr, "[plugin-discover] skip mod=%s reason=this_mod\n", mod.name.c_str());
            continue;
        }

        // A legacy container layout is ignored, not loaded; the root rules are
        // the only ones. Warn once per mod root.
        std::error_code plugins_ec;
        if (std::filesystem::is_directory(mod_canon / "plugins", plugins_ec) &&
            legacy_warned.insert(mod_text).second) {
            std::fprintf(stderr,
                         "[plugin-discover] warn mod=%s reason=legacy_container_layout "
                         "(<mod>/plugins is not scanned; move the module and plugin_main.lua "
                         "to the mod root)\n",
                         mod.name.c_str());
        }

        const auto info = review_external_pack_modinfo(mod_canon);
        if (!plugin_pack_trust_ok(info)) {
            std::string reason = !info.ok ? ("modinfo:" + info.parse_error)
                                          : (!info.luajit_plugin_pack ? "no_luajit_plugin_pack"
                                                                      : "unsafe_plugin_id");
            report.skipped.push_back(mod.name + ": " + reason);
            std::fprintf(stderr, "[plugin-discover] skip mod=%s reason=%s\n", mod.name.c_str(),
                         reason.c_str());
            continue;
        }
        if (is_client && !info.client_only_mod) {
            report.skipped.push_back(mod.name + ": client_only_required");
            std::fprintf(stderr,
                         "[plugin-discover] skip mod=%s reason=client_only_required "
                         "(native load needs client_only_mod = true)\n",
                         mod.name.c_str());
            continue;
        }

        const auto scan = list_pack_modules_at_root(mod_canon);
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
        if (scan.count == ExternalModuleCount::None) {
            // Lua-only pack: the Lua face is bound per lua_State later.
            continue;
        }

        const auto &module_path = scan.modules.front();
        const auto module_text = util::path_to_utf8_generic(module_path);
        const auto stem = external_pack_stem(info.plugin_id);
        if (reserved_ids.count(info.plugin_id) != 0 || reserved_stems.count(stem) != 0) {
            report.skipped.push_back(mod.name + ": duplicate_stem");
            std::fprintf(stderr,
                         "[plugin-discover] skip mod=%s plugin_id=%s reason=duplicate_stem\n",
                         mod.name.c_str(), info.plugin_id.c_str());
            continue;
        }

        // A native candidate without a native face in its own manifest cannot be
        // initialized: the manifest is the module's only identity.
        if (!info.native.has_value()) {
            report.skipped.push_back(mod.name + ": no_native_manifest");
            std::fprintf(stderr,
                         "[plugin-discover] skip mod=%s reason=no_native_manifest (root "
                         "modinfo.lua declares no native table)\n",
                         mod.name.c_str());
            continue;
        }

        std::string skip;
        bool loaded = false;
        if (load_fn) {
            loaded = load_fn(module_path, stem, *info.native, &skip);
        } else {
            skip = "no_load_fn";
        }
        if (!loaded) {
            report.skipped.push_back(module_text + ": " + (skip.empty() ? "load_failed" : skip));
            std::fprintf(stderr, "[plugin-discover] skip mod=%s plugin_id=%s module=%s reason=%s\n",
                         mod.name.c_str(), info.plugin_id.c_str(), module_text.c_str(),
                         skip.empty() ? "load_failed" : skip.c_str());
            continue;
        }

        // Only a published registration reserves the identity for the process.
        reserved_ids.insert(info.plugin_id);
        reserved_stems.insert(stem);
        record_external_startup_admission(
            ExternalStartupAdmission{mod.name, mod_text, info.plugin_id, stem, module_text});

        ++report.plugins_accepted;
        ++report.modules_loaded;
        report.loaded_modules.push_back(module_text);
        std::fprintf(stderr, "[plugin-discover] accept mod=%s plugin_id=%s module=%s\n",
                     mod.name.c_str(), info.plugin_id.c_str(), module_text.c_str());
        (void)host;
    }
    return report;
}

} // namespace ds::plugin
