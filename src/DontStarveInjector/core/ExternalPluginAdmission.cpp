#include "ExternalPluginAdmission.hpp"

#include "EnabledDstMods.hpp"
#include "util/PathText.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace ds::plugin {
namespace {

std::string lower_ascii(std::string text) {
    for (auto &c : text) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return text;
}

bool matches_current_platform_extension(const std::filesystem::path &path) {
    const auto ext = lower_ascii(util::path_to_utf8(path.extension()));
#if defined(_WIN32)
    return ext == ".dll";
#elif defined(__APPLE__)
    return ext == ".dylib" || ext == ".so";
#else
    return ext == ".so";
#endif
}

struct ReviewedManifest {
    bool valid = false;
    std::shared_ptr<const std::string> bytes;
    ExternalPluginModinfo info;
};

struct StateEntry {
    ExternalPackView view;
    PackRootIdentity root_id;
    // Snapshot of the reviewed manifest at bind time: a state reads the bytes its
    // admission saw, even if another state later re-reviews a changed manifest.
    std::shared_ptr<const std::string> modinfo;
};

std::mutex g_mu;
bool g_role_is_client = true;
std::vector<ExternalStartupAdmission> g_startup;
std::unordered_map<std::string, ReviewedManifest> g_review_cache;
std::unordered_map<ExternalPackStateToken, std::vector<StateEntry>> g_state;
std::atomic<ExternalPackStateToken> g_next_token{1};

std::string root_key(const std::filesystem::path &root) {
    return util::path_to_utf8_generic(root);
}

// Requires g_mu. Reads (and therefore jails) the manifest once; a cache hit with
// identical on-disk bytes reuses the earlier sandbox result and byte snapshot.
ExternalPluginModinfo review_locked(const std::filesystem::path &root,
                                    const PackRootIdentity *expected,
                                    std::shared_ptr<const std::string> *snapshot_out) {
    if (snapshot_out != nullptr) {
        snapshot_out->reset();
    }
    ReviewedManifest &entry = g_review_cache[root_key(root)];
    const auto read =
        external_pack_read_file(root, "modinfo.lua", kExternalModinfoMaxBytes, expected);
    if (read.status != PackFileStatus::Ok) {
        entry = ReviewedManifest{};
        entry.info.parse_error = read.status == PackFileStatus::NotFound
                                     ? "open_failed"
                                     : (read.status == PackFileStatus::TooLarge
                                            ? "too_large"
                                            : "read:" + read.reason);
        return entry.info;
    }
    if (!entry.valid || entry.bytes == nullptr || *entry.bytes != read.bytes) {
        entry.valid = true;
        entry.bytes = std::make_shared<const std::string>(read.bytes);
        entry.info = parse_external_plugin_modinfo_bytes(
            *entry.bytes, util::path_to_utf8(root.filename()));
    }
    if (snapshot_out != nullptr) {
        *snapshot_out = entry.bytes;
    }
    return entry.info;
}

bool same_native_admission(const ExternalStartupAdmission &admission, const std::string &modname,
                           const std::string &root, const std::string &plugin_id,
                           const std::string &module_path) {
    return admission.modname == modname && admission.root == root &&
           admission.plugin_id == plugin_id && admission.module_path == module_path;
}

bool has_lua_face_with_identity(const std::filesystem::path &root,
                                const PackRootIdentity *expected) {
    return external_pack_file_is_regular(root, "plugin_main.lua", nullptr, expected);
}

} // namespace

const std::vector<BuiltinPluginIdentity> &builtin_plugin_identities() {
    // Single in-process declaration of the built-in identity reservation
    // (checked against Mod/plugins/init.lua + native manifests by
    // tools/check_plugin_package_identity.py).
    static const std::vector<BuiltinPluginIdentity> kIdentities = {
        {"core.vm", "plugin_core_vm"},
        {"debug.profiler", "plugin_debug_profiler"},
        {"debug.dummy", "plugin_dummy"},
        {"fps.render", "plugin_fps_render"},
        {"plugin.manager", "plugin_manager"},
        {"network.rpc", "plugin_network_rpc"},
        {"network.sim", "plugin_network_sim"},
        {"network.stats", "plugin_network_stats"},
        {"network.tick", "plugin_network_tick"},
        {"render.angle", "plugin_render_angle"},
        {"render.shadow", "plugin_render_shadow"},
        {"render.vbpool", "plugin_render_vbpool"},
        {"save.fork", "plugin_save_fork"},
        {"sim.lagcomp", "plugin_sim_lagcomp"},
        // Flat Lua faces owned by Mod/plugins/init.lua (no package directory).
        {"jit.tailcall", nullptr},
        {"network.entity", nullptr},
        {"jit.runtime", nullptr},
    };
    return kIdentities;
}

ExternalPackModuleScan list_pack_modules_at_root(const std::filesystem::path &root) {
    ExternalPackModuleScan scan;
    if (root.empty()) {
        return scan;
    }
    // Pin the directory object for the whole scan: a root swapped mid-listing
    // turns every candidate into a rejected entry (and rejects the pack).
    const auto root_id = external_pack_root_identity(root);
    if (!root_id.valid) {
        scan.rejected.push_back("<root>: root_unverifiable");
        return scan;
    }
    std::error_code ec;
    std::filesystem::directory_iterator it(root, ec);
    const std::filesystem::directory_iterator end;
    if (ec) {
        scan.rejected.push_back("<root>: list_failed");
        return scan;
    }
    for (; it != end; it.increment(ec)) {
        if (ec) {
            scan.rejected.push_back("<root>: list_failed");
            break;
        }
        const auto filename = util::path_to_utf8(it->path().filename());
        if (filename.rfind("plugin_", 0) != 0 || !matches_current_platform_extension(it->path())) {
            continue;
        }
        std::error_code status_ec;
        const auto status = it->symlink_status(status_ec);
        if (status_ec || !std::filesystem::is_regular_file(status)) {
            scan.rejected.push_back(filename + ": not_regular");
            continue;
        }
        std::string reason;
        if (!external_pack_file_is_regular(root, filename, &reason, &root_id)) {
            scan.rejected.push_back(filename + ": " + reason);
            continue;
        }
        std::error_code canon_ec;
        auto canonical = std::filesystem::weakly_canonical(it->path(), canon_ec);
        scan.modules.push_back(canon_ec ? it->path() : std::move(canonical));
    }
    std::sort(scan.modules.begin(), scan.modules.end());
    if (scan.modules.size() >= 2) {
        scan.count = ExternalModuleCount::Ambiguous;
    } else if (scan.modules.size() == 1) {
        scan.count = ExternalModuleCount::One;
    }
    return scan;
}

void set_external_admission_role(bool is_client) {
    std::lock_guard lock(g_mu);
    g_role_is_client = is_client;
}

bool external_admission_role_is_client() {
    std::lock_guard lock(g_mu);
    return g_role_is_client;
}

std::vector<ExternalStartupAdmission> external_startup_admissions() {
    std::lock_guard lock(g_mu);
    return g_startup;
}

void record_external_startup_admission(ExternalStartupAdmission record) {
    std::lock_guard lock(g_mu);
    for (const auto &existing : g_startup) {
        if (existing.modname == record.modname && existing.root == record.root) {
            return;
        }
    }
    g_startup.push_back(std::move(record));
}

ExternalPluginModinfo review_external_pack_modinfo(const std::filesystem::path &root,
                                                   std::string *reviewed_bytes) {
    std::lock_guard lock(g_mu);
    const auto root_id = external_pack_root_identity(root);
    const PackRootIdentity *expected = root_id.valid ? &root_id : nullptr;
    std::shared_ptr<const std::string> snapshot;
    auto info = review_locked(root, expected, &snapshot);
    if (reviewed_bytes != nullptr) {
        *reviewed_bytes = snapshot != nullptr ? *snapshot : std::string{};
    }
    return info;
}

bool external_pack_has_lua_face(const std::filesystem::path &root) {
    return has_lua_face_with_identity(root, nullptr);
}

ExternalPackStateToken allocate_external_pack_state_token() {
    return g_next_token.fetch_add(1, std::memory_order_relaxed);
}

ExternalBindReport bind_external_pack_state(ExternalPackStateToken token,
                                            const std::vector<std::string> &modnames) {
    ExternalBindReport report;
    if (token == 0) {
        return report;
    }
    std::lock_guard lock(g_mu);
    auto &table = g_state[token];
    table.clear();

    const bool is_client = g_role_is_client;
    const auto roots = default_dst_mod_roots(is_client);

    std::unordered_set<std::string> reserved_ids;
    std::unordered_set<std::string> reserved_stems;
    for (const auto &builtin : builtin_plugin_identities()) {
        reserved_ids.insert(builtin.plugin_id);
        if (builtin.dir_stem != nullptr) {
            reserved_stems.insert(builtin.dir_stem);
        }
        reserved_stems.insert(external_pack_stem(builtin.plugin_id));
    }

    std::vector<std::string> names = modnames;
    std::sort(names.begin(), names.end(), [](const std::string &a, const std::string &b) {
        return std::string_view{a} < std::string_view{b};
    });
    names.erase(std::unique(names.begin(), names.end()), names.end());

    for (const auto &name : names) {
        std::string reason;
        const auto root = resolve_dst_mod_root(name, roots, &reason);
        if (root.empty()) {
            report.skipped.push_back(name + ": root:" + reason);
            continue;
        }
        const auto root_text = root_key(root);
        const auto root_id = external_pack_root_identity(root);
        if (!root_id.valid) {
            report.skipped.push_back(name + ": root:root_unverifiable");
            continue;
        }
        std::shared_ptr<const std::string> snapshot;
        const auto info = review_locked(root, &root_id, &snapshot);
        if (!external_plugin_trust_ok(info)) {
            const std::string why = !info.ok
                                         ? ("modinfo:" + info.parse_error)
                                         : (!info.luajit_plugin_pack ? "no_luajit_plugin_pack"
                                                                     : "unsafe_plugin_id");
            report.skipped.push_back(name + ": " + why);
            continue;
        }

        const auto scan = list_pack_modules_at_root(root);
        if (!scan.rejected.empty()) {
            report.skipped.push_back(name + ": module_rejected:" + scan.rejected.front());
            continue;
        }
        if (scan.count == ExternalModuleCount::Ambiguous) {
            report.skipped.push_back(name + ": ambiguous_module");
            continue;
        }

        // A root this process already admitted as native stays native for the
        // process lifetime: removing the module at runtime must not reclassify it
        // as Lua-only (that would bypass the startup profile gate).
        const ExternalStartupAdmission *own_admission = nullptr;
        for (const auto &admission : g_startup) {
            if (admission.modname == name && admission.root == root_text) {
                own_admission = &admission;
                break;
            }
        }

        bool native_admitted = false;
        std::string native_module;
        if (scan.count == ExternalModuleCount::One) {
            const auto module_text = util::path_to_utf8_generic(scan.modules.front());
            if (own_admission == nullptr ||
                !same_native_admission(*own_admission, name, root_text, info.plugin_id,
                                       module_text)) {
                report.skipped.push_back(name + ": native_not_admitted");
                continue;
            }
            native_admitted = true;
            native_module = module_text;
        } else if (scan.count == ExternalModuleCount::None && own_admission != nullptr) {
            if (own_admission->plugin_id != info.plugin_id) {
                report.skipped.push_back(name + ": plugin_id_mismatch");
            } else {
                report.skipped.push_back(name + ": native_module_missing");
            }
            continue;
        } else if (own_admission != nullptr && own_admission->plugin_id != info.plugin_id) {
            report.skipped.push_back(name + ": plugin_id_mismatch");
            continue;
        }

        const bool has_lua_face = has_lua_face_with_identity(root, &root_id);
        if (!has_lua_face && !native_admitted) {
            report.skipped.push_back(name + ": no_entry");
            continue;
        }

        const auto stem = external_pack_stem(info.plugin_id);
        bool conflict = reserved_ids.count(info.plugin_id) != 0 || reserved_stems.count(stem) != 0;
        if (!conflict) {
            // Another mod's startup native keeps its id + stem for the process
            // lifetime; the candidate's own record is not a conflict.
            for (const auto &admission : g_startup) {
                if (admission.modname == name && admission.root == root_text) {
                    continue;
                }
                if (admission.plugin_id == info.plugin_id || admission.stem == stem) {
                    conflict = true;
                    break;
                }
            }
        }
        if (conflict) {
            report.skipped.push_back(name + ": duplicate_stem");
            continue;
        }

        reserved_ids.insert(info.plugin_id);
        reserved_stems.insert(stem);

        StateEntry entry;
        entry.view.modname = name;
        entry.view.root = root_text;
        entry.view.plugin_id = info.plugin_id;
        entry.view.stem = stem;
        entry.view.has_lua_face = has_lua_face;
        entry.view.native_admitted = native_admitted;
        entry.view.native_module = native_module;
        entry.root_id = root_id;
        entry.modinfo = std::move(snapshot);
        table.push_back(std::move(entry));

        ++report.bound_mods;
        if (native_admitted) {
            ++report.plugins_native;
        } else {
            ++report.plugins_lua_only;
        }
    }
    return report;
}

bool external_pack_state_clear(ExternalPackStateToken token) {
    std::lock_guard lock(g_mu);
    return g_state.erase(token) != 0;
}

bool external_pack_state_lookup(ExternalPackStateToken token, std::string_view modname,
                                ExternalPackView *out, std::string *reason) {
    if (reason != nullptr) {
        reason->clear();
    }
    if (out == nullptr) {
        return false;
    }
    std::lock_guard lock(g_mu);
    const auto table = g_state.find(token);
    if (table == g_state.end()) {
        if (reason != nullptr) {
            *reason = "no_state";
        }
        return false;
    }
    for (const auto &entry : table->second) {
        if (entry.view.modname == modname) {
            *out = entry.view;
            return true;
        }
    }
    if (reason != nullptr) {
        *reason = "not_admitted";
    }
    return false;
}

PackFileRead external_pack_state_read(ExternalPackStateToken token, std::string_view modname,
                                      std::string_view relpath) {
    PackFileRead out;
    std::lock_guard lock(g_mu);
    const auto table = g_state.find(token);
    if (table == g_state.end()) {
        out.reason = "no_state";
        return out;
    }
    const StateEntry *entry = nullptr;
    for (const auto &candidate : table->second) {
        if (candidate.view.modname == modname) {
            entry = &candidate;
            break;
        }
    }
    if (entry == nullptr) {
        out.reason = "not_admitted";
        return out;
    }
    if (relpath == "modinfo.lua") {
        // The reviewed bytes are exactly what this state's admission executed; a
        // read never runs the manifest again and never picks up a later change.
        if (entry->modinfo != nullptr) {
            out.status = PackFileStatus::Ok;
            out.bytes = *entry->modinfo;
            return out;
        }
        out.reason = "modinfo_not_reviewed";
        return out;
    }
    return external_pack_read_file(util::path_from_utf8(entry->view.root), relpath,
                                   kExternalModinfoMaxBytes, &entry->root_id);
}

void clear_external_admission_state_for_test() {
    std::lock_guard lock(g_mu);
    g_role_is_client = true;
    g_startup.clear();
    g_review_cache.clear();
    g_state.clear();
}

} // namespace ds::plugin
