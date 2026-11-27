#include "PluginLocalInventory.hpp"
#include "PluginApply.hpp"  // DS_PLUGIN_BUILD_CONFIG / kBuildConfigAny
#include "core/PluginModinfo.hpp"
#include "util/PathText.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <unordered_map>
#include <unordered_set>

namespace ds::plugin {
namespace {

bool iequals_ascii(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool has_plugin_module_extension(const std::filesystem::path &path) {
    const auto ext = ds::util::path_to_utf8(path.extension());
#if defined(_WIN32)
    return iequals_ascii(ext, ".dll");
#elif defined(__APPLE__)
    return ext == ".dylib" || ext == ".so";
#else
    return ext == ".so";
#endif
}

std::string state_for(const std::optional<std::string> &local,
                      const std::optional<std::string> &desired,
                      bool has_local_module) {
    if (!has_local_module) {
        return "missing";
    }
    if (!local.has_value()) {
        // Present on disk but the manifest does not parse: version unknown.
        return "unknown";
    }
    if (desired.has_value() && *desired != *local) {
        return "update_available";
    }
    return "ok";
}

// Spec "Cross-tag pin (v1)": an override pin at a version the current tag does not
// publish cannot be satisfied without a full-history search — surface it instead of
// pretending an update is available.
bool pin_unavailable_for(const PluginPinConfig &cfg, std::string_view plugin_id,
                         const std::optional<std::string> &desired,
                         const std::optional<std::string> &channel) {
    auto it = cfg.pins.find(std::string(plugin_id));
    return it != cfg.pins.end() && it->second.source == "override" && desired.has_value() &&
           channel.has_value() && *desired != *channel;
}

} // namespace

std::vector<LocalPluginEntry> scan_local_inventory(const std::filesystem::path &plugins_dir) {
    std::vector<LocalPluginEntry> out;
    std::error_code ec;
    if (plugins_dir.empty() || !std::filesystem::is_directory(plugins_dir, ec)) {
        return out;
    }

    // Package layout only: plugins/<stem>/<stem>.<ext> plus the package's own
    // modinfo.lua. The manifest is the only identity source — a package without a
    // valid one (or without a native face) cannot be updated, so it is not listed.
    const char *module_exts[] = {".dll", ".so", ".dylib"};
    std::vector<LocalPluginEntry> parsed;
    std::unordered_map<std::string, size_t> per_id;
    std::unordered_set<std::string> conflicted_ids;

    for (std::filesystem::directory_iterator it(plugins_dir, ec), end; it != end;
         it.increment(ec)) {
        if (ec) {
            break;
        }
        std::error_code probe_ec;
        if (!it->is_directory(probe_ec)) {
            continue;
        }
        const std::string stem = ds::util::path_to_utf8(it->path().filename());
        if (!stem.starts_with("plugin_")) {
            continue;
        }
        std::filesystem::path module_path;
        for (const char *ext : module_exts) {
            std::error_code cand_ec;
            const auto candidate = it->path() / (stem + ext);
            if (std::filesystem::is_regular_file(candidate, cand_ec)) {
                module_path = candidate;
                break;
            }
        }
        if (module_path.empty()) {
            continue; // Lua-only or empty directory: nothing to update
        }

        const auto info = ds::plugin::parse_plugin_modinfo(it->path() / "modinfo.lua");
        if (!info.ok || !info.native.has_value() ||
            !ds::plugin::plugin_id_is_safe(info.plugin_id) || info.version.empty()) {
            continue; // unreadable/incomplete manifest: never offered as updatable
        }

        LocalPluginEntry entry;
        entry.id = info.plugin_id;
        entry.version = info.version;
        entry.module = ds::util::path_to_utf8(module_path.filename());
        entry.build_config = info.build_config;
        entry.path = module_path;
        entry.has_module = true;

        const auto [index_it, inserted] = per_id.emplace(entry.id, parsed.size());
        if (!inserted) {
            // Two packages claiming one id: neither can be updated safely.
            conflicted_ids.insert(entry.id);
            (void)index_it;
        }
        parsed.push_back(std::move(entry));
    }

    if (!conflicted_ids.empty()) {
        std::fprintf(stderr,
                     "[plugin_manager] inventory: %zu plugin id(s) declared by more than one "
                     "package; excluded from the updatable list\n",
                     conflicted_ids.size());
    }
    for (auto &entry : parsed) {
        if (conflicted_ids.count(entry.id) != 0) {
            continue;
        }
        out.push_back(std::move(entry));
    }

    std::sort(out.begin(), out.end(),
              [](const LocalPluginEntry &a, const LocalPluginEntry &b) { return a.id < b.id; });
    return out;
}

std::filesystem::path resolve_plugins_dir() {
    // One root or none: re-deriving a module-relative fallback here would let the
    // manager scan/apply into a tree the loader refuses to load (e.g. a broken
    // DS_LUAJIT_PLUGIN_DIR). Callers already handle an empty result.
    const auto dirs = default_plugin_search_dirs();
    return dirs.empty() ? std::filesystem::path{} : dirs.front();
}

std::vector<PluginStatusEntry> build_plugin_status(const PluginPinConfig &cfg,
                                                   const std::vector<LocalPluginEntry> &inventory,
                                                   const ChannelVersionCache &channel_cache) {
    std::unordered_map<std::string, const LocalPluginEntry *> inv_by_id;
    for (const auto &e : inventory) {
        inv_by_id[e.id] = &e;
    }

    std::unordered_set<std::string> ids;
    for (const auto &e : inventory) {
        ids.insert(e.id);
    }
    for (const auto &[id, pin] : cfg.pins) {
        (void)pin;
        ids.insert(id);
    }
    for (const auto &id : cfg.prefer_present) {
        ids.insert(id);
    }

    std::vector<std::string> sorted_ids(ids.begin(), ids.end());
    std::sort(sorted_ids.begin(), sorted_ids.end());

    std::vector<PluginStatusEntry> rows;
    rows.reserve(sorted_ids.size());

    for (const auto &id : sorted_ids) {
        PluginStatusEntry row;
        row.id = id;

        auto inv_it = inv_by_id.find(id);
        const bool has_local = inv_it != inv_by_id.end();
        if (has_local) {
            const LocalPluginEntry *e = inv_it->second;
            row.local_version = e->version;
            row.module = e->module;
            row.build_config = e->build_config;
            // Mixed trees crash at LoadLibrary; surface it instead of just failing later.
            row.build_mismatch =
                e->build_config.has_value() &&
                !ds::plugin_manager::build_config_compatible(*e->build_config,
                                                             DS_PLUGIN_BUILD_CONFIG);
        }

        auto cache_it = channel_cache.find(id);
        if (cache_it != channel_cache.end()) {
            row.channel_version = cache_it->second;
        }

        auto pin_it = cfg.pins.find(id);
        if (pin_it != cfg.pins.end()) {
            row.pin_source = pin_it->second.source;
        }

        row.desired_version = desired_version(cfg, id, row.channel_version);
        row.state = state_for(row.local_version, row.desired_version, has_local);
        if (pin_unavailable_for(cfg, id, row.desired_version, row.channel_version)) {
            row.state = "pin_unavailable"; // spec: switch channel/tag first
        }
        rows.push_back(std::move(row));
    }

    return rows;
}

std::vector<PlanAction> build_plan_actions(const PluginPinConfig &cfg,
                                           const std::vector<LocalPluginEntry> &inventory,
                                           const ChannelVersionCache &channel_cache) {
    std::unordered_map<std::string, const LocalPluginEntry *> inv_by_id;
    for (const auto &e : inventory) {
        inv_by_id[e.id] = &e;
    }

    std::unordered_set<std::string> considered;
    std::vector<PlanAction> actions;

    auto maybe_add_mismatch = [&](const std::string &id, const std::string &reason_if_missing) {
        if (!considered.insert(id).second) {
            return;
        }
        std::optional<std::string> channel;
        auto cache_it = channel_cache.find(id);
        if (cache_it != channel_cache.end()) {
            channel = cache_it->second;
        }
        auto desired = desired_version(cfg, id, channel);
        if (!desired.has_value()) {
            return;
        }

        auto inv_it = inv_by_id.find(id);
        if (inv_it == inv_by_id.end()) {
            PlanAction a;
            a.id = id;
            a.from = std::nullopt;
            a.to = *desired;
            a.reason = reason_if_missing;
            actions.push_back(std::move(a));
            return;
        }

        const std::string &local = inv_it->second->version;
        if (local.empty() || local != *desired) {
            PlanAction a;
            a.id = id;
            a.from = local.empty() ? std::optional<std::string>{} : std::optional<std::string>{local};
            a.to = *desired;
            a.reason = local.empty() ? "missing" : "version_mismatch";
            actions.push_back(std::move(a));
        }
    };

    // Override / desired mismatches first (pins + channel cache).
    for (const auto &[id, pin] : cfg.pins) {
        (void)pin;
        maybe_add_mismatch(id, "missing");
    }

    // Spec "Cross-tag pin (v1)": an override asset must appear on the CURRENT channel
    // tag. Without full-history search such a pin is unsatisfiable here, so mark the
    // action (apply then refuses with "switch channel/tag first" instead of silently
    // installing the channel build).
    for (auto &a : actions) {
        auto pin_it = cfg.pins.find(a.id);
        auto ch_it = channel_cache.find(a.id);
        if (pin_it != cfg.pins.end() && pin_it->second.source == "override" &&
            ch_it != channel_cache.end() && !ch_it->second.empty() &&
            pin_it->second.version != ch_it->second) {
            a.reason = "pin_unavailable";
        }
    }
    for (const auto &[id, ver] : channel_cache) {
        (void)ver;
        maybe_add_mismatch(id, "missing");
    }

    // Soft prefer_present: plan fetch when missing (even without desired/channel).
    for (const auto &id : cfg.prefer_present) {
        if (considered.count(id)) {
            continue;
        }
        if (inv_by_id.count(id)) {
            continue; // present — no soft action
        }
        considered.insert(id);
        PlanAction a;
        a.id = id;
        a.from = std::nullopt;
        std::optional<std::string> channel;
        auto cache_it = channel_cache.find(id);
        if (cache_it != channel_cache.end()) {
            channel = cache_it->second;
        }
        auto desired = desired_version(cfg, id, channel);
        a.to = desired.value_or("");
        a.reason = "prefer_present";
        actions.push_back(std::move(a));
    }

    std::sort(actions.begin(), actions.end(),
              [](const PlanAction &a, const PlanAction &b) { return a.id < b.id; });
    return actions;
}

} // namespace ds::plugin
