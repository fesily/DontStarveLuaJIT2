#include "ConfigSources.hpp"
#include "SaveParse.hpp"
#include "config/path/ConfigPaths.hpp"

#include <exception>
#include <spdlog/fmt/std.h>
#include <spdlog/spdlog.h>

namespace ds::config {

ModOverridesSource::ModOverridesSource(const ds::plugin::ConfigSchemaRegistry &schema)
    : schema_(schema) {}

ConfigSource ModOverridesSource::id() const {
    return ConfigSource::SaveFile;
}

ConfigPartial ModOverridesSource::read(CascadeContext &ctx) const {
    ConfigPartial partial;
    if (ctx.is_client) {
        return partial;
    }

    auto identity = path::build_mod_identity(ctx.modmain_path);
    if (ctx.aliases.empty()) {
        ctx.aliases = identity.aliases;
    }
    if (ctx.modname.empty()) {
        ctx.modname = identity.modname;
    }
    if (ctx.modid.empty()) {
        ctx.modid = identity.modid;
    }

    const auto game_info = path::GetServerGameInfo();
    spdlog::info(
        "resolved server game storage config: persist_root='{}', config_dir='{}', cluster='{}', shard='{}'",
        game_info.persist_root, game_info.config_dir,
        game_info.cluster_name, game_info.shared_name);
    if (ctx.ownerdir_hint && !ctx.ownerdir_hint->empty()) {
        spdlog::info("using server ownerdir hint '{}'", *ctx.ownerdir_hint);
    }

    std::string reason;
    const auto overrides = path::GetServerModOverridesPath(game_info, ctx.ownerdir_hint, &reason);
    if (overrides.empty()) {
        spdlog::info("no server mod overrides selected: {}", reason);
        return partial;
    }

    try {
        spdlog::info("try load server mod overrides from {}", overrides);
        ds::plugin::ConfigView values;
        if (save_parse::read_modoverrides(overrides, ctx.aliases, schema_, values)) {
            partial.values = std::move(values);
        }
    } catch (const std::exception &e) {
        spdlog::warn("server mod overrides {} skipped: {}", overrides, e.what());
    }
    return partial;
}

} // namespace ds::config
