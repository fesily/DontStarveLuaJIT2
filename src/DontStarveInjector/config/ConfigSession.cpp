#include "config/InjectorHostConfig.hpp"
#include "config/ConfigSession.hpp"
#include "config/sources/LuajitConfigFile.hpp"
#include "config/CascadeEngine.hpp"
#include "config/path/ConfigPaths.hpp"
#include "config/path/ModFolderAliases.hpp"
#include "config/ConfigSchema.hpp"
#include "core/PluginPath.hpp"
#include "util/PathText.hpp"
#include "util/Unsafedata.hpp"

#include <algorithm>
#include <string>

namespace {

ds::plugin::ConfigSchemaRegistry &cascade_option_schema() {
    // L0 identity keys + the VM trio (see BuildCascadeSchema: the VM keys must
    // survive a core.vm module_init that never ran).
    static ds::plugin::ConfigSchemaRegistry schema = ds::plugin::BuildCascadeSchema();
    return schema;
}

static std::optional<ds::config::ResolvedConfig> g_resolved_config;

static ds::config::CascadeContext build_cascade_context() {
    auto *ictx = InjectorCtx::instance();
    ds::config::CascadeContext ctx;
    ctx.is_client = ictx->DontStarveInjectorIsClient;
    ctx.steam_account_id = ictx->steam_account_id;

    if (!ctx.is_client) {
        const auto ownerdir_value = ds::config::path::read_env_or_cmd_value("ownerdir");
        if (!ownerdir_value.empty()) {
            ctx.ownerdir_hint = ownerdir_value;
        } else if (ictx->steam_account_id != 0) {
            ctx.ownerdir_hint = std::to_string(ictx->steam_account_id);
        }
    }

    const auto client_save = ctx.is_client
        ? ds::config::path::GetClientSaveDirForAccount(ctx.steam_account_id)
        : ds::config::path::GetClientSaveDirForOwner(ctx.ownerdir_hint.value_or(""));
    if (const auto cfg = luajit_config::read_from_file(ds::unsafedata::config_path(client_save))) {
        ctx.client_disable_jit_when_server = cfg->server_disable_luajit;
    }

    const auto module_dir = ds::plugin::injector_module_dir();
    const auto parent = module_dir.parent_path().filename();
    const auto folder = ds::util::path_to_utf8(module_dir.filename());
    const auto &aliases = ds::config::path::kModFolderAliases;
    if (parent == "mods" || parent == "322330" ||
        std::ranges::find(aliases, folder) != aliases.end()) {
        ctx.modmain_path = ds::util::path_to_utf8(module_dir / "modmain.lua");
    }
    auto identity = ds::config::path::build_mod_identity(ctx.modmain_path);
    ctx.modname = std::move(identity.modname);
    ctx.modid = std::move(identity.modid);
    ctx.aliases = std::move(identity.aliases);
    return ctx;
}

static void resolve_session() {
    auto ctx = build_cascade_context();
    g_resolved_config = ds::config::resolve(cascade_option_schema(), ctx);
}

} // namespace

namespace ds::config {

DS_INJECTOR_CXX_API const ResolvedConfig *current() {
    return g_resolved_config ? &*g_resolved_config : nullptr;
}

// Ensure cascade has run at least once (early bootstrap). Prefer refresh after plugins.
DS_INJECTOR_CXX_API const ResolvedConfig *ensure_resolved() {
    if (!g_resolved_config) {
        resolve_session();
    }
    return current();
}

DS_INJECTOR_CXX_API void refresh_cascade_for_plugins(
    const ds::plugin::ConfigSchemaRegistry &schema) {
    // The caller owns the whole schema (preset keys + every installed package's
    // scalar rows), so the cascade resolves against exactly that set: no merge, no
    // late re-add, and the same priority order as ConfigResolve.cpp.
    auto ctx = build_cascade_context();
    g_resolved_config = ds::config::resolve(schema, ctx);
}

} // namespace ds::config
