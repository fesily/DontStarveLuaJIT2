#include "ConfigSources.hpp"
#include "config/BaseOptionKeys.hpp"
#include "plugins/plugin_core_vm/VmOptionKeys.hpp"

namespace ds::config {

ConfigSource LuajitConfigSource::id() const {
    return ConfigSource::LuajitConfig;
}

ConfigPartial LuajitConfigSource::read(CascadeContext &ctx) const {
    ConfigPartial partial;

    if (!ctx.modmain_path.empty()) {
        partial.values[std::string{keys::kModmainPath}] =
            ds::plugin::ConfigValue::string(ctx.modmain_path);
    }
    if (!ctx.modname.empty()) {
        partial.values[std::string{keys::kModname}] =
            ds::plugin::ConfigValue::string(ctx.modname);
    }
    if (!ctx.modid.empty()) {
        partial.values[std::string{keys::kModid}] =
            ds::plugin::ConfigValue::string(ctx.modid);
    }

    if (ctx.client_disable_jit_when_server) {
        partial.values[std::string{keys::kDisableJITWhenServer}] =
            ds::plugin::ConfigValue::boolean(*ctx.client_disable_jit_when_server);
    }
    return partial;
}


} // namespace ds::config
