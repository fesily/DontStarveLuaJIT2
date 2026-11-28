#include "PluginHostRef.hpp"

namespace ds::core_vm::detail {
namespace {
ds::plugin::PluginHost *g_host = nullptr;
} // namespace

void set_plugin_host(ds::plugin::PluginHost *host) {
    g_host = host;
}

ds::plugin::PluginHost *plugin_host() {
    return g_host;
}

} // namespace ds::core_vm::detail
