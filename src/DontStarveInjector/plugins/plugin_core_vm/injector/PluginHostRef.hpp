#pragma once
#include "core/PluginHost.hpp"

namespace ds::core_vm::detail {

// The one process-wide plan. core.vm gets it from its module init; the pack read
// exports and the state-phase dispatcher resolve it through here, so a test can drive
// them with its own plan without touching the VM.
void set_plugin_host(ds::plugin::PluginHost *host);
ds::plugin::PluginHost *plugin_host();

} // namespace ds::core_vm::detail
