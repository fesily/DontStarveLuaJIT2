#pragma once

#include <mutex>

namespace ds::plugin {

// Single transaction lock shared by PluginServices and GameInjectorLuaRegistry.
// Readers and writers observe complete publication batches, never a partially
// applied module publication.
std::mutex &plugin_registry_transaction_mutex();

} // namespace ds::plugin
