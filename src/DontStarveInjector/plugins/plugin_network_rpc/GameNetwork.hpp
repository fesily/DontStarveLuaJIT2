#pragma once

#include "config/InjectorHostConfig.hpp"
#include "core/PluginSdk.h"

// network.rpc plugin (plugin_network_rpc) — RPC4 / entity channel hooks.
enum class NetworkRpcStart { Started, Failed, FailedPartial };
NetworkRpcStart GameNetWorkHookRpc4();

// Register GAME_API symbols into the Host service table (called from module_init).
bool RegisterNetworkRpcHostServices(const ds_plugin_registration_v1 &registration);

extern "C" void DS_LUAJIT_SetNextRpcInfo_C(const int *prio, const int *rel, const int *ch);
