#pragma once

#include "config/InjectorHostConfig.hpp"

// network.rpc plugin (plugin_network_rpc) — RPC4 / entity channel hooks.
enum class NetworkRpcStart { Started, Failed, FailedPartial };
NetworkRpcStart GameNetWorkHookRpc4();

extern "C" void DS_LUAJIT_SetNextRpcInfo_C(const int *prio, const int *rel, const int *ch);
