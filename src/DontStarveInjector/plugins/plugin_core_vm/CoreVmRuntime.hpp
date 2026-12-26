#pragma once
// core.vm runtime state shared by the VM TUs (no binary knowledge here).
#include <atomic>
#include <cstdint>

namespace ds::core_vm {

inline std::atomic<uintptr_t> &lua_module_base_slot() {
    static std::atomic<uintptr_t> slot{0};
    return slot;
}
inline uintptr_t lua_module_base() {
    return lua_module_base_slot().load(std::memory_order_acquire);
}
inline void set_lua_module_base(uintptr_t base) {
    lua_module_base_slot().store(base, std::memory_order_release);
}

// Defined in plugin_core_vm.cpp through the CoreVmSdk provider.
intptr_t read_game_version_from_memory();

} // namespace ds::core_vm
