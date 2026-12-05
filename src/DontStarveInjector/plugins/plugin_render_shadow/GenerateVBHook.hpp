#pragma once

#include <cstdint>

namespace ds::shadow {

// Thin GenerateVB wrapper: every native call is routed through ReplayGenerateVB
// (AnimDrawHook.hpp), which decides whether to replace the casters' ellipses and
// calls the trampoline exactly once.
bool InstallGenerateVBHook();
bool IsHookInstalled() noexcept;
uintptr_t GetGenerateVBAddress() noexcept;

} // namespace ds::shadow
