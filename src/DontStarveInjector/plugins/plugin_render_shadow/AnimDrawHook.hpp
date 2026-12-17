#pragma once

// Frame-scoped native animation replay: the shadow silhouette is drawn by the
// engine's own anim path (AnimDCR/AnimDraw) with the silhouette effect and the
// ground-projected matrix substituted, inside the shadow pass' dynamic list.

#include "SunModel.hpp"

#include <cstdint>

namespace ds::shadow {

// Continuation the GenerateVB wrapper hands to the replay: either the bare
// native call or the Sun-only heading/size wrap.
using GenerateVBContinuation = uint32_t (*)(void *self, void *list, const SunSample &sample);

// Publish the Lua-side switch. The setter writes an atomic; each frame takes a
// snapshot, so a toggle takes effect at the next CacheWorld and never mid-frame.
void SetSilhouetteRequested(bool on) noexcept;
bool IsSilhouetteRequested() noexcept;
// True once every replay binding resolved and the hooks are installed.
bool IsSilhouetteReady() noexcept;

// Install CacheWorld / ShadowDCR / AnimDraw / CanUseSkinned plus the two
// auxiliary sampler setters in one Gum transaction. Requires the GenerateVB
// wrapper (InstallGenerateVBHook) to be installed first: the replay only runs
// from inside it.
bool InstallSilhouetteHooks();

// Called from the GenerateVB wrapper for every native invocation, silhouette on
// or off. Replays the matching animation node, mutes the components whose
// ellipse it replaced, and calls `next` exactly once.
uint32_t ReplayGenerateVB(void *self, void *list, const SunSample &sample,
                          GenerateVBContinuation next);

} // namespace ds::shadow
