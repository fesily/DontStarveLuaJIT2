// Compile-only consumer for the generated DstSDK contract. Each target gives
// this translation unit a different generated include directory (win/imac),
// proving the platform binding file still produces a complete C++ surface.
#include "DstSdk.hpp"
#include "DstBindings.hpp"
#include "DstImports.hpp"

namespace {
const void *push_symbol = dst::address_of(dst::symbols::FrameProfilerPush);
const void *pop_symbol = dst::address_of(dst::symbols::FrameProfilerPop);
constexpr auto &layout_probe = native_sdk::generated::imports;
static_assert(sizeof(dst::HWBuffer) == 24);
static_assert(offsetof(dst::HWBuffer, usageType) == 20);
static_assert(offsetof(dst::Replica3, networkID) == 8);
} // namespace
