#include "ShadowEngineBindings.hpp"

#include "core/SignatureResolveApi.hpp"

#include <spdlog/spdlog.h>

#include <mutex>

#ifdef _WIN32
#include <frida-gum.h>
#include <windows.h>

namespace ds::shadow::abi {
namespace {

std::mutex g_lock;
WrapperBindings g_wrapper{};
ReplayBindings g_replay{};
bool g_wrapper_resolved = false;
bool g_replay_resolved = false;

// `hook` marks a gum-replace target: host_resolve_hook rejects patterns that hit
// more than once, which are ambiguous for hooks even when hits_policy tolerates them.
uintptr_t Resolve(const char *name, bool hook = false) {
    ds::sig::ResolveReport report{};
    const bool ok =
        hook ? ds::sig::host_resolve_hook(name, &report) : ds::sig::host_resolve(name, &report);
    if (!ok || report.target_va == 0) {
        return 0;
    }
    return static_cast<uintptr_t>(report.target_va);
}

void ReportMissing(const char *name) {
    spdlog::error("[render.shadow] replay binding miss: {} (replay ABI build {})", name,
                  kModuleDigest);
}

// Resolve one replay entry; a miss is sticky for the process lifetime.
template <typename Fn>
bool Bind(const char *name, Fn &slot, bool hook = false) {
    if (slot != nullptr) {
        return true;
    }
    const uintptr_t va = Resolve(name, hook);
    if (va == 0) {
        ReportMissing(name);
        return false;
    }
    slot = reinterpret_cast<Fn>(va);
    return true;
}

} // namespace

// `Readable` runs on every field of every animation element, and VirtualQuery is a
// kernel transition; a whole pack pass costs milliseconds without this cache. The
// addresses probed are engine-owned heap regions, so a handful of entries covers
// essentially every call and the slow path stays for anything new.
namespace {

struct CommittedRegion {
    const uint8_t *base = nullptr;
    const uint8_t *end = nullptr;
};

constexpr size_t kRegionCacheSize = 16;
thread_local CommittedRegion g_regions[kRegionCacheSize];
thread_local size_t g_region_slot = 0;

bool CachedReadable(const void *p, size_t bytes) {
    const auto *address = static_cast<const uint8_t *>(p);
    const auto *limit = address + bytes;
    for (const auto &region : g_regions) {
        if (region.base != nullptr && address >= region.base && limit <= region.end) {
            return true;
        }
    }
    return false;
}

void RememberRegion(const uint8_t *base, const uint8_t *end) {
    g_regions[g_region_slot] = {base, end};
    g_region_slot = (g_region_slot + 1) % kRegionCacheSize;
}

} // namespace

bool Readable(const void *p, size_t bytes) {
    if (p == nullptr || bytes == 0) {
        return false;
    }
    if (CachedReadable(p, bytes)) {
        return true;
    }
    MEMORY_BASIC_INFORMATION info{};
    const auto address = reinterpret_cast<const uint8_t *>(p);
    const auto *cursor = address;
    size_t remaining = bytes;
    while (remaining != 0) {
        if (::VirtualQuery(cursor, &info, sizeof(info)) == 0) {
            return false;
        }
        if (info.State != MEM_COMMIT || (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
            return false;
        }
        const auto region_end =
            reinterpret_cast<const uint8_t *>(info.BaseAddress) + info.RegionSize;
        if (region_end <= cursor) {
            return false;
        }
        const size_t span = static_cast<size_t>(region_end - cursor);
        if (span >= remaining) {
            RememberRegion(reinterpret_cast<const uint8_t *>(info.BaseAddress), region_end);
            return true;
        }
        remaining -= span;
        cursor = region_end;
    }
    return true;
}

uintptr_t ModuleBase() {
    static const uintptr_t base = [] {
        GumModule *module = gum_process_get_main_module();
        const GumMemoryRange *range = module != nullptr ? gum_module_get_range(module) : nullptr;
        return range != nullptr ? static_cast<uintptr_t>(range->base_address) : 0;
    }();
    return base;
}

const WrapperBindings *ResolveWrapperBindings() {
    std::lock_guard<std::mutex> guard(g_lock);
    if (g_wrapper_resolved) {
        return g_wrapper.generate_vb != nullptr ? &g_wrapper : nullptr;
    }
    g_wrapper_resolved = true;
    if (!Bind("render.shadow.generate_vb", g_wrapper.generate_vb, true)) {
        g_wrapper = WrapperBindings{};
        return nullptr;
    }
    return &g_wrapper;
}

const ReplayBindings *ResolveReplayBindings() {
    std::lock_guard<std::mutex> guard(g_lock);
    if (g_replay_resolved) {
        return g_replay.shadow_dcr != nullptr ? &g_replay : nullptr;
    }
    g_replay_resolved = true;
    bool ok = true;
    ok &= Bind("render.shadow.generate_vb", g_replay.generate_vb, true);
    ok &= Bind("render.shadow.shadow_dcr", g_replay.shadow_dcr, true);
    ok &= Bind("render.shadow.get_anim_frame", g_replay.get_anim_frame);
    ok &= Bind("render.shadow.anim_draw", g_replay.anim_draw);
    ok &= Bind("render.shadow.set_effect", g_replay.set_effect);
    ok &= Bind("render.shadow.set_vertex_description", g_replay.set_vertex_description);
    ok &= Bind("render.shadow.set_vertex_buffer", g_replay.set_vertex_buffer);
    ok &= Bind("render.shadow.set_texture", g_replay.set_texture);
    ok &= Bind("render.shadow.set_blend_mode", g_replay.set_blend_mode);
    ok &= Bind("render.shadow.set_depth_func", g_replay.set_depth_func);
    ok &= Bind("render.shadow.enable_depth_write", g_replay.enable_depth_write);
    ok &= Bind("render.shadow.set_depth_bias", g_replay.set_depth_bias);
    ok &= Bind("render.shadow.enable_color_write", g_replay.enable_color_write);
    ok &= Bind("render.shadow.enable_stencil_write", g_replay.enable_stencil_write);
    ok &= Bind("render.shadow.set_stencil_func", g_replay.set_stencil_func);
    ok &= Bind("render.shadow.set_stencil_op", g_replay.set_stencil_op);
    ok &= Bind("render.shadow.set_stencil_write_mask", g_replay.set_stencil_write_mask);
    ok &= Bind("render.shadow.set_cull_mode", g_replay.set_cull_mode);
    ok &= Bind("render.shadow.load_shader", g_replay.load_shader);
    if (!ok) {
        g_replay = ReplayBindings{};
        return nullptr;
    }
    return &g_replay;
}

} // namespace ds::shadow::abi

#else

namespace ds::shadow::abi {

bool Readable(const void *, size_t) { return false; }
const WrapperBindings *ResolveWrapperBindings() { return nullptr; }
const ReplayBindings *ResolveReplayBindings() { return nullptr; }

} // namespace ds::shadow::abi

#endif
