#include "AnimDrawHook.hpp"

#include "GenerateVBHook.hpp"
#include "SilhouetteMath.hpp"
#include "ShadowEngineBindings.hpp"
#include "ShadowLog.hpp"

#include "config/InjectorHostConfig.hpp"
#include "util/frida_gum_interceptor.hpp"

#include <frida-gum.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <chrono>
#include <cstring>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>

namespace ds::shadow {
namespace {

namespace abi = ds::shadow::abi;
namespace L = ds::shadow::abi::layout;

std::atomic<bool> g_requested{false};
std::atomic<bool> g_ready{false};

abi::FnDcr original_shadow_dcr = nullptr;

// --------------------------------------------------------------------------
// Frame scopes
// --------------------------------------------------------------------------

// Set by the GenerateVB wrapper: the engine only calls GenerateVB from inside the
// shadow pass' pass-2 branch, so a GenerateVB call *is* pass 2 — no need to read
// renderer+0x930/+0x938.
thread_local bool g_in_pass2 = false;

// One DynamicShadow component whose ellipse the silhouette replaces.
struct Caster {
    uint8_t *component = nullptr;  // DynamicShadowComponent
    uint8_t *node = nullptr;       // AnimNode, via component+0x18 -> +0x1E0 -> +0xF0
    float wx = 0.f;                // entity ground anchor
    float wz = 0.f;
    bool submitted = false;        // the engine must keep the ellipse unless this is true
};
thread_local std::vector<Caster> g_casters;

// One submission: an sBuild vertex range with its composed world matrix.
struct Run {
    uint32_t vb = 0;
    uint32_t start = 0;
    uint32_t count = 0;
    // Atlas pages of this sBuild. The shipping anim.ps maps TRIPLE_ATLAS page
    // 0/1/2 to sampler 0/1/5, so the same slots are bound here.
    uint32_t tex[3] = {};
    uint8_t tex_pages = 0;
    float matrix[16] = {};
};
thread_local std::vector<Run> g_runs;

struct FrameStats {
    uint32_t candidates = 0;      // components that passed the collection gates
    uint32_t submitted = 0;       // casters whose silhouette actually got draw calls
    uint32_t draws = 0;           // submitted draw calls
    uint32_t parts = 0;           // animation elements packed
    uint32_t skipped = 0;         // elements / casters dropped by a gate
    uint32_t hidden = 0;          // elements dropped as hidden layers
    uint32_t overrides = 0;       // elements re-pointed by symbol overrides
    bool budget_hit = false;
    bool drew = false;
};
thread_local FrameStats g_stats;

// One frame's index build plus every replay it feeds.
constexpr auto kFrameBudget = std::chrono::microseconds(4000);
thread_local uint64_t g_frame_number = 0;

struct SilEffect {
    void *renderer = nullptr;
    void *effect_manager = nullptr;
    uint32_t handle = 0;
    uint32_t vert_desc = 0;
    bool tried = false;
    bool ok = false;
};
thread_local SilEffect g_sil;

// Process-wide view of the packaged shader: a load failure is permanent, so the
// pass can stop packing (and stop muting ellipses) instead of retrying per frame.
enum class EffectState : int { Unknown = 0, Ready = 1, Failed = 2 };
std::atomic<int> g_effect_state{static_cast<int>(EffectState::Unknown)};

bool SilhouetteEffectUnavailable() {
    return g_effect_state.load(std::memory_order_relaxed) == static_cast<int>(EffectState::Failed);
}

// --------------------------------------------------------------------------
// Small helpers
// --------------------------------------------------------------------------

template <typename T>
T Load(const void *base, size_t offset) {
    return *reinterpret_cast<const T *>(static_cast<const uint8_t *>(base) + offset);
}

template <typename T>
void Store(void *base, size_t offset, T value) {
    *reinterpret_cast<T *>(static_cast<uint8_t *>(base) + offset) = value;
}

bool Aligned(const void *p) {
    return p != nullptr && (reinterpret_cast<uintptr_t>(p) % alignof(void *)) == 0;
}

float HalfToFloat(uint16_t h) {
    uint32_t bits = 0;
    if ((h & 0x7c00u) != 0) {
        bits = static_cast<uint32_t>((h & 0x7fffu) + 0x1c000u) * 0x2000u;
    }
    bits |= static_cast<uint32_t>(h & 0x8000u) << 16;
    float f = 0.f;
    std::memcpy(&f, &bits, sizeof(f));
    return f;
}

// 2D affine of one sprite part, stored as six halves.
void ElemAffine(const uint8_t *elem, float m[16]) {
    auto h = [elem](size_t off) {
        uint16_t v = 0;
        std::memcpy(&v, elem + off, sizeof(v));
        return HalfToFloat(v);
    };
    m[0] = h(0x24);
    m[1] = h(0x28);
    m[2] = 0.f;
    m[3] = h(0x2c);
    m[4] = h(0x26);
    m[5] = h(0x2a);
    m[6] = 0.f;
    m[7] = h(0x2e);
    m[8] = 0.f;
    m[9] = 0.f;
    m[10] = 1.f;
    m[11] = 0.f;
    m[12] = 0.f;
    m[13] = 0.f;
    m[14] = 0.f;
    m[15] = 1.f;
}

void MatMul(float out[16], const float a[16], const float b[16]) {
    for (int row = 0; row < 4; ++row) {
        for (int col = 0; col < 4; ++col) {
            float sum = 0.f;
            for (int k = 0; k < 4; ++k) {
                sum += a[row * 4 + k] * b[k * 4 + col];
            }
            out[row * 4 + col] = sum;
        }
    }
}

// sBuild frame record for (symbol, frame index); `+0x08/+0x0C` is the first vertex
// range and `+0x10/+0x14` the second (the second GPU VB).
void *BuildFrame(const uint8_t *build, uint32_t symbol, uint32_t frame_index) {
    if (!abi::Readable(build + L::build::kSymbols, sizeof(void *)) ||
        !abi::Readable(build + L::build::kSymbolCount, sizeof(uint32_t))) {
        return nullptr;
    }
    auto *symbols = Load<uint8_t *>(build, L::build::kSymbols);
    const uint32_t count = Load<uint32_t>(build, L::build::kSymbolCount);
    if (!Aligned(symbols) || count == 0 || count > 0x10000) {
        return nullptr;
    }
    uint32_t lo = 0;
    uint32_t hi = count;
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2;
        auto *entry = symbols + static_cast<size_t>(mid) * L::build::kSymbolStride;
        if (!abi::Readable(entry, L::build::kSymbolStride)) {
            return nullptr;
        }
        if (Load<uint32_t>(entry, 0) < symbol) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo >= count) {
        return nullptr;
    }
    auto *entry = symbols + static_cast<size_t>(lo) * L::build::kSymbolStride;
    if (Load<uint32_t>(entry, 0) != symbol) {
        return nullptr;
    }
    auto *frames = Load<uint8_t *>(entry, 0x10);
    const uint32_t frame_count = Load<uint32_t>(entry, 0x18);
    if (!Aligned(frames) || frame_count == 0 || frame_count > 0x10000) {
        return nullptr;
    }
    for (uint32_t i = 0; i < frame_count; ++i) {
        auto *frame = frames + static_cast<size_t>(i) * L::build::kFrameStride;
        if (!abi::Readable(frame, L::build::kFrameStride)) {
            return nullptr;
        }
        const uint32_t start = Load<uint32_t>(frame, 0);
        const uint32_t n = Load<uint32_t>(frame, 4);
        if (start <= frame_index && frame_index < start + n) {
            return frame;
        }
    }
    return nullptr;
}

// --------------------------------------------------------------------------
// Caster collection
// --------------------------------------------------------------------------

bool IsEligible(uint8_t *component) {
    if (component == nullptr || Load<uint8_t>(component, L::component::kEnabled) == 0) {
        return false;
    }
    auto *entity = Load<uint8_t *>(component, L::component::kEntity);
    return entity == nullptr || Load<uint8_t>(entity, L::entity::kExcludeDynamicShadow) == 0;
}

// AnimNode of the entity owning this component: `+(entity+0x1E0)` is the AnimState
// (guarded by its vtable and its `+0x18` back-pointer) and `AnimState+0xF0` is the
// node. `entity+0x1D0` is the network component, not the AnimState.
uint8_t *AnimNodeOfEntity(uint8_t *entity) {
    const uintptr_t base = abi::ModuleBase();
    if (base == 0 || !abi::Readable(entity, L::entity::kAnimStateFast + sizeof(void *))) {
        return nullptr;
    }
    auto *state = Load<uint8_t *>(entity, L::entity::kAnimStateFast);
    if (!Aligned(state) || !abi::Readable(state, L::anim_state::kAnimNode + sizeof(void *))) {
        return nullptr;
    }
    if (Load<uintptr_t>(state, 0) != base + L::anim_state::kPrimaryVtableRva ||
        Load<void *>(state, L::anim_state::kOwner) != entity) {
        return nullptr;
    }
    auto *node = Load<uint8_t *>(state, L::anim_state::kAnimNode);
    if (!Aligned(node) || !abi::Readable(node, L::anim_node::kOrientation + sizeof(int32_t))) {
        return nullptr;
    }
    const auto vt = Load<uintptr_t>(node, 0);
    if (vt != base + L::anim_alias::kNodeVtableMainRva &&
        vt != base + L::anim_alias::kNodeVtableDerivedRva) {
        return nullptr;
    }
    return node;
}

// A node casts only when it has both an animation and a build and is a plain
// billboard; everything else keeps the (sun-scaled) native ellipse.
bool CasterReplayable(const uint8_t *node) {
    if (!abi::Readable(node, L::anim_node::kSBuild + sizeof(void *))) {
        return false;
    }
    const auto *sanim = Load<uint8_t *>(node, L::anim_node::kSAnim);
    const auto *sbuild = Load<uint8_t *>(node, L::anim_node::kSBuild);
    if (!Aligned(sanim) || !Aligned(sbuild)) {
        return false;
    }
    if (!abi::Readable(sanim, 0x10) || !abi::Readable(sbuild, L::build::kSymbolCount + 4)) {
        return false;
    }
    if (Load<int32_t>(node, L::anim_node::kOrientation) != 0) {
        return false;
    }
    const uint32_t vb = Load<uint32_t>(sbuild, L::build::kGpuVb0);
    return vb != 0 && vb != abi::value::kInvalidHandle;
}

struct MutedSlot {
    uint8_t *flag = nullptr;
    uint8_t previous = 0;
};
thread_local std::vector<MutedSlot> g_muted;

// Mutes exactly the components whose ellipse this frame replaced.
struct MuteGuard {
    explicit MuteGuard() { g_muted.clear(); }
    MuteGuard(const MuteGuard &) = delete;
    MuteGuard &operator=(const MuteGuard &) = delete;
    ~MuteGuard() {
        for (const auto &slot : g_muted) {
            *slot.flag = slot.previous;
        }
        g_muted.clear();
    }
    void Mute(uint8_t *component) {
        uint8_t *flag = component + L::component::kEnabled;
        if (*flag == 0) {
            return;
        }
        g_muted.push_back({flag, *flag});
        *flag = 0;
    }
};

// The collector list GenerateVB walks: a std::vector<CDynamicShadow*> (begin +0x08,
// end +0x10). Each entry is a DynamicShadowComponent: `+0x28` is its enabled byte,
// `+0x18` the owning cEntity, `+0x20/0x24` the ellipse footprint. The engine skips
// entries whose enabled byte is 0 and entities whose sleep byte is set; this walk
// applies the same two gates so the silhouette only replaces what the engine would
// have drawn.
//
// The sprite is reached through the entity's AnimState fast slot (`+0x1E0`, the
// canonical one written by the entity registration path) and its `+0xF0` AnimNode.
void CollectCasters(void *list) {
    g_casters.clear();
    g_stats = FrameStats{};
    if (!Aligned(list) || !abi::Readable(list, 0x18)) {
        return;
    }
    auto *begin = Load<uint8_t *>(list, 0x08);
    auto *end = Load<uint8_t *>(list, 0x10);
    if (!Aligned(begin) || !Aligned(end) || end < begin) {
        return;
    }
    const size_t count = static_cast<size_t>(end - begin) / sizeof(void *);
    if (count == 0 || count > 0x800 || !abi::Readable(begin, count * sizeof(void *))) {
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        auto *component = Load<uint8_t *>(begin, i * sizeof(void *));
        if (!Aligned(component) ||
            !abi::Readable(component, L::component::kEnabled + 1)) {
            continue;
        }
        if (Load<uint8_t>(component, L::component::kEnabled) == 0) {
            continue;
        }
        auto *entity = Load<uint8_t *>(component, L::component::kEntity);
        if (!Aligned(entity) || !abi::Readable(entity, L::entity::kPosition + 3 * sizeof(float))) {
            ++g_stats.skipped;
            continue;
        }
        if (Load<uint8_t>(entity, L::entity::kExcludeDynamicShadow) != 0) {
            continue;
        }
        auto *state = Load<uint8_t *>(entity, L::entity::kAnimStateFast);
        if (!Aligned(state) || !abi::Readable(state, L::anim_state::kAnimNode + sizeof(void *))) {
            ++g_stats.skipped;
            continue;
        }
        auto *node = Load<uint8_t *>(state, L::anim_state::kAnimNode);
        if (!Aligned(node) || !CasterReplayable(node)) {
            ++g_stats.skipped;
            continue;
        }
        Caster caster{};
        caster.component = component;
        caster.node = node;
        caster.wx = Load<float>(entity, L::entity::kPosition);
        caster.wz = Load<float>(entity, L::entity::kPosition + 8);
        g_casters.push_back(caster);
    }
    g_stats.candidates = static_cast<uint32_t>(g_casters.size());
}

// --------------------------------------------------------------------------
// Per-part world matrix: sprite (x, y) -> ground, sheared along the sun.
//
// The sprite's local +y is screen-down; `sy = -scale.y` turns it into height. The
// horizontal sprite axis stays perpendicular to the sun direction, so rotating the
// camera cannot twist the shadow.
// --------------------------------------------------------------------------

// The part's world matrix, then the ground projection. The element affine is in
// atlas pixels; the anim node's own scale (already pre-divided by the atlas unit)
// and the entity ground anchor place it in the world. Sprite +y is screen-down,
// hence the negative Y scale.
//
// The projection itself lives in SilhouetteMath so it stays testable without the
// engine: `shear` is the amount a point one unit above the ground slides along each
// world axis, and the shadow falls *away* from the sun, hence the negated
// components.
constexpr float kGroundBias = 0.02f;

void ComposePartW(const float affine[16], const uint8_t *node, float yaw, float length_scale,
                  float alpha, float wx, float wz, float out[16]) {
    float sx = Load<float>(node, L::anim_node::kScale);
    float sy = -Load<float>(node, L::anim_node::kScale + 4);
    const int facing = Load<int32_t>(node, L::anim_node::kFacing);
    if (facing == 2 || facing == 5 || facing == 7) {
        sx = -sx;
    }
    float anchor[16]{};
    anchor[0] = sx;
    anchor[5] = sy;
    anchor[10] = 1.f;
    anchor[3] = wx;
    anchor[11] = wz;
    anchor[15] = 1.f;
    float elem[16];
    MatMul(elem, anchor, affine);

    ComposeShadowW(elem, -length_scale * std::cos(yaw), -length_scale * std::sin(yaw), alpha, out);
    // The silhouette shader discards fragments sitting exactly on y = 0, so the
    // flattened row keeps a hair of height.
    out[7] += kGroundBias;
}

// --------------------------------------------------------------------------
// Silhouette effect
// --------------------------------------------------------------------------

// Absolute path of the packaged shader; the engine's shader API takes a narrow
// path under the process ANSI code page, so a lossy round trip counts as missing.
bool ShaderPath(std::string &out) {
    HMODULE self = nullptr;
    if (::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                 GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             reinterpret_cast<LPCWSTR>(&ShaderPath), &self) == 0 ||
        self == nullptr) {
        return false;
    }
    wchar_t buffer[MAX_PATH * 2]{};
    const DWORD length = ::GetModuleFileNameW(self, buffer, static_cast<DWORD>(std::size(buffer)));
    if (length == 0 || length >= std::size(buffer)) {
        return false;
    }
    std::wstring path(buffer, length);
    const auto slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return false;
    }
    path.resize(slash);
    path += L"\\shaders\\sil.ksh";
    const DWORD attributes = ::GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return false;
    }
    const int needed =
        ::WideCharToMultiByte(CP_ACP, 0, path.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) {
        return false;
    }
    std::string narrow(static_cast<size_t>(needed - 1), '\0');
    if (::WideCharToMultiByte(CP_ACP, 0, path.c_str(), -1, narrow.data(), needed, nullptr,
                              nullptr) == 0) {
        return false;
    }
    out = std::move(narrow);
    return true;
}

// AnimManager's vertex description for animated sprites. The node reaches the game
// the engine itself uses (`*(node+0x78)` = cGame, `cGame+0x70` = AnimManager,
// `+0x130` = the POS2D_UV vertex description).
uint32_t AnimVertexDescription(const uint8_t *node) {
    if (node == nullptr || !abi::Readable(node, 0x80)) {
        return 0;
    }
    auto *game = Load<uint8_t *>(node, 0x78);
    if (!Aligned(game) || !abi::Readable(game, L::game::kAnimManager + sizeof(void *))) {
        return 0;
    }
    auto *manager = Load<uint8_t *>(game, L::game::kAnimManager);
    if (!Aligned(manager) || !abi::Readable(manager, 0x134)) {
        return 0;
    }
    const uint32_t vd = Load<uint32_t>(manager, 0x130);
    return (vd == abi::value::kInvalidHandle) ? 0 : vd;
}

uint32_t SilhouetteEffect(void *renderer) {
    const abi::ReplayBindings *bindings = abi::ResolveReplayBindings();
    if (bindings == nullptr || renderer == nullptr) {
        return abi::value::kInvalidHandle;
    }
    if (!abi::Readable(renderer, L::renderer::kEffectRegistry + sizeof(void *))) {
        return abi::value::kInvalidHandle;
    }
    void *effect_manager = Load<void *>(renderer, L::renderer::kEffectRegistry);
    if (!abi::Readable(effect_manager, 0x60)) {
        return abi::value::kInvalidHandle;
    }
    if (g_sil.tried && g_sil.renderer == renderer && g_sil.effect_manager == effect_manager) {
        return g_sil.ok ? g_sil.handle : abi::value::kInvalidHandle;
    }
    g_sil = SilEffect{};
    g_sil.renderer = renderer;
    g_sil.effect_manager = effect_manager;
    g_sil.tried = true;

    std::string path;
    if (!ShaderPath(path)) {
        spdlog::error("[render.shadow] sil.ksh not found next to the plugin module");
        return abi::value::kInvalidHandle;
    }
    const uint32_t previous = Load<uint32_t>(renderer, L::renderer::kDesiredEffect);
    const uint32_t handle = bindings->load_shader(effect_manager, path.c_str(), true, false, 0);
    if (previous != 0 && previous != abi::value::kInvalidHandle) {
        bindings->set_effect(renderer, previous);
    }
    if (handle == 0 || handle == abi::value::kInvalidHandle) {
        spdlog::error("[render.shadow] sil.ksh load failed: {}", path);
        g_effect_state.store(static_cast<int>(EffectState::Failed), std::memory_order_relaxed);
        return abi::value::kInvalidHandle;
    }
    g_sil.handle = handle;
    g_sil.ok = true;
    g_effect_state.store(static_cast<int>(EffectState::Ready), std::memory_order_relaxed);
    spdlog::info("[render.shadow] silhouette effect {:#x} from {}", handle, path);
    return handle;
}

// --------------------------------------------------------------------------
// Render state
// --------------------------------------------------------------------------

constexpr uint32_t kSavedTextureSlots[] = {0, 1, 2, 4, 5};

struct RenderState {
    int32_t blend = 0;
    int32_t depth_func = 0;
    uint8_t depth_write = 0;
    uint8_t color_write = 0;
    int32_t cull = 0;
    uint8_t stencil_write = 0;
    uint32_t stencil_write_mask = 0;
    int32_t stencil_func = 0;
    uint32_t stencil_ref = 0;
    uint32_t stencil_compare = 0;
    int32_t stencil_op_fail = 0;
    int32_t stencil_op_depth_fail = 0;
    int32_t stencil_op_depth_pass = 0;
    uint32_t vertex_buffer = 0;
    uint32_t vertex_description = 0;
    uint32_t effect = 0;
    uint32_t textures[std::size(kSavedTextureSlots)] = {};
};

void SaveRenderState(void *renderer, RenderState &state) {
    auto *r = static_cast<uint8_t *>(renderer);
    state.blend = Load<int32_t>(r, L::renderer::kBlendMode);
    state.depth_func = Load<int32_t>(r, L::renderer::kDepthFunc);
    state.depth_write = Load<uint8_t>(r, L::renderer::kDepthWrite);
    state.color_write = Load<uint8_t>(r, L::renderer::kColorWrite);
    state.cull = Load<int32_t>(r, L::renderer::kCullMode);
    state.stencil_write = Load<uint8_t>(r, L::renderer::kStencilWriteEnable);
    state.stencil_write_mask = Load<uint32_t>(r, L::renderer::kStencilWriteMask);
    state.stencil_func = Load<int32_t>(r, L::renderer::kStencilFunc);
    state.stencil_ref = Load<uint32_t>(r, L::renderer::kStencilRef);
    state.stencil_compare = Load<uint32_t>(r, L::renderer::kStencilCompareMask);
    state.stencil_op_fail = Load<int32_t>(r, L::renderer::kStencilOpFail);
    state.stencil_op_depth_fail = Load<int32_t>(r, L::renderer::kStencilOpDepthFail);
    state.stencil_op_depth_pass = Load<int32_t>(r, L::renderer::kStencilOpDepthPass);
    state.vertex_buffer = Load<uint32_t>(r, L::renderer::kDesiredVertexBuffer);
    state.vertex_description = Load<uint32_t>(r, L::renderer::kDesiredVertexDesc);
    state.effect = Load<uint32_t>(r, L::renderer::kDesiredEffect);
    for (size_t i = 0; i < std::size(kSavedTextureSlots); ++i) {
        state.textures[i] = Load<uint32_t>(
            r, L::renderer::kTextureSlotBase + sizeof(uint32_t) * kSavedTextureSlots[i]);
    }
}

// The three depth setters store nothing while `+0x13C` is set or when the value
// already differs, so the field is written directly when the call did not land.
template <typename Setter, typename T>
void ApplyDepthField(void *renderer, Setter setter, size_t offset, T value) {
    setter(renderer, value);
    if (Load<T>(renderer, offset) != value) {
        Store<T>(renderer, offset, value);
    }
}

void RestoreRenderState(void *renderer, const RenderState &state, const abi::ReplayBindings &b) {
    for (size_t i = 0; i < std::size(kSavedTextureSlots); ++i) {
        if (state.textures[i] == abi::value::kInvalidHandle) {
            continue;
        }
        b.set_texture(renderer, kSavedTextureSlots[i], state.textures[i]);
    }
    b.set_vertex_description(renderer, state.vertex_description);
    b.set_vertex_buffer(renderer, state.vertex_buffer);
    b.set_effect(renderer, state.effect);
    b.set_blend_mode(renderer, state.blend);
    ApplyDepthField(renderer, b.set_depth_func, L::renderer::kDepthFunc, state.depth_func);
    ApplyDepthField(renderer, b.enable_depth_write, L::renderer::kDepthWrite, state.depth_write);
    ApplyDepthField(renderer, b.set_depth_bias, L::renderer::kDepthBias, 0.f);
    b.enable_color_write(renderer, state.color_write != 0);
    b.set_cull_mode(renderer, state.cull);
    b.enable_stencil_write(renderer, state.stencil_write != 0);
    b.set_stencil_write_mask(renderer, state.stencil_write_mask);
    b.set_stencil_func(renderer, state.stencil_func, state.stencil_ref, state.stencil_compare);
    b.set_stencil_op(renderer, state.stencil_op_fail, state.stencil_op_depth_fail,
                     state.stencil_op_depth_pass);
}

// --------------------------------------------------------------------------
// Submission
// --------------------------------------------------------------------------

// Build the per-part submissions for one caster.
// --------------------------------------------------------------------------
// Symbol overrides and hidden layers
//
// An AnimNode carries the anim's own symbol table plus two side structures: a
// hidden-layer set (a 16-byte-sorted vector of layer hashes) and a symbol-override
// map (MSVC std::map<uint32_t, SymbolOverride>) that swaps a symbol to another
// build (a hat or a held item) or hides it outright. A silhouette must follow both
// or it would show parts the sprite does not.
//
// The map is empty on a plain character, so the empty check is the fast path; the
// walk is guarded and reports the first non-empty map it meets so the field
// offsets can be re-derived from a real fixture (a hat) without guessing again.
// --------------------------------------------------------------------------

struct SymbolOverride {
    const uint8_t *build = nullptr;
    uint32_t symbol = 0;
    bool skip = false;
};

// Observed on r763928: the map's _Myhead sits at node+0x160 (node+0x158 reads 0)
// and _Mysize at +0x168.
constexpr size_t kOverrideMap = 0x160;
constexpr size_t kHiddenLayers = 0x138;

bool HiddenLayer(const uint8_t *node, uint32_t layer_hash) {
    if (!abi::Readable(node, kHiddenLayers + 2 * sizeof(void *))) {
        return false;
    }
    auto *begin = Load<const uint32_t *>(node, kHiddenLayers);
    auto *end = Load<const uint32_t *>(node, kHiddenLayers + sizeof(void *));
    if (!Aligned(begin) || !Aligned(end) || end <= begin) {
        return false;
    }
    const size_t bytes = static_cast<size_t>(reinterpret_cast<const uint8_t *>(end) -
                                             reinterpret_cast<const uint8_t *>(begin));
    if ((bytes & 0xF) != 0 || bytes > 0x4000 || !abi::Readable(begin, bytes)) {
        return false;
    }
    const uint32_t *lo = begin;
    const uint32_t *hi = end;
    while (lo < hi) {
        const uint32_t *mid = lo + ((hi - lo) / 4) * 4;
        if (*mid < layer_hash) {
            lo = mid + 4;
        } else {
            hi = mid;
        }
    }
    return lo != end && *lo == layer_hash;
}

bool LookupSymbolOverride(const uint8_t *node, uint32_t key, SymbolOverride &out) {
    if (!abi::Readable(node, kOverrideMap + 0x10)) {
        return false;
    }
    const uint64_t size = Load<uint64_t>(node, kOverrideMap + 0x08);
    if (size == 0) {
        return false;
    }
    auto *head = Load<uint8_t *>(node, kOverrideMap);
    if (!Aligned(head) || size > 0x1000 || !abi::Readable(head, 0x20)) {
        return false;
    }
    static std::atomic<uint32_t> reports{0};
    if (reports.fetch_add(1, std::memory_order_relaxed) < 4) {
        SHADOW_TRACE("[render.shadow] symbol override map size={} head={:#x} key={:08x}",
                     static_cast<unsigned long long>(size), reinterpret_cast<uintptr_t>(head), key);
    }
    auto *node_it = Load<uint8_t *>(head, 0x08);  // head->_Left is the root
    auto *candidate = head;
    int guard = 0;
    while (node_it != nullptr && node_it != head && guard++ < 4096) {
        if (!Aligned(node_it) || !abi::Readable(node_it, 0x28)) {
            return false;
        }
        const uint32_t node_key = Load<uint32_t>(node_it, 0x20);
        if (node_key < key) {
            node_it = Load<uint8_t *>(node_it, 0x10);  // _Right
        } else {
            candidate = node_it;
            node_it = Load<uint8_t *>(node_it, 0x00);  // _Left
        }
    }
    if (candidate == head) {
        return false;
    }
    if (Load<uint32_t>(candidate, 0x20) != key) {
        return false;
    }
    auto *value = candidate + 0x28;
    if (!abi::Readable(value, 0x68)) {
        return false;
    }
    const uint8_t flags = Load<uint8_t>(value, 0x00);
    out.skip = (flags & 0x10) != 0;
    out.build = Load<const uint8_t *>(value, 0x58);
    out.symbol = Load<uint32_t>(value, 0x64);
    if (!Aligned(out.build)) {
        out.build = nullptr;
    }
    return true;
}

bool PackCaster(const Caster &caster, const SunSample &sample, uint32_t &runs_out) {
    const uint8_t *node = caster.node;
    auto *sanim = Load<uint8_t *>(node, L::anim_node::kSAnim);
    auto *sbuild = Load<uint8_t *>(node, L::anim_node::kSBuild);
    const uint32_t play = Load<uint32_t>(node, L::anim_node::kPlayMode);
    const float time = Load<float>(node, L::anim_node::kAnimTime);
    const abi::ReplayBindings *bindings = abi::ResolveReplayBindings();
    auto *frame = reinterpret_cast<uint8_t *>(bindings->get_anim_frame(sanim, play, time));
    runs_out = 0;
    if (frame == nullptr || !abi::Readable(frame, L::anim_frame::kElemCount + 4)) {
        ++g_stats.skipped;
        return false;
    }
    auto *elems = Load<uint8_t *>(frame, L::anim_frame::kElems);
    const uint32_t count = Load<uint32_t>(frame, L::anim_frame::kElemCount);
    if (!Aligned(elems) || count == 0 || count > 0x4000) {
        ++g_stats.skipped;
        return false;
    }
    const size_t g_runs_base = g_runs.size();
    const uint32_t vb0 = Load<uint32_t>(sbuild, L::build::kGpuVb0);
    const uint32_t vb1 = Load<uint32_t>(sbuild, L::build::kGpuVb1);
    auto *tex_begin = Load<uint32_t *>(sbuild, L::build::kTextureBegin);
    auto *tex_end = Load<uint32_t *>(sbuild, L::build::kTextureEnd);
    uint32_t pages[3]{};
    uint8_t page_count = 0;
    if (Aligned(tex_begin) && Aligned(tex_end) && tex_end > tex_begin) {
        const size_t avail = static_cast<size_t>(tex_end - tex_begin);
        page_count = static_cast<uint8_t>(avail > 3 ? 3 : avail);
        if (abi::Readable(tex_begin, page_count * sizeof(uint32_t))) {
            for (uint8_t k = 0; k < page_count; ++k) {
                pages[k] = tex_begin[k];
            }
        } else {
            page_count = 0;
        }
    }
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *elem = elems + static_cast<size_t>(i) * L::anim_frame::kElemStride;
        if (!abi::Readable(elem, L::anim_frame::kElemStride + 0x10)) {
            break;
        }
        auto *bytes = const_cast<uint8_t *>(elem);
        auto *part_frame = static_cast<uint8_t *>(
            BuildFrame(sbuild, Load<uint32_t>(bytes, L::anim_frame::kElemSymbol),
                       Load<uint32_t>(bytes, L::anim_frame::kElemFrameIndex)));
        if (part_frame == nullptr) {
            ++g_stats.skipped;
            continue;
        }
        float affine[16];
        ElemAffine(bytes, affine);
        const uint32_t start0 = Load<uint32_t>(part_frame, L::build::kFrameStart0);
        const uint32_t count0 = Load<uint32_t>(part_frame, L::build::kFrameCount0);
        float world0[16];
        if (vb0 != 0 && vb0 != abi::value::kInvalidHandle && count0 >= 3) {
            ComposePartW(affine, node, sample.yaw_rad, sample.length_scale, sample.alpha,
                         caster.wx, caster.wz, world0);
            Run run{};
            run.vb = vb0;
            run.start = start0;
            run.count = count0;
            run.tex_pages = page_count;
            std::memcpy(run.tex, pages, sizeof(pages));
            std::memcpy(run.matrix, world0, sizeof(world0));
            g_runs.push_back(run);
        }
        const uint32_t start1 = Load<uint32_t>(part_frame, L::build::kFrameStart1);
        const uint32_t count1 = Load<uint32_t>(part_frame, L::build::kFrameCount1);
        float world1[16];
        if (vb1 != 0 && vb1 != abi::value::kInvalidHandle && count1 >= 3) {
            ComposePartW(affine, node, sample.yaw_rad, sample.length_scale, sample.alpha,
                         caster.wx, caster.wz, world1);
            Run run{};
            run.vb = vb1;
            run.start = start1;
            run.count = count1;
            run.tex_pages = page_count;
            std::memcpy(run.tex, pages, sizeof(pages));
            std::memcpy(run.matrix, world1, sizeof(world1));
            g_runs.push_back(run);
        }
        ++g_stats.parts;
    }
    runs_out = static_cast<uint32_t>(g_runs.size()) - g_runs_base;
    return runs_out != 0;
}

void DrawSilhouettes(void *renderer, const SunSample &sample) {
    const abi::ReplayBindings *bindings = abi::ResolveReplayBindings();
    if (bindings == nullptr || renderer == nullptr || g_casters.empty() ||
        !sample.visible || !(sample.alpha >= 1e-3f)) {
        return;
    }
    if (SilhouetteEffect(renderer) == abi::value::kInvalidHandle) {
        return;
    }
    if (g_sil.vert_desc == 0 && !g_casters.empty()) {
        g_sil.vert_desc = AnimVertexDescription(g_casters.front().node);
    }
    if (g_sil.vert_desc == 0) {
        return;
    }
    if (g_runs.empty()) {
        return;
    }

    RenderState state{};
    SaveRenderState(renderer, state);
    bindings->set_vertex_description(renderer, g_sil.vert_desc);
    bindings->set_effect(renderer, g_sil.handle);
    bindings->set_blend_mode(renderer, abi::value::kBlendPremultiplied);
    ApplyDepthField(renderer, bindings->set_depth_func, L::renderer::kDepthFunc,
                    abi::value::kDepthDisabled);
    ApplyDepthField(renderer, bindings->enable_depth_write, L::renderer::kDepthWrite,
                    static_cast<uint8_t>(0));
    ApplyDepthField(renderer, bindings->set_depth_bias, L::renderer::kDepthBias, 0.f);
    bindings->enable_color_write(renderer, true);
    bindings->set_cull_mode(renderer, abi::value::kCullNone);
    bindings->enable_stencil_write(renderer, true);
    bindings->set_stencil_write_mask(renderer, abi::value::kStencilMaskAll);
    // EQUAL 0 + INCR: the first fragment of a pixel blends, every later one is
    // rejected, so overlapping parts darken once instead of once per part.
    bindings->set_stencil_func(renderer, abi::value::kStencilEqual,
                              abi::value::kStencilRefSilhouette, abi::value::kStencilMaskAll);
    bindings->set_stencil_op(renderer, abi::value::kOpKeep, abi::value::kOpKeep,
                             abi::value::kOpIncr);

    static constexpr uint32_t kAtlasSlots[3] = {0, 1, 5};
    for (const auto &run : g_runs) {
        for (uint8_t page = 0; page < run.tex_pages; ++page) {
            if (run.tex[page] != 0) {
                bindings->set_texture(renderer, kAtlasSlots[page], run.tex[page]);
            }
        }
        bindings->set_vertex_buffer(renderer, run.vb);
        bindings->set_effect(renderer, g_sil.handle);
        bindings->anim_draw(renderer, run.matrix, static_cast<int>(run.start),
                            static_cast<int>(run.count), abi::value::kPrimTriangles);
    }
    g_stats.drew = true;

    // Leave the pass with the stencil state the engine expects for its own
    // translucent work, then put back everything this pass borrowed.
    bindings->set_stencil_op(renderer, abi::value::kOpKeep, abi::value::kOpKeep, abi::value::kOpKeep);
    bindings->set_stencil_func(renderer, abi::value::kStencilDisabled, 0, 0xFFFFFFFFu);
    bindings->enable_stencil_write(renderer, false);
    RestoreRenderState(renderer, state, *bindings);
}

// One line per pass at the ShadowDCR epilogue: the only place where "submitted"
// means the draws really happened. The first two passes and every 240th after that
// keep the log readable while still reporting an idle frame.
void LogFrameStats(uint32_t passes) {
    if (passes > 2 && (passes % 240u) != 0) {
        return;
    }
    SHADOW_TRACE("[render.shadow] replay candidates={} submitted={} draws={} "
                 "ellipse_fallback={} parts={} skipped={} hidden={} overrides={} budget_hit={}",
                 g_stats.candidates, g_stats.submitted, g_stats.draws,
                 g_stats.candidates - g_stats.submitted, g_stats.parts, g_stats.skipped,
                 g_stats.hidden, g_stats.overrides, g_stats.budget_hit ? 1 : 0);
}

// --------------------------------------------------------------------------
// Hooks
// --------------------------------------------------------------------------

void __fastcall hooked_ShadowDCR(void *tdc_shadow, void *renderer) {
    if (original_shadow_dcr != nullptr) {
        original_shadow_dcr(tdc_shadow, renderer);
    }
    // GenerateVB ran inside this call (pass 2), so the casters are collected and
    // the pass' render target is current.
    if (g_in_pass2) {
        g_in_pass2 = false;
        if (renderer != nullptr && !g_casters.empty()) {
            DrawSilhouettes(renderer, LoadPublished());
        }
    }
    static thread_local uint32_t passes = 0;
    LogFrameStats(++passes);
}

} // namespace

// --------------------------------------------------------------------------
// Public entry points
// --------------------------------------------------------------------------

uint32_t ReplayGenerateVB(void *self, void *list, const SunSample &sample,
                          GenerateVBContinuation next) {
    const abi::ReplayBindings *bindings = abi::ResolveReplayBindings();
    if (bindings == nullptr || !g_requested.load(std::memory_order_acquire) || self == nullptr ||
        list == nullptr) {
        return next(self, list, sample);
    }
    if (!sample.visible || !(sample.alpha >= 1e-3f)) {
        return next(self, list, sample);
    }
    ++g_frame_number;
    CollectCasters(list);
    if (g_casters.empty()) {
        return next(self, list, sample);
    }
    if (SilhouetteEffectUnavailable()) {
        // Without the effect nothing can be submitted, so every candidate keeps the
        // engine's ellipse and the pass is left untouched.
        g_runs.clear();
        g_stats.submitted = 0;
        return next(self, list, sample);
    }
    // Pack before the engine draws: a component may only be muted in the same call
    // that will replace its ellipse, and the replacement runs in the ShadowDCR
    // epilogue right after `next` returns.
    g_runs.clear();
    const auto deadline = std::chrono::steady_clock::now() + kFrameBudget;
    for (auto &caster : g_casters) {
        if (std::chrono::steady_clock::now() >= deadline) {
            g_stats.budget_hit = true;
            break;
        }
        uint32_t runs = 0;
        caster.submitted = PackCaster(caster, sample, runs);
    }
    g_stats.draws = static_cast<uint32_t>(g_runs.size());
    if (g_runs.empty()) {
        return next(self, list, sample);
    }
    g_in_pass2 = true;
    MuteGuard mute;
    for (const auto &caster : g_casters) {
        if (caster.submitted) {
            mute.Mute(caster.component);
            ++g_stats.submitted;
        }
    }
    return next(self, list, sample);
}

void SetSilhouetteRequested(bool on) noexcept {
    g_requested.store(on, std::memory_order_release);
    if (!on) {
        g_casters.clear();
        g_runs.clear();
    }
}

bool IsSilhouetteRequested() noexcept {
    return g_requested.load(std::memory_order_acquire);
}

bool IsSilhouetteReady() noexcept {
    return g_ready.load(std::memory_order_acquire);
}

bool InstallSilhouetteHooks() {
    if (g_ready.load(std::memory_order_acquire)) {
        return true;
    }
    if (!IsHookInstalled()) {
        spdlog::error("[render.shadow] silhouette needs the GenerateVB wrapper");
        return false;
    }
    auto *ctx = InjectorCtx::instance();
    if (ctx == nullptr || !ctx->DontStarveInjectorIsClient) {
        return false;
    }
    const auto *main_path = gum_module_get_path(gum_process_get_main_module());
    if (main_path == nullptr || std::strstr(main_path, "dedicated") != nullptr ||
        std::strstr(main_path, "nullrenderer") != nullptr) {
        return false;
    }
    const abi::ReplayBindings *bindings = abi::ResolveReplayBindings();
    if (bindings == nullptr) {
        spdlog::error("[render.shadow] silhouette disabled: replay ABI did not resolve");
        return false;
    }
    auto *interceptor = ctx->GetGumInterceptor();
    if (interceptor == nullptr) {
        spdlog::error("[render.shadow] silhouette: GumInterceptor unavailable");
        return false;
    }
    // CacheWorld already records the world renderer for us.
    const auto result = ds::gum::replace(interceptor,
                                         reinterpret_cast<void *>(bindings->shadow_dcr),
                                         reinterpret_cast<void *>(&hooked_ShadowDCR),
                                         reinterpret_cast<void **>(&original_shadow_dcr));
    if (result != GUM_REPLACE_OK) {
        spdlog::error("[render.shadow] shadow hook failed: {}", static_cast<int>(result));
        return false;
    }
    g_ready.store(true, std::memory_order_release);
    SHADOW_TRACE("[render.shadow] silhouette hooks: shadow_dcr={:#x} generate_vb={:#x}",
                 reinterpret_cast<uintptr_t>(bindings->shadow_dcr),
                 reinterpret_cast<uintptr_t>(bindings->generate_vb));
    return true;
}

} // namespace ds::shadow

#else

namespace ds::shadow {

void SetSilhouetteRequested(bool) noexcept {}
bool IsSilhouetteRequested() noexcept { return false; }
bool IsSilhouetteReady() noexcept { return false; }
bool InstallSilhouetteHooks() { return false; }

uint32_t ReplayGenerateVB(void *self, void *list, const SunSample &sample,
                          GenerateVBContinuation next) {
    return next(self, list, sample);
}

} // namespace ds::shadow

#endif
