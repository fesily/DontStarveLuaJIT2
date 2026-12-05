#pragma once

// Win64 replay ABI — the single place that names engine layout.
//
// Every offset and every engine entry point the silhouette replay touches is
// declared here once, together with the PE identity of the build it was
// derived from. Consumers (#AnimDrawHook.cpp, #GenerateVBHook.cpp) never spell
// a numeric offset of their own, so a build whose layout moved fails a single
// signature verifier instead of silently reading the wrong field.
//
// The offsets were read off dontstarve_steam_x64.exe r763928 (TimeDateStamp
// 0x6aff4dc6, SizeOfImage 7815168, FNV-1a64 475fc99f973434c4); the gate now
// pins r765779 (TimeDateStamp 0x6b0f537a, SizeOfImage 7811072, FNV-1a64
// c53d95ad916292b5), validated 2026-12-05: every replay entry pattern resolves
// uniquely and all contract probes — which pin the renderer field offsets —
// match byte-for-byte. The four anim vtable RVAs below were re-derived for
// r765779 on 2026-12-05 from constructor-store anchors in that binary (RTTI is
// compiled out there); method and residual-unverified surface: RE_NOTES.md
// ("build 765779").

#include <cstddef>
#include <cstdint>

namespace ds::shadow::abi {

// Content digest of the only build the replay ABI is valid for. Every replay
// signature verifier compares this against ContextView::module_digest, so a
// different build reports the entry as a decode failure instead of resolving an
// address whose meaning changed.
inline constexpr const char *kModuleDigest = "c53d95ad916292b5";

// ---------------------------------------------------------------------------
// Layout of the objects the replay reads or writes (byte offsets).
// ---------------------------------------------------------------------------
namespace layout {

// cGameRenderer (the `renderer` argument of every DCR / AnimDraw call).
namespace renderer {
inline constexpr size_t kDesiredVertexBuffer = 0x14;     // SetVertexBuffer
inline constexpr size_t kDesiredVertexDesc = 0x1c;       // SetVertexDescription
inline constexpr size_t kDesiredEffect = 0x2c;           // SetEffect
inline constexpr size_t kTextureSlotBase = 0x38;         // uint32 per slot
inline constexpr size_t kColorWrite = 0x11c;             // bool, EnableColorWrite
inline constexpr size_t kStencilWriteEnable = 0x11d;     // bool, EnableStencilWrite
inline constexpr size_t kBlendMode = 0x120;              // int, SetBlendMode
inline constexpr size_t kCullMode = 0x12c;               // int, SetCullMode
// The three depth setters open with `cmp byte [r+0x13c],0; jne ret`, i.e. they
// store nothing while this byte is set. The replay writes the field directly
// when the native store did not land (see ApplyDepthGuard).
inline constexpr size_t kDepthGate = 0x13c;
inline constexpr size_t kDepthWrite = 0x13d;             // bool
inline constexpr size_t kDepthFunc = 0x140;              // int
inline constexpr size_t kDepthBias = 0x144;              // float
inline constexpr size_t kStencilMaskFallback = 0x160;    // used when kStencilWriteMaskDirty == 0
inline constexpr size_t kStencilFunc = 0x168;            // int
inline constexpr size_t kStencilOpFail = 0x16c;          // int
inline constexpr size_t kStencilOpDepthFail = 0x170;     // int
inline constexpr size_t kStencilOpDepthPass = 0x174;     // int
inline constexpr size_t kStencilRef = 0x178;             // uint32
inline constexpr size_t kStencilCompareMask = 0x17c;     // uint32
inline constexpr size_t kStencilWriteMask = 0x180;       // uint32
inline constexpr size_t kBoundRenderTarget = 0x1e0;      // handle of the RT in use
inline constexpr size_t kTextureRegistry = 0x198;        // handle -> texture object
inline constexpr size_t kVertexBufferRegistry = 0x1a8;   // handle -> VB object
inline constexpr size_t kEffectRegistry = 0x1b8;         // handle -> HWEffect object
inline constexpr size_t kRenderTargetRegistry = 0x1c0;   // handle -> render target
inline constexpr size_t kLayerStackDepth = 0x870;
inline constexpr size_t kLayerStack = 0x874;             // int per depth (0x1000 max)
} // namespace renderer

// cGame: renderer owner and the scene render target it created.
namespace game {
inline constexpr size_t kRenderer = 0x48;
inline constexpr size_t kAnimManager = 0x70;
inline constexpr size_t kSceneRenderTarget = 0x1a0;      // uint32 handle
} // namespace game

// The component list GenerateVB walks (the DynamicShadow components of one
// animation node).
namespace component_list {
inline constexpr size_t kBegin = 0x08;                   // uint8_t* const*
inline constexpr size_t kEnd = 0x10;
} // namespace component_list

// The animation draw-collection record (`tdc`) handed to AnimDCR.
namespace tdc {
// The animation node this record draws: AnimDCR dereferences it itself
// (`*(node+0x78)` = cGame, `cGame+0x70` = AnimManager).
inline constexpr size_t kAnimNode = 0x08;
inline constexpr size_t kClipRectFlag = 0x10;            // int16, -1 = no clip
inline constexpr size_t kClipRect = 0x12;                // int16 x0,y0,x1,y1
inline constexpr size_t kVertDescHandle = 0x18;
inline constexpr size_t kEffectHandle = 0x1c;
inline constexpr size_t kTextureHandle = 0x20;
inline constexpr size_t kShadowManager = 0x28;           // back-pointer to the CDynamicShadow
inline constexpr size_t kOrientation = 0x60;             // int; 0 = default billboard
inline constexpr size_t kMode = 0x64;                    // int; 1/2 = rotated modes
inline constexpr size_t kAnim = 0xb0;                    // sAnim*
inline constexpr size_t kBuild = 0xb8;                   // sBuild*
inline constexpr size_t kAlpha = 0xd8;                   // dword; top byte = alpha
inline constexpr size_t kDepthWrite = 0x131;             // bool used by AnimDCR
inline constexpr size_t kDepthBias = 0x134;              // float used by AnimDCR
inline constexpr size_t kAnimVertDesc = 0x138;           // int, SetVertexDescription in AnimDCR
inline constexpr size_t kSinglePass = 0x1c2;             // byte; 1 forces the single-pass branch
// Collector gate fields (`node+0x274 & 1` disables, null +0xD0/+0xD8 skip).
inline constexpr size_t kCollectDisable = 0x274;
inline constexpr size_t kCollectA = 0xd0;
inline constexpr size_t kCollectB = 0xd8;
// Low 16 bits of the owning entity GUID, stamped by the anim-state init.
inline constexpr size_t kEntityGuid16 = 0x52;
inline constexpr size_t kSkipDraw = 0x1c4;               // byte; non-zero = engine draws via another path
// The record constructor `0x1400fa6f0` stores the source AnimNode twice.
inline constexpr size_t kAnimNodeCopy = 0x128;
} // namespace tdc

// CDynamicShadow (the `self`/`manager` of GenerateVB, reached through tdc+0x28).
namespace shadow_manager {
inline constexpr size_t kAnimState = 0x18;
inline constexpr size_t kSceneTargetHolder = 0x20;       // + dword 0xd4 = scene RT handle
inline constexpr size_t kTdc = 0x28;
inline constexpr size_t kSceneTargetHandle = 0xd4;
} // namespace shadow_manager

// AnimNode (`vt 0x1404d11e0`), read directly: TDataCacheAnimNode only copies these.
namespace anim_node {
inline constexpr size_t kSAnim = 0xd0;                   // sAnim*; null -> ellipse
inline constexpr size_t kSBuild = 0xd8;                  // sBuild*; null -> ellipse
inline constexpr size_t kFacing = 0x110;                 // int; 2/5/7 mirror X
inline constexpr size_t kPlayMode = 0x114;               // uint32 for GetFrame
inline constexpr size_t kAnimTime = 0x118;               // float
inline constexpr size_t kScale = 0x11c;                  // float[2], pre-divided by 150
inline constexpr size_t kOrientation = 0x1cc;            // int; only 0 (billboard) casts
} // namespace anim_node

// sAnim frame: the element list the sprite parts come from.
namespace anim_frame {
inline constexpr size_t kElems = 0x18;                   // Element array
inline constexpr size_t kElemCount = 0x20;               // uint32
inline constexpr size_t kElemStride = 0x30;
inline constexpr size_t kElemLayerHash = 0x00;           // uint32, hidden-layer key
inline constexpr size_t kElemSymbol = 0x10;              // uint32 symbol hash
inline constexpr size_t kElemFrameIndex = 0x20;          // uint32
inline constexpr size_t kElemAffine = 0x24;              // 6 halves: a,b,c,d,tx,ty
} // namespace anim_frame

// sBuild: symbol table, GPU vertex buffers and the atlas handles.
namespace build {
inline constexpr size_t kTextureBegin = 0x58;            // uint32*
inline constexpr size_t kTextureEnd = 0x60;
inline constexpr size_t kSymbols = 0x70;
inline constexpr size_t kSymbolCount = 0xa0;
inline constexpr size_t kGpuVb0 = 0x80;                  // uint32 handle
inline constexpr size_t kGpuVb1 = 0x84;
inline constexpr size_t kSymbolStride = 0x20;
inline constexpr size_t kFrameStride = 0x34;
inline constexpr size_t kFrameStart0 = 0x08;
inline constexpr size_t kFrameCount0 = 0x0c;
inline constexpr size_t kFrameStart1 = 0x10;
inline constexpr size_t kFrameCount1 = 0x14;
} // namespace build

namespace anim_state {
inline constexpr size_t kAnimNode = 0xf0;
inline constexpr size_t kOwner = 0x18;                   // back-pointer to the entity
// Primary vtable of the AnimState class: stored at `alias+0` by the r765779
// constructors `0x1400a25d0` and `0x1400a49c0`, each storing the pair
// {0x4cb390, 0x4cb370} into {+0x0, +0x20}. The table starts 0x20 into the
// linker-merged blob [0x4cb370, 0x4cb448) and runs 23 slots incl. the state
// init `0x1400a1c50`; r763928 held 0x4cb3d0 (uniform -0x40 shift).
inline constexpr uint32_t kPrimaryVtableRva = 0x4cb390;
} // namespace anim_state

// AnimStateComponent reached through `entity+0x1F8`. Only that class carries the
// animation node at +0xD0, and `entity+0x1F8` is a generic "current render
// component" slot with five publishers, so the class guard below is mandatory.
namespace anim_alias {
inline constexpr size_t kAnimNode = 0xd0;
// Secondary vtable the same constructors install at `alias+0x20`: the small
// four-slot group table directly under the primary blob (0x4cb370 + 0x20 =
// 0x4cb390). No guard reads it today; it documents the object geometry.
// r763928 held 0x4cb3b0.
inline constexpr uint32_t kSecondaryVtableRva = 0x4cb370;
// AnimNode vtables on r765779: the standard one, stored at `node+0` by the
// creators `0x1400f7cb0` / `0x1400f7b30`, and its derived form stored by
// `0x14009cef0` / `0x14009cfe0`. Both run 16 slots and share 13; the derived
// form overrides slots 5/12/14/15. r763928 held 0x4d1240 / 0x4cb0d0.
inline constexpr uint32_t kNodeVtableMainRva = 0x4d11e0;
inline constexpr uint32_t kNodeVtableDerivedRva = 0x4cb040;
} // namespace anim_alias

namespace anim_node {
inline constexpr size_t kComponentMap = 0x78;            // MsvcMap<key, component list>
inline constexpr uint32_t kDynamicShadowComponentKey = 0x56462bdfu;
} // namespace anim_node

// The entity that owns the animated component list.
namespace entity {
inline constexpr size_t kExcludeDynamicShadow = 0x1c4;   // byte; GenerateVB skips these
// Alias/animation component of the entity: its +0xD0 holds the AnimNode the record
// at tdc+0x08 names (`0x1400a3080` publishes `[[anim+0x18]+0x1F8] = anim+0x20`).
inline constexpr size_t kAnimAlias = 0x1f8;
// Canonical AnimState slot: written by the entity registration path
// (`mov [r12+0x1E0],rbp` at 0x14011fbbb after the type tag 0x1f59da00 matches) and
// read by the follower attach update (`0x1400b65b0`). Unlike the generic
// `+0x1F8` render-component slot it has no competing publishers.
inline constexpr size_t kAnimStateFast = 0x1e0;
// `entity+0x1D0` is the network component, not the AnimState (verified via vtable).
inline constexpr size_t kAnimState = 0x1d0;
inline constexpr size_t kPosition = 0x200;               // float x, y, z
} // namespace entity

// One entry of the DynamicShadow component list GenerateVB walks.
namespace component {
inline constexpr size_t kEntity = 0x18;
inline constexpr size_t kSize = 0x20;                    // float x, y
inline constexpr size_t kEnabled = 0x28;                 // byte
} // namespace component

// Render-target object (result of the render-target registry lookup).
namespace render_target {
inline constexpr size_t kColorHandle = 0x18;             // uint32; == bound RT handle
inline constexpr size_t kStencilResource = 0x20;         // uint32 resource handle
} // namespace render_target

// Loaded texture object (result of the texture registry lookup).
namespace texture {
inline constexpr size_t kGlHandle = 0x14;                // uint32 GL name
} // namespace texture

} // namespace layout

// ---------------------------------------------------------------------------
// Renderer enum values used by the replay.
// ---------------------------------------------------------------------------
namespace value {
inline constexpr int kBlendPremultiplied = 3;   // ONE, ONE_MINUS_SRC_ALPHA
inline constexpr int kDepthDisabled = 8;        // compare 8 = test off
inline constexpr int kCullNone = 2;             // glDisable(GL_CULL_FACE)
inline constexpr int kStencilEqual = 2;         // EQUAL
inline constexpr int kStencilGequal = 6;
inline constexpr int kStencilAlways = 7;
inline constexpr int kStencilDisabled = 8;
inline constexpr int kOpKeep = 0;
inline constexpr int kOpReplace = 2;
inline constexpr int kOpIncr = 3;
inline constexpr int kPrimTriangles = 6;
inline constexpr uint32_t kInvalidHandle = 0xFFFFFFFFu;
inline constexpr uint32_t kStencilMaskAll = 0xFFu;
// Stencil ref the silhouette writes; later translucent draws of the same pass
// use GEQUAL(2)/ALWAYS, so "1" is the only value this ABI reserves.
inline constexpr uint32_t kStencilRefSilhouette = 0;
} // namespace value

// ---------------------------------------------------------------------------
// Engine entry points. All are plain Win64 __fastcall: the first four integer
// arguments are rcx, rdx, r8, r9 and a float second argument arrives in xmm1.
// ---------------------------------------------------------------------------
using FnGenerateVB = uint32_t (*)(void *self, void *list);
using FnDcr = void (*)(void *tdc, void *renderer);
using FnGetAnimFrame = void *(*)(void *anim, uint32_t play_mode, float time);
using FnAnimDraw = void (*)(void *renderer, const float *matrix, int first, int count, int prim);
using FnSetEffect = void (*)(void *renderer, uint32_t handle);
using FnSetVertexDescription = void (*)(void *renderer, uint32_t handle);
using FnSetVertexBuffer = void (*)(void *renderer, uint32_t handle);
using FnSetTexture = void (*)(void *renderer, uint32_t slot, uint32_t handle);
using FnSetBlendMode = void (*)(void *renderer, int mode);
using FnSetDepthFunc = void (*)(void *renderer, int func);
using FnEnableDepthWrite = void (*)(void *renderer, bool enable);
using FnSetDepthBias = void (*)(void *renderer, float bias);
using FnEnableColorWrite = void (*)(void *renderer, bool enable);
using FnEnableStencilWrite = void (*)(void *renderer, bool enable);
using FnSetStencilFunc = void (*)(void *renderer, int func, uint32_t ref, uint32_t mask);
using FnSetStencilOp = void (*)(void *renderer, int fail, int depth_fail, int depth_pass);
using FnSetStencilWriteMask = void (*)(void *renderer, uint32_t mask);
using FnSetCullMode = void (*)(void *renderer, int mode);
using FnLoadShader = uint32_t (*)(void *effect_manager, const char *path, bool log_error,
                                  bool do_fallback, uint32_t extra);

// The native dynamic-shadow path needs only GenerateVB + GetCamera, so the
// Sun-only mode stays available when the replay ABI does not resolve.
// GenerateVB alone: the wrapper has to install even before a silhouette setter
// has run, so it resolves a smaller binding set than the replay.
struct WrapperBindings {
    FnGenerateVB generate_vb = nullptr;
};

// Everything the replay needs. `ResolveReplayBindings()` fails as a whole.
struct ReplayBindings {
    FnGenerateVB generate_vb = nullptr;
    FnDcr shadow_dcr = nullptr;
    FnGetAnimFrame get_anim_frame = nullptr;
    FnAnimDraw anim_draw = nullptr;

    FnSetEffect set_effect = nullptr;
    FnSetVertexDescription set_vertex_description = nullptr;
    FnSetVertexBuffer set_vertex_buffer = nullptr;
    FnSetTexture set_texture = nullptr;
    FnSetBlendMode set_blend_mode = nullptr;
    FnSetDepthFunc set_depth_func = nullptr;
    FnEnableDepthWrite enable_depth_write = nullptr;
    FnSetDepthBias set_depth_bias = nullptr;
    FnEnableColorWrite enable_color_write = nullptr;
    FnEnableStencilWrite enable_stencil_write = nullptr;
    FnSetStencilFunc set_stencil_func = nullptr;
    FnSetStencilOp set_stencil_op = nullptr;
    FnSetStencilWriteMask set_stencil_write_mask = nullptr;
    FnSetCullMode set_cull_mode = nullptr;
    FnLoadShader load_shader = nullptr;
};

// Resolve through the shared signature registry. Both are idempotent and
// thread-safe; a failure leaves the out-pointer null and reports once.
const WrapperBindings *ResolveWrapperBindings();
const ReplayBindings *ResolveReplayBindings();

// Guarded read for the few pointer chains that can legitimately be null or
// unmapped (registry objects, render targets, texture objects). Not used to
// classify animation nodes — those are identified by their vtable slot.
bool Readable(const void *p, size_t bytes);

// Base address of the module this ABI describes (cached). Used only to compare a
// runtime vtable against a known RVA under the digest gate.
uintptr_t ModuleBase();

} // namespace ds::shadow::abi
