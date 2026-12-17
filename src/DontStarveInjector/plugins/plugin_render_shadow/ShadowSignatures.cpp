#include "ShadowSignatures.hpp"

#include <cstdio>
#include <cstring>

#if defined(DS_SIG_HAVE_RENDER_SHADOW)
namespace ds::shadow {
namespace {

using namespace ds::sig;

constexpr uint32_t kWin = kPlatformWindowsX64;

// The replay ABI is pinned to one build at a time: r765779. Content digest of
// dontstarve_steam_x64.exe (FNV-1a64 of the file, as the signature cache keys
// it). Every replay verifier refuses to resolve on any other binary instead of
// handing the consumer an address whose displacements mean something else.
// r765779 validated 2026-12-05: every entry pattern resolves uniquely and all
// contract probes match byte-for-byte (see RE_NOTES.md "build 765779").
constexpr const char *kReplayDigest = "c53d95ad916292b5";

bool DigestMatches(const ContextView &ctx, char *detail, size_t detail_cap) {
    if (ctx.module_digest == nullptr) {
        std::snprintf(detail, detail_cap, "no module digest; replay ABI needs %s", kReplayDigest);
        return false;
    }
    if (std::strcmp(ctx.module_digest, kReplayDigest) != 0) {
        std::snprintf(detail, detail_cap, "module digest %s is not the replay ABI build %s",
                      ctx.module_digest, kReplayDigest);
        return false;
    }
    return true;
}

bool InText(const ContextView &ctx, uintptr_t target, size_t span, char *detail,
            size_t detail_cap) {
    if (target < ctx.module_base) {
        std::snprintf(detail, detail_cap, "address is below the module base");
        return false;
    }
    if (ctx.module_size != 0 && target - ctx.module_base + span > ctx.module_size) {
        std::snprintf(detail, detail_cap, "address + span leaves the module");
        return false;
    }
    return true;
}

// One decoded fact about the entry body: at byte offset `at`, the module holds
// `bytes[0..len)`. The offsets pin the object field / opcode the consumer
// depends on, so a build that moves a member or changes an instruction fails
// the verifier even if the surrounding prologue still matches the pattern.
struct ByteProbe {
    uint8_t at = 0;
    uint8_t len = 0;
    uint8_t bytes[8] = {};
};

struct Contract {
    const char *name = nullptr;
    ByteProbe probes[3] = {};
};

constexpr Contract kContracts[] = {
        // Draw-collection entry: prologue + the 0x490-byte frame.
        {"render.shadow.anim_dcr", {{0, 3, {0x40, 0x53, 0x57}}, {8, 4, {0x90, 0x04, 0x00, 0x00}}}},
        // Pass-2 gate is part of the shadow entry itself: cmp [rdx+0x938],2.
        {"render.shadow.shadow_dcr", {{10, 6, {0x83, 0xBA, 0x38, 0x09, 0x00, 0x00}}}},
        {"render.shadow.cache_world", {{8, 7, {0x48, 0x81, 0xEC, 0x58, 0x02, 0x00, 0x00}}}},
        {"render.shadow.anim_draw", {{16, 4, {0x48, 0x83, 0xEC, 0x20}}, {20, 3, {0x48, 0x8B, 0x01}}}},
        {"render.shadow.load_shader",
         {{0, 7, {0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54}},
          {11, 7, {0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00}}}},
        // GetCamera(sim): rax = *(sim+0xB8); if (*(rax+0x129)) ...
        {"render.shadow.can_use_skinned",
         {{0, 2, {0x3B, 0x0D}}, {6, 4, {0x74, 0x0B, 0x3B, 0x0D}}, {16, 3, {0x32, 0xC0, 0xC3}}}},
        // Layer scope: the layer id is pushed on the stack at +0x870/0x874.
        {"render.shadow.push_layer",
         {{0, 5, {0x48, 0x89, 0x5C, 0x24, 0x08}}, {15, 6, {0x8B, 0x81, 0x70, 0x08, 0x00, 0x00}}}},
        {"render.shadow.pop_layer",
         {{0, 6, {0x48, 0x89, 0x5C, 0x24, 0x08, 0x57}},
          {10, 7, {0x83, 0xB9, 0x70, 0x08, 0x00, 0x00, 0x00}}}},
        // Registry lookup: `cmp edx,-1` bail-out then the vector at +0x38.
        {"render.shadow.get_render_target",
         {{11, 4, {0x48, 0x83, 0xEC, 0x20}}, {15, 4, {0x33, 0xDB, 0x8B, 0xFA}}}},
        // Collector prologue + the `test byte [rcx+0x274],1` gate at +0x0F.
        // sAnim frame lookup: `sub rsp,0x28` then the call, `cmp eax,-1` sentinel.
        {"render.shadow.get_anim_frame",
         {{0, 7, {0x48, 0x83, 0xEC, 0x28, 0x4C, 0x8B, 0xC9}}, {12, 3, {0x83, 0xF8, 0xFF}},
          {18, 5, {0xC0, 0x48, 0x8D, 0x14, 0x80}}}},
        {"render.shadow.collect_node",
         {{0, 7, {0x48, 0x89, 0x6C, 0x24, 0x18, 0x48, 0x89}}, {15, 3, {0xF6, 0x81, 0x74}}}},
        // Desired-state setters: mov dword [rcx+disp], edx; ret.
        {"render.shadow.set_effect", {{0, 4, {0x89, 0x51, 0x2C, 0xC3}}}},
        {"render.shadow.set_vertex_description", {{0, 4, {0x89, 0x51, 0x1C, 0xC3}}}},
        {"render.shadow.set_vertex_buffer", {{0, 4, {0x89, 0x51, 0x14, 0xC3}}}},
        {"render.shadow.set_texture",
         {{0, 5, {0x41, 0x83, 0xF8, 0xFF, 0x74}}, {21, 5, {0x8B, 0xDA, 0x41, 0x8B, 0xF0}}}},
        {"render.shadow.set_texture_filter", {{20, 5, {0x48, 0x8B, 0xE9, 0x8B, 0xF2}}}},
        {"render.shadow.set_texture_address", {{0, 5, {0x48, 0x89, 0x5C, 0x24, 0x08}}, {26, 2, {0x8B, 0xFA}}}},
        {"render.shadow.set_blend_mode", {{10, 6, {0x8B, 0x81, 0x20, 0x01, 0x00, 0x00}}}},
        {"render.shadow.set_cull_mode",
         {{0, 6, {0x40, 0x53, 0x48, 0x83, 0xEC, 0x20}},
          {6, 8, {0x8B, 0xDA, 0x3B, 0x91, 0x2C, 0x01, 0x00, 0x00}}}},
        // Depth triple: guarded by byte [rcx+0x13C]; the value lives at
        // +0x140 (func) / +0x13D (enable) / +0x144 (bias).
        {"render.shadow.set_depth_func",
         {{0, 7, {0x80, 0xB9, 0x3C, 0x01, 0x00, 0x00, 0x00}},
          {9, 6, {0x39, 0x91, 0x40, 0x01, 0x00, 0x00}}}},
        {"render.shadow.enable_depth_write",
         {{0, 7, {0x80, 0xB9, 0x3C, 0x01, 0x00, 0x00, 0x00}},
          {9, 6, {0x38, 0x91, 0x3D, 0x01, 0x00, 0x00}}}},
        {"render.shadow.set_depth_bias",
         {{9, 8, {0xF3, 0x0F, 0x10, 0x81, 0x44, 0x01, 0x00, 0x00}}}},
        {"render.shadow.enable_color_write", {{0, 7, {0x88, 0x91, 0x1C, 0x01, 0x00, 0x00, 0xC3}}}},
        {"render.shadow.enable_stencil_write", {{0, 7, {0x88, 0x91, 0x1D, 0x01, 0x00, 0x00, 0xC3}}}},
        {"render.shadow.set_stencil_func",
         {{0, 7, {0x80, 0xB9, 0x85, 0x01, 0x00, 0x00, 0x00}},
          {9, 6, {0x39, 0x91, 0x68, 0x01, 0x00, 0x00}}}},
        {"render.shadow.set_stencil_op",
         {{0, 7, {0x80, 0xB9, 0x84, 0x01, 0x00, 0x00, 0x00}},
          {9, 6, {0x39, 0x91, 0x6C, 0x01, 0x00, 0x00}}}},
        {"render.shadow.set_stencil_write_mask",
         {{0, 7, {0x80, 0xB9, 0x86, 0x01, 0x00, 0x00, 0x00}},
          {9, 6, {0x39, 0x91, 0x80, 0x01, 0x00, 0x00}}}},
};

const Contract *FindContract(const char *name) {
    for (const auto &c : kContracts) {
        if (std::strcmp(c.name, name) == 0) {
            return &c;
        }
    }
    return nullptr;
}

// Replay entry: only this build, inside the module, and every recorded probe
// still holds.
bool verify_replay_entry(const EntryDef &def, const ContextView &ctx, uintptr_t target, uintptr_t,
                         char *detail, size_t detail_cap) {
    if (!DigestMatches(ctx, detail, detail_cap)) {
        return false;
    }
    if (!InText(ctx, target, 0x40, detail, detail_cap)) {
        return false;
    }
    const Contract *contract = FindContract(def.name);
    if (contract == nullptr) {
        std::snprintf(detail, detail_cap, "no replay contract for %s",
                      def.name != nullptr ? def.name : "(null)");
        return false;
    }
    const auto *code = reinterpret_cast<const uint8_t *>(target);
    for (const auto &probe : contract->probes) {
        if (probe.len == 0) {
            continue;
        }
        if (std::memcmp(code + probe.at, probe.bytes, probe.len) != 0) {
            std::snprintf(detail, detail_cap, "probe +0x%x does not match the replay contract",
                          static_cast<unsigned>(probe.at));
            return false;
        }
    }
    return true;
}

// GetCamera is also used by the Sun-only path, which must keep working when the
// replay ABI does not resolve: verify the body, not the build digest.
// Helper call sites inside GenerateVB, all `E8 rel32`: get_vert_desc, get_cam,
// get_vert_desc(again), populate_quad, create_vb, free_verts. The Sun-only
// consumer walks these fixed offsets from the resolved base.
constexpr intptr_t kGenerateVbCallSites[] = {0x32, 0xAB, 0x157, 0x1A9, 0x1B9, 0x57};

bool verify_generate_vb(const EntryDef &, const ContextView &ctx, uintptr_t target, uintptr_t, char *detail,
                        size_t detail_cap) {
    if (!InText(ctx, target, 0x1C0, detail, detail_cap)) {
        std::snprintf(detail, detail_cap, "GenerateVB base is outside the module");
        return false;
    }
    const auto *base = reinterpret_cast<const uint8_t *>(target);
    for (const auto offset : kGenerateVbCallSites) {
        if (base[offset] != 0xE8) {
            std::snprintf(detail, detail_cap, "helper call site +0x%llx is not a rel32 call",
                          static_cast<unsigned long long>(offset));
            return false;
        }
    }
    return true;
}

EntryDef g_entries[] = {
        // The animation draw-collection entry also serves as the identity value
        // the replay compares against `tdc->vt[0]`.
        {
                .owner = "render.shadow",
                .name = "render.shadow.anim_dcr",
                .description = "Animation draw collection (vtable identity for replay candidates)",
                .patterns = {"40 53 57 41 56 48 81 EC 90 04 00 00 48 8B D9 48 8B 8A 28 09 00 00 48 8B FA 48 8B 49 28"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Lowest),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 2,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        // `cmp dword [rdx+0x938],2; jne` is the pass-2 gate the replay relies on
        // to run inside the shadow pass only.
        {
                .owner = "render.shadow",
                .name = "render.shadow.shadow_dcr",
                .description = "Shadow draw collection (pass-2 gate on renderer+0x938)",
                .patterns = {"48 89 74 24 10 57 48 83 EC 20 83 BA 38 09 00 00 02 48 8B FA 48 8B F1 0F 85 DA 00 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Lowest),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 2,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.cache_world",
                .description = "World cache walk (frame scope for the replay)",
                .patterns = {"48 89 54 24 10 56 41 56 48 81 EC 58 02 00 00 48 8B F1 48 8B 89 70 01 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Lowest),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 2,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.anim_draw",
                .description = "AnimDraw(renderer, matrix, first, count, prim) submit",
                .patterns = {"48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8B 01 41"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Lowest),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 2,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.generate_vb",
                .description = "GenerateVB base plus the rel32 helper call sites the consumer walks",
                .patterns = {"48 89 5C 24 18 48 89 6C 24 20 56 57 41 54 48 83 EC 50 48 8B 41 20 48 8B FA 48 8B F1 "
                             "8B 90 D4 00 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Lowest),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 2,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_generate_vb,
        },
        // ResourceManager::Load (= LoadShader). The bare prologue is not unique
        // across builds — include the stack-cookie frame of the 0x100-byte path
        // buffer.
        {
                .owner = "render.shadow",
                .name = "render.shadow.load_shader",
                .description = "ResourceManager::Load (silhouette shader load)",
                .patterns = {"40 53 55 56 57 41 54 41 55 41 56 48 81 EC 00 01 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 "
                             "48 89 84 24 D0 00 00 00 48 8B F9"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Lowest),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 2,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.can_use_skinned",
                .description = "CanUseSkinned(handle) — forced false inside the replay scope",
                .patterns = {"3B 0D ?? ?? ?? ?? 74 0B 3B 0D ?? ?? ?? ?? 74 03 32 C0 C3"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.push_layer",
                .description = "PushLayer(renderer, layer) — layer scope around a replayed node",
                .patterns = {"48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 8B 81 70 08 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.pop_layer",
                .description = "PopLayer(renderer) — layer scope around a replayed node",
                .patterns = {"48 89 5C 24 08 57 48 83 EC 20 83 B9 70 08 00 00 00 48 8B F9"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        // Per-node collector: allocates the 0x200-byte draw record and runs its
        // constructor `0x1400fa6f0(record, node, matrix)`. Gated by
        // `node+0x274 & 1`, `node+0xD0` and `node+0xD8`.
        // sAnim::GetFrame(anim, playMode, time) — the sprite element list for one
        // animation state. Needed when the plugin drives the draw itself instead of
        // replaying a record the engine already built.
        {
                .owner = "render.shadow",
                .name = "render.shadow.get_anim_frame",
                .description = "sAnim::GetFrame(anim, playMode, time)",
                .patterns = {"48 83 EC 28 4C 8B C9 E8 ?? ?? ?? ?? 83 F8 FF 74 13 8B C0 48 8D 14 80"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.collect_node",
                .description = "Per-node record collector (gate + 0x1400fa6f0)",
                .patterns = {"48 89 6C 24 18 48 89 74 24 20 57 48 83 EC 20 F6"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.get_render_target",
                .description = "Handle registry lookup (render target / texture / effect object)",
                .patterns = {"48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 33 DB 8B FA"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_effect",
                .description = "SetEffect(renderer, handle) — desired effect at +0x2C",
                .patterns = {"89 51 2C C3"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_vertex_description",
                .description = "SetVertexDescription(renderer, handle) — desired VD at +0x1C",
                .patterns = {"89 51 1C C3"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_vertex_buffer",
                .description = "SetVertexBuffer(renderer, handle) — desired VB at +0x14",
                .patterns = {"89 51 14 C3 CC CC CC CC CC CC CC CC"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_texture",
                .description = "SetTexture(renderer, slot, handle) — handle table at +0x38+4*slot",
                .patterns = {"41 83 F8 FF 74 74 48 89 5C 24 10"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_texture_filter",
                .description = "SetTextureFilter(renderer, slot, filter) — suppressed for aux slots",
                .patterns = {"48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8B E9 8B"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_texture_address",
                .description = "SetTextureAddress(renderer, slot, u, v, w) — suppressed for aux slots",
                .patterns = {"48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 54 48 83 EC 20 8B FA"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_blend_mode",
                .description = "SetBlendMode(renderer, mode) — desired blend at +0x120",
                .patterns = {"48 89 5C 24 08 57 48 83 EC 20 8B 81 20 01 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_depth_func",
                .description = "SetDepthFunc(renderer, func) — lost when the +0x13C gate byte is set",
                .patterns = {"80 B9 3C 01 00 00 00 75 16 39 91 40 01 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.enable_depth_write",
                .description = "EnableDepthWrite(renderer, bool) — lost when the +0x13C gate byte is set",
                .patterns = {"80 B9 3C 01 00 00 00 75 16 38 91 3D 01 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_depth_bias",
                .description = "SetDepthBias(renderer, float) — lost when the +0x13C gate byte is set",
                .patterns = {"80 B9 3C 01 00 00 00 75 1F F3 0F 10 81 44 01 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.enable_color_write",
                .description = "EnableColorWrite(renderer, bool) — +0x11C, applied by the state flush",
                .patterns = {"88 91 1C 01 00 00 C3"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.enable_stencil_write",
                .description = "EnableStencilWrite(renderer, bool) — +0x11D, applied by the state flush",
                .patterns = {"88 91 1D 01 00 00 C3"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_stencil_func",
                .description = "SetStencilFunc(renderer, func, ref, mask) — +0x168/+0x178/+0x17C",
                .patterns = {"80 B9 85 01 00 00 00 75 0C 39 91 68 01 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_stencil_op",
                .description = "SetStencilOp(renderer, fail, dfail, dpass) — +0x16C/+0x170/+0x174",
                .patterns = {"80 B9 84 01 00 00 00 75 0C 39 91 6C 01 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_stencil_write_mask",
                .description = "SetStencilWriteMask(renderer, mask) — +0x180",
                .patterns = {"80 B9 86 01 00 00 00 75 16 39 91 80 01 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
        {
                .owner = "render.shadow",
                .name = "render.shadow.set_cull_mode",
                .description = "SetCullMode(renderer, mode) — desired cull at +0x12C",
                .patterns = {"40 53 48 83 EC 20 8B DA 3B 91 2C 01 00 00"},
                .pattern_offset = 0,
                .platform_mask = kWin,
                .prot_flag = GUM_PAGE_EXECUTE | GUM_PAGE_READ,
                .hits_policy = static_cast<int32_t>(HitsPolicy::Unique),
                .resolve_kind = static_cast<int32_t>(ResolveKind::RawOffset),
                .definition_revision = 1,
                .client_only = 1,
                .server_only = 0,
                .audit_log = 0,
                .reserved = 0,
                .verify = &verify_replay_entry,
        },
};

const ProviderDesc g_desc{
        .owner = "render.shadow",
        .provider_version = "2",
        .entries = g_entries,
        .entry_count = sizeof(g_entries) / sizeof(g_entries[0]),
        .repair = nullptr,
        .prepare = nullptr,
};

} // namespace

const ds::sig::ProviderDesc &signature_provider() {
    return g_desc;
}

} // namespace ds::shadow
#endif // DS_SIG_HAVE_RENDER_SHADOW
