#pragma once
#include "PluginTypes.hpp"
#include "config/ConfigSchema.hpp"      // OptionSchemaEntry (scalar option projection)
#include "config/InjectorHostConfig.hpp" // DS_INJECTOR_CXX_API
#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ds::plugin {

// Which execution faces a `phases` entry selects.
//
// A bare phase name carries no faces: the package layout decides (a Lua entry ->
// Lua; a module for this platform -> native). A table entry states them:
//   { phase = "AfterLuaBridge", native = true, lua = true }
// `Unspecified` is therefore only produced by the string form.
enum class PluginFace : std::uint8_t {
    Unspecified = 0,
    Native = 1,
    Lua = 2,
    Both = 3,
};

inline constexpr bool face_has(PluginFace set, PluginFace bit) {
    return (static_cast<std::uint8_t>(set) & static_cast<std::uint8_t>(bit)) != 0;
}

struct PluginPhaseDecl {
    PluginPhase phase = PluginPhase::None;
    PluginFace faces = PluginFace::Unspecified;
};

// One phase with the faces this package can actually execute. A row with both
// faces false is never produced: a native phase whose module is missing for this
// platform is dropped from the plan (PluginModinfo::native_pruned reports it).
struct PluginPhasePlan {
    PluginPhase phase = PluginPhase::None;
    bool native = false;
    bool lua = false;
};

// One package (built-in or external) == one `modinfo.lua` at the package root.
// Shared plugin fields are top-level (`plugin_id`, `version`, `priority`,
// `phases`, `support_reload`, `requires`, `depends`, `soft_depends`, `conflicts`,
// `configuration_options`, host_gate rows, Lua host predicates). The native face,
// when the package ships a module beside the manifest, is declared by
// `native = { ... }`. External packs additionally set `luajit_plugin_pack = true`
// and their DST display/compat/role fields.
//
// Parsed by executing the manifest in a restricted PUC Lua 5.1 sandbox that never
// touches the game VM and never loads libraries. The parse records *declarations*
// (phase names with optional faces, scalar option rows, predicate presence); which
// faces a bare phase name selects depends on the package layout, so
// resolve_phase_plan() decides that once the caller knows what the package ships.
struct PluginModinfo {
    bool ok = false;
    std::string parse_error;
    bool luajit_plugin_pack = false;
    bool client_only_mod = false;
    std::string plugin_id;
    std::string version;
    // Top-level dependency lists: the package id space (a Lua-only package may be
    // named there). The native face's id space lives in `native.depends`.
    std::vector<std::string> depends;
    std::vector<std::string> soft_depends;
    std::vector<std::string> conflicts;
    // Present when the manifest declares `native = { ... }`.
    std::optional<PluginManifest> native;
    // `plugin_build_config` stamp (written by the install/staging step only).
    std::optional<std::string> build_config;

    // --- shared package-level projection -----------------------------------
    std::vector<PluginPhaseDecl> phase_decls; // declaration order
    // One priority for both faces. A package with a native face must be
    // orderable by the native host, so it additionally has to be an integer;
    // a Lua-only package keeps any finite value.
    double priority = 100.0;
    bool support_reload = false;
    PluginRequires role{};
    OptionRule options{};                        // host gate derived from the rows
    std::vector<OptionSchemaEntry> configuration; // scalar rows, declaration order
    // `when` / `can_load` are Lua predicates: validated as functions here and run
    // by the state-phase runner, which restores the closures from source_bytes.
    bool has_when = false;
    bool has_can_load = false;
    // Exact manifest bytes (BOM stripped): the state phases execute this block in
    // the game VM to recover the predicates' closures and upvalues.
    std::string source_bytes;

    // --- filled by resolve_phase_plan() ------------------------------------
    std::vector<PluginPhasePlan> phase_plan;
    std::string plan_error;
    // The manifest declares a native face but this platform ships no module: the
    // native phases are cut from the plan, the Lua phases still run.
    bool native_pruned = false;
};

// Hard cap for a manifest file handed to the sandbox.
inline constexpr std::size_t kPluginModinfoMaxBytes = 1024 * 1024;

// Reads and sandbox-executes `<root>/modinfo.lua`.
DS_INJECTOR_CXX_API PluginModinfo parse_plugin_modinfo(const std::filesystem::path &modinfo_path);

// Same parse for already-read bytes (built-in readfile / DS_LUAJIT_pack_readfile).
DS_INJECTOR_CXX_API PluginModinfo parse_plugin_modinfo_bytes(std::string_view bytes,
                                                            std::string_view folder_name);

// Resolves the `phases` declarations into executable faces for one package layout:
// `has_lua_entry` is the package's Lua entry (`modmain.lua` built-in /
// `plugin_main.lua` external), `has_module` a native module for this platform.
// Rejects a duplicate phase, a phase with no executable face, EarlyNative with a
// Lua face, a module package with no native phase, a native face without a native
// manifest, and `requires.is_mastersim` without a state phase to evaluate it.
// A native phase whose module this platform does not ship is dropped from the plan
// and reported through native_pruned.
// Fills info->phase_plan / native_pruned; on failure info->plan_error is set.
DS_INJECTOR_CXX_API bool resolve_phase_plan(PluginModinfo *info, bool has_lua_entry,
                                            bool has_module);

// Declared phases as a mask (all names, faces unresolved). Kept for the hosts that
// only need "was this phase named"; the executable subset is phase_plan.
inline PluginPhase declared_phase_mask(const PluginModinfo &info) {
    std::uint32_t mask = 0;
    for (const auto &decl : info.phase_decls) {
        mask |= static_cast<std::uint32_t>(decl.phase);
    }
    return static_cast<PluginPhase>(mask);
}

// Native faces of the resolved plan as a mask.
inline PluginPhase native_phase_mask(const PluginModinfo &info) {
    std::uint32_t mask = 0;
    for (const auto &row : info.phase_plan) {
        if (row.native) {
            mask |= static_cast<std::uint32_t>(row.phase);
        }
    }
    return static_cast<PluginPhase>(mask);
}

// Phase name as it appears in a manifest (`EarlyNative`, ...); never null.
DS_INJECTOR_CXX_API const char *plugin_phase_name(PluginPhase phase);

// Trust gate for an external pack: parsed, marker is boolean true, plugin_id is safe.
DS_INJECTOR_CXX_API bool plugin_pack_trust_ok(const PluginModinfo &info);

// Non-empty, <= 96 bytes, valid UTF-8, no '/' '\\' ':' "..", no whitespace or
// control bytes. Legal non-ASCII UTF-8 ids are allowed.
DS_INJECTOR_CXX_API bool plugin_id_is_safe(std::string_view plugin_id);

// C's single stem computation: every UTF-8 byte outside [A-Za-z0-9_] -> '_'.
DS_INJECTOR_CXX_API std::string external_pack_stem(std::string_view plugin_id);

// Which enabled entries a profile table contributes.
enum class EnabledEntryFilter {
    // `enabled == true` only (server modoverrides.lua).
    ProfileEntry,
    // `enabled == true` and none of temp_disabled / disabled_bad /
    // disabled_incompatible_with_mode (client modindex file).
    ClientIndexEntry,
};

// Restricted parse of a DST profile table: the chunk must return a table whose
// string keys map to entry tables. Returns enabled mod names in file order.
DS_INJECTOR_CXX_API std::vector<std::string>
parse_enabled_mod_table(std::string_view bytes, std::string_view chunk_name,
                        EnabledEntryFilter filter, std::string *error = nullptr);

} // namespace ds::plugin
