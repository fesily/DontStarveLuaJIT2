# Plugin System Contributor Guide

One `Injector` shared library owns the whole plan; every feature — built-in or external —
is a **package**: one `modinfo.lua` beside its own module/Lua face. There is no C++
registration list and no Lua registry.

The loader maps a native module when the plan first reaches that package's native phase
(§11), and the same C++ host dispatches the state phases (§2). Business features are
never wired into `Inject()`, `LoadGameModConfig()` or `_M:Main` (§3.5).

Design source of truth: `docs/superpowers/specs/2026-08-03-plugin-architecture-design.md`.
This guide maps **what is in code today** and how to extend it.

---

## 1. L0 core vs plugins

### L0 (always on — not plugins)

| Capability | Config / trigger | Where |
|---|---|---|
| Process inject / Gum interceptor | — | `Inject()`, `InjectorCtx` |
| Steam identity / Workshop directory | `ENABLE_STEAM_SUPPORT` for SDK hooks | Host `sdk/steam/`; independent of VM bootstrap |
| Server VM-path gate | `DisableJITWhenServer` | **only** skips signature/ReplaceLuaModule; does **not** abort inject or plugin load |
| Force-enable this mod | `AlwaysEnableMod` | force-enable path / `luajit_config` |
| Config cascade | modinfo → json → save → env | `LoadGameModConfig` / `GameJitModConfig` |
| Crash guard | internal | `check_crash` / modmain clear |
| **PluginHost** | — | `core/PluginHost.*` — the one process plan (packages, order, gates, activation) |
| Core.vm VM replacement | `DisableJITWhenServer` / `DS_LUAJIT_FORCE_DISABLE_VM` | `core/CoreVmBootstrap.*` — one call into the module the loader mapped; returns Puc/LuaJit/Unavailable |

Steam integration belongs to the host, not `core.vm`. `sdk/steam/Steam.cpp` reads the client's already-initialized `SteamUser()->GetSteamID().GetAccountID()` before plugin loading and config resolution; dedicated servers install the UGC016 workshop hook without querying a client account. The host never calls `SteamAPI_Init` itself. `sdk/steam/Workshop.cpp` owns the directory cache and the `DS_LUAJIT_get_workshop_dir` export; VM file IO and the Lua binding consume this shared host state. Root precedence is `-ugc_directory` → Steam UGC callback → existing `../../../workshop`, followed by `content/322330`. A new SDK directory invalidates cached paths. `core.vm` no longer links Steam SDK libraries.

L0 boots the host and always runs DynamicPluginLoader for feature modules. **AlwaysEnableMod** remains L0 so this mod can force-load. Without optional `plugin_core_vm` (or when the VM path is disabled), inject still works and most native feature plugins still load; JIT / `GameInjector` / Lua-facing inject APIs are unavailable.

> **Architecture note (D3 supersession for VM *implementation*):**  
> Spec D3 in `docs/superpowers/specs/2026-08-03-plugin-architecture-design.md` still treats **AlwaysEnableMod** and the **decision to run a VM path** as L0 concerns. The **implementation** of signature scan + `ReplaceLuaModule` + `GameLua` + `luaopen_GameInjector` is **no longer L0-linked**: it lives in optional `plugins/plugin_core_vm` (id `core.vm`). See `docs/superpowers/specs/2026-08-04-core-vm-plugin-design.md` (V1–V9). Deploy `plugins/plugin_core_vm.dll` next to Injector when you want JIT.

> **Architecture note (`debug.profiler` owns GC policy):**  
> Spec inventory rows that still list a separate Lua `gc.policy` are superseded. Tracy / replace-profiler / FullGC / FrameGC live in dual-face `debug.profiler` (`plugins/plugin_debug_profiler/` package: native MODULE + modinfo/modmain). See `docs/superpowers/specs/2026-08-04-debug-profiler-plugin-design.md`. L0 has **no** fullgc reverse dep on core.vm; `core.vm` only installs a soft `lj_gc_fullgc_external` forwarder. Profiler and core.vm are optional independently.

### Plugins (feature modules)

Features that used to be hard-wired in `Inject()`, `LoadGameModConfig`, or `modmain._M:Main` are plugins. With **all feature plugins disabled**, inject still works. With **core.vm omitted**, the selected stock Lua VM runs (no JIT replace) and native feature plugins still load.

| Layer | Phase | Examples (current) |
|---|---|---|
| Optional core | `EarlyNative` (bootstrap export + Host face) | `core.vm` — Signature + ReplaceLuaModule + GameInjector open |
| Native | `EarlyNative` | `network.rpc`, `render.vbpool`, `render.angle`, `save.fork`, `debug.profiler`, … |
| Lua | `AfterModMain` | `jit.*`, `debug.profiler` (incl. former `gc.policy`), `network.*`, `save.fork`, … |

Dual-face plugins share **one id and one manifest**. Example: `network.rpc` has a native
EarlyNative face (`GameNetWorkHookRpc4`) and a Lua AfterModMain face
(`plugins/plugin_network_rpc/modmain.lua`); the host runs the native face of a phase before
that package's Lua face, and a native failure blocks the same package's Lua face.


## 2. Load phases

```text
[Inject]
  → L0: gum, crash guard
  → sdk::steam::Initialize           // client account or dedicated UGC hook
  → LoadGameModConfig()              // platform preparation
  → scan_builtin_plugin_packages()   // modinfo -> candidates + scalar option rows
  → refresh_cascade_for_plugins()    // one frozen config over those rows
  → discover_enabled_external_plugins(is_client, this_mod_root)
  → resolve_startup(is_client, is_windows, has_luajit)   // one frozen order
  → activate_native(EarlyNative)                          // maps only native faces

[openlibs / GameLuaInjectFramework]
  → plugin_state_open(L)                 // one registry token per lua_State
  → push_event("after_lua_bridge")       // dispatch_lua_phase(AfterLuaBridge, L, token)

[modmain _M:Main]
  → GameLuaInjector._dispatch_plugin_modmain(owner_envs)
  → dispatch_lua_phase(AfterModMain, L, token)
  → GameLuaInjector._dispatch_plugin_on_demand()          // explicit only
```

Every package is a `PluginPackageSpec` in that one plan: built-ins come from
`scan_builtin_plugin_packages()` (their own `modinfo.lua` + layout), external packs from
`discover_enabled_external_plugins()` (profile + reviewed root + the owner's saved
options). A module is mapped exactly when the host reaches its first native phase;
`IPlugin::load` runs once per process; state phases are per lua_State.

| Phase | When | Typical work |
|---|---|---|
| **EarlyNative** | End of `Inject()`, before game Lua opens | Gum hooks, GL pool, ANGLE rebind, RPC4; `core.vm` Host face is no-op after bootstrap |
| **AfterLuaBridge** | After `GameInjector` / inject framework | Reserved for API export registration |
| **AfterModMain** | `modmain` after host is available | Game-facing wraps, `modimport`, JIT/GC policy |
| **OnDemand** | Explicit host call | Optional; sticky unload default |

Within a phase: topological order on hard/soft depends, then **priority ascending** for ties (lower runs first).

### 2.1 What is frozen at plan time, and what is evaluated per state

`resolve_startup(is_client, is_windows, has_luajit)` freezes the **package set, order and
option gate**. It does not freeze the VM fact:

| Fact | Frozen? | Why |
|---|---|---|
| `is_client` | yes | the process role never changes |
| `is_windows` | not a gate at all | the platform is the artifact set (§3.4 step 6) |
| `has_luajit` | **no** | a runtime VM switch is legal: `LuaVmType` can be flipped and a `SwitchVm` takes effect on the next `lua_State`. The plan therefore leaves it unconstrained and every state-phase gate compares against that state's own VM. Baking the boot value into `enabled` would leave a package that requires LuaJIT disabled forever after a PUC→JIT switch, silently. |

`PluginHost` also keeps `planned_has_luajit_` for the `EarlyNative` pass, where there is no
`lua_State` yet and the boot VM is the right answer.

**Fail-fast:** missing hard dep, conflict, or cycle → `Failed` + structured `PluginEvent`; that plugin's `load` is not called. Independent plugins continue. L0 failure still aborts inject. **Missing `plugin_core_vm` is not fail-fast** — log + continue without JIT.

**Unload:** sticky by default (`support_reload = false`). Native gum probes and Lua metatable wraps are not torn down unless a plugin opts in.

---

## 3. How to add a native plugin

Native EarlyNative business plugins are **dynamic modules** under
`src/DontStarveInjector/plugins/plugin_<name>/`. The host maps one the first time
the plan reaches its first native phase; nothing is mapped at Inject time.

Shipped modules today:

| Module DLL | Plugin id | Builds on | Hook / role |
|---|---|---|---|
| `plugin_core_vm` | `core.vm` | all | **Optional.** Signature + `ReplaceLuaModule` + `luaopen_GameInjector`. **Recommended for JIT.** Feature plugins work without it. |
| `plugin_network_rpc` | `network.rpc` | all | `GameNetWorkHookRpc4` |
| `plugin_network_stats` | `network.stats` | all | per-client RTT only: `UpdateNetStats` listener + read-only ring probe (no interceptor, no core.vm dependency); exports `DS_LUAJIT_net_client_ping(userid)` |
| `plugin_network_sim` | `network.sim` | **Windows only** | outbound net simulation (whole implementation inside `#ifdef _WIN32`) |
| `plugin_save_fork` | `save.fork` | all | clone/fork save path |
| `plugin_sim_lagcomp` | `sim.lagcomp` | **Windows only** | lagcomp entity snapshot (needs GameLua context from core.vm when available) |
| `plugin_render_vbpool` | `render.vbpool` | **Windows only** (`if(WIN32)` + ANGLE/GLES stage) | `DS_LUAJIT_set_vbpool_enabled` |
| `plugin_render_shadow` | `render.shadow` | **Windows only** | Sun-driven DynamicShadow (`GenerateVB`); Lua AfterModMain applies config |
| `plugin_render_angle` | `render.angle` | **Windows only** | `InitGameOpenGl` |
| `plugin_debug_profiler` | `debug.profiler` | all | **Optional.** Tracy / replace-profiler / FullGC / FrameGC. Soft no-op when missing; independent of `core.vm`. |
| `plugin_dummy` | `debug.dummy` | all | log only |

### core.vm internal modules

Package layout under `src/DontStarveInjector/plugins/plugin_core_vm/` (single MODULE, id `core.vm`):

- **signature** (`signature_load/` → STATIC `ds_signature`)
- **game/** (contexts, `ReplaceLuaModule`, VM switch)
- **io/** (gameio; Workshop paths come from host `sdk/steam/`)
- **injector/** (`luaopen_GameInjector` / apply)
- **event/**, **optional/**

External pure VM libs in `Mod/deps` (and build-tree staging via `stage_core_vm_deps.cmake`): `lua51DS`, `lua51DS_gengc`, `lua51Original`. These are **not** Host plugins (`plugin_*`): zero DS business logic, no `ds_plugin_module_init`. Missing the selected pure VM lib → **degrade to `game` context** (signature + replace still use embedded Lua). Missing `plugin_core_vm` itself still soft-skips the VM path (optional base).

Design: `docs/superpowers/specs/2026-08-10-core-vm-module-split-design.md`.


### 3.1 Implement `IPlugin` in a module

File pattern: `src/DontStarveInjector/plugins/plugin_my_feature/plugin_my_feature.cpp`

```cpp
#include "core/PluginModuleAbi.hpp"
#include "core/PluginHost.hpp"
#include "core/PluginTypes.hpp"
// + headers for any Injector-exported hook you call

namespace {
using namespace ds::plugin;

// The module carries BEHAVIOR only. Identity, phase, ordering, dependencies and the
// option gate come from the package's modinfo.lua (see §3.4), which the loader
// parses and hands to PluginHost::begin_module_registration.
struct MyFeaturePlugin final : IPlugin {
    // Optional and LAST: runs after the module is mapped and its registration committed,
    // so it can only refuse `load()`. Role/VM/platform conditions belong in modinfo
    // (`requires` / the artifact set); use this only for something no manifest field can
    // express, e.g. an instruction-set requirement.
    bool can_load(const PluginContext &) const override { return true; }
    void load(PluginContext &) override { MyFeatureInstall(); /* fail-fast */ }
    void unload(PluginContext &) override {}
};

MyFeaturePlugin g_my_feature;
} // namespace

DS_PLUGIN_MODULE_EXPORT const char *ds_plugin_module_abi_version() {
    return DS_PLUGIN_ABI_VERSION; // "3"
}

DS_PLUGIN_MODULE_EXPORT bool ds_plugin_module_init(ds::plugin::PluginHost *host) {
    if (!host) return false;
    host->register_plugin(&g_my_feature);
    return true;
}
```

### 3.2 CMake

Use `ds_add_dynamic_plugin` in `src/DontStarveInjector/CMakeLists.txt`:

```cmake
ds_add_dynamic_plugin(plugin_my_feature
    plugins/plugin_my_feature/plugin_my_feature.cpp)
```

Output lands in `$<TARGET_FILE_DIR:Injector>/plugins/plugin_my_feature/plugin_my_feature.<ext>`.
Deploy that folder under the same mod root as the real Injector module (`<mod>/plugins/`). The plugins root is derived from that module dir, so a legacy install whose Injector lives in game `bin64` reads `bin64/plugins/` — the two trees are never scanned together (§11).

Hook entrypoints called from modules must be exported from Injector
(`DONTSTARVEINJECTOR_GAME_API` / `DS_PLUGIN_HOST_API`).

### 3.3 No static registry

There is no C++ registration list: every package — business feature, `core.vm`,
external pack — is one `modinfo.lua` beside its package root, and the host builds the
order from those manifests. Adding a plugin therefore means adding a package directory,
never an entry in `Inject()`:

```text
scan_builtin_plugin_packages  // plugin_*/modinfo.lua -> candidates
resolve_startup               // one frozen order (deps, priorities, gates)
activate_native(EarlyNative)   // core.vm bootstraps here; other modules map at their phase
```

### 3.3.1 ConfigView / option schema (SSOT)

EarlyNative resolve uses a **schema-driven `ConfigView`**, not a hand-maintained
field list on `GameJitModConfig`. See **§12 ConfigView SSOT** for the full model.

**D5 (option export):** Author packaged-feature widgets on that package's
`configuration_options` + `host_gate`. Built-in: `tools/bake_plugin_options.lua`
projects those rows into parent `Mod/modinfo.lua`. External: the marked pack's
own `modinfo`; Host binds `config_modname`. L0 / core.vm / flat-Lua /
C-only-without-modinfo widgets stay hand-authored on parent.

### 3.4 Dual-face native + Lua (package layout)

Dual-face features live as a **DST mini-mod package** under one directory, not as a flat
`Mod/plugins/<face>.lua` next to a loose DLL.

1. Create `src/DontStarveInjector/plugins/plugin_<stem>/` for the native MODULE
   (`ds_add_dynamic_plugin`) plus package Lua sources.
2. Add a `modinfo.lua` — **the package's only manifest**, and the same fields mean
   the same thing on both faces:
   - `plugin_id`, `version` — identity (injected into the native projection).
   - `phases` — one list for both hosts: the Lua host runs the Lua phases, the
     native host runs `EarlyNative`. A package with a module must list
     `"EarlyNative"`; a name neither host implements is a parse error.
   - `priority` — one ordering number for both faces; a package with a module must
     be integer-representable (no silent fallback).
   - `support_reload` — one flag for both faces.
   - `requires` — one declarative gate evaluated by both hosts, with exactly two
     keys: `is_client` (the process role, fixed for the process) and `has_luajit`
     (never frozen by the plan — a runtime VM switch is legal, so each state's gate
     compares against that state's own VM). The platform is **not** a key: it is the
     artifact set the package ships (a package whose module this platform does not
     build has its native phases pruned by the scan), and a Lua face that needs a
     platform-only export guards itself. `is_mastersim` is not a key either — no
     package declares it and a `when`/`can_load` predicate reads
     `TheWorld.ismastersim` directly.
   - the option gate — always derived from the package's own
     `configuration_options` `host_gate` rows, so "turn this option off" means the
     same thing on both faces. There is no per-face gate override.
   - `depends`/`soft_depends` (top level) — the Lua id space;
     `native.depends`/`soft_depends`/`conflicts` — the native id space;
     `native.requires_services`/`soft_requires_services` — service deps (no Lua
     counterpart). `ds_plugin_modinfo_tool reserve` rejects an id in the wrong
     space.
   - `when`/`can_load` — escape hatch for a dynamic predicate; every condition the
     `requires` table can state is expected to live there instead.
   DST engine fields are required for external packs.
   `modmain.lua` (+ optional `scripts/`) is the Lua entry, run as a lifecycle
   script with `local ctx = ...`.
3. **No registry edit needed**: the Injector scans `plugin_*/` itself
   (`scan_builtin_plugin_packages`) — nothing in Lua lists packages, and a package
   absent from this platform never enters the plan.
4. Keep identity in that single file. `ds_add_dynamic_plugin` stages the manifest
   next to the module (appending `plugin_build_config = "<config>"` to the
   installed copy only), `ds_plugin_modinfo_tool` reads it for the release
   catalogue and for the built-in identity reservation
   (`generated/BuiltinPluginIdentities.inc`), and `DynamicPluginLoader` refuses a
   module whose manifest is missing, unparsable or has no native face.
5. **Do not** add a flat dual-face face at `Mod/plugins/<face>.lua` or park business
   scripts only under `Mod/scripts/` — they belong in the package directory.
6. **Windows-only native module** (e.g. `plugin_render_shadow`, which needs the
   ANGLE/GLES stage) is not built or installed off Windows, so its package dir is
   absent there and discovery never lists it. The platform is therefore the
   **artifact set**, not a manifest key: `requires` has no `is_windows`.
   If such a package also ships a Lua face that calls its platform-only exports, the
   face guards itself (`if jit == nil or jit.os ~= "Windows" then return end`) — the
   scan can only prune the *native* phase, and `modinfo.when` cannot express a
   platform either, because a manifest cannot read the host platform.

   Deploy note: `tools/deploy_mod.py` prunes `plugins/` entries the source tree no
   longer ships (whole package dirs plus `.lua`/`.pkg` files), so a platform change
   does not leave a foreign package behind in a live mod folder. It never touches
   anything outside `plugins/` and never touches `update_pending/`.

Deployed / staged shape:

```text
plugins/plugin_save_fork/
  plugin_save_fork.dll
  modinfo.lua
  modmain.lua
  scripts/fork_save.lua
```

Host treats one logical `plugin_id`; native EarlyNative completes before Lua
`AfterModMain` when both faces exist.

Example: `network.rpc` / `save.fork` — see §7.

### 3.5 Do **not** call feature entrypoints from trunks

`Inject()`, `LoadGameModConfig`, and `modmain._M:Main` must not call feature symbols directly. L-F (`plugin_trunk_surface`) fails if they do. Route side effects through `load()`.

---

## 4. How to add a Lua plugin

### 4.1 Create the package

Every Lua face lives in a package directory with its own `modinfo.lua`; there is no
flat `Mod/plugins/<name>.lua` form any more (that path is not scanned, and the old Lua
registry that listed them is gone).

**Lua-only package** (no module this round) — `plugins/plugin_my_feature/`:

```lua
-- modinfo.lua — the package's only manifest
name = "My Feature"                 -- DST display fields are required for external packs
description = "…"
version = "1.0.0"
plugin_id = "my.feature"
phases = { "AfterModMain" }         -- default when omitted
priority = 60
support_reload = false              -- sticky unless explicitly reloadable
depends = {}                        -- package id space (may name a Lua-only package)
conflicts = {}
requires = { has_luajit = true }    -- the only role keys: is_client / has_luajit
configuration_options = {
    -- One gate for both faces: `host_gate = true` puts the key in the all_of set, so the
    -- package is not loaded at all when the user leaves it off.
    { name = "EnableMyFeature", default = false, host_gate = true },
}
-- Optional, and only for a Lua face: a dynamic predicate restored from this file's own
-- source bytes and run in the game VM. It sees the package `ctx` (is_client / is_windows /
-- has_luajit / injector / config) and the engine globals the face's env has.
-- when = function(ctx) return TheWorld ~= nil and TheWorld.ismastersim end
```

```lua
-- modmain.lua — the Lua face; runs once per lua_State, after this package's native face
-- (if any) in that phase. `local ctx = ...` is the package context.
local ctx = ...
-- A `false` config value is a value, not "missing": compare against nil, not truthiness.
if GetModConfigData("EnableMyFeature") == false then
    return
end
modimport("scripts/my_feature")     -- relative to the package root
```

`host_gate` decides whether a row is a switch at all:

| Row | Effect |
|---|---|
| `host_gate = true` or `"all_of"` | the key joins the `all_of` set — the package is loaded only while **every** such key is on |
| `host_gate = "any_of"` | the key joins the `any_of` set — the package is loaded while **any** such key is on |
| no `host_gate` (or `false`) | display-only: the row carries a value the face may read, and it never gates the package |

So the gate and the face's own read are not redundant: a gate key whose resolved value is off
means the face is never scheduled at all (no `modmain.lua` run), while a display-only row
still reaches the face through `GetModConfigData`. A package with a native face must give a
gated row a scalar `default` — the host has to be able to read it before any code runs.

**Dual-face package** adds the native MODULE next to those files and a `native = { … }`
table; see §3.4.

### 4.2 Nothing to register in Lua

**Dual-face packages are discovered by the Injector, not listed anywhere.** C++
(`scan_builtin_plugin_packages`) walks the single plugin root, parses each
`plugin_*/modinfo.lua`, resolves the phase plan against what the package ships (its
`modmain.lua`, its current-platform module) and registers a `PluginPackageSpec`. A
package absent from this platform never enters the plan, and a broken manifest is
reported (`[plugin-package] rejected: …`) without taking the others down.

There is no Lua registry, no `GameInjector.DS_LUAJIT_list_plugin_packages` and no
`load_package`: `Mod/plugins/package_load.lua` is a single `run_lua_face` runner that
core.vm replays for each Lua face the plan schedules. A package that is not in the plan
(not built here, not enabled, gated off, or failed) is never loaded, and nothing in Lua
can add one.

A Lua face's own reads are the package's `configuration_options` values: the runner gives
the env a `GetModConfigData` bound to the owner's frozen view, which falls back to the
parent env's engine reader for the UI-only rows a package may consult (`EnabledJIT` is a
hand-written `Mod/modinfo.lua` row, not a package row, so it is read that way).

### 4.3 Runtime wiring (already in modmain)

`modmain` hands the C++ host the owner environments of this state
(`GameLuaInjector._dispatch_plugin_modmain(owner_envs)`); the host decides order,
gates and configuration. Do not re-hard-wire `modimport` of feature scripts in `_M:Main`.

`scripts/luajit_surface.lua` owns the capability template: `Surface:capabilities()` is built
once at the end of `prepare_shared` (modules + package overlay + real registry + the
private-root `GameInjector`/`GameLuaInjector`), and at most two shared bundles are built from
it — `declared` (a `luajit_compatible` mod, or a mod shipping an external
`luajit_plugin_pack`; LuaJIT surface only) and `installer` (this mod; same surface + real
registry + injector tables). Every env of a layer references the same containers, `GLOBAL`
proxy, package overlay, jit.* loader and `rawget`/`rawset` wrappers; the DST env table stays
per mod because it owns MODROOT/modinfo/Add*PostInit. Every Lua face runs in a thin package
env whose parent is the phase's env: the state's installer env for a built-in package
(`AfterModMain`), the framework env at `AfterLuaBridge`, and the owning mod's env for an
external pack (pack owners are granted `declared`). The package env adds MODROOT/`modimport`/
the resolved config and the host-deferred engine hooks; everything else — `require`, the
package overlay, `GLOBAL`, the `rawget`/`rawset` wrappers — comes from that parent, so a
built-in face can `require("jit.opt")` exactly as it did before the C++ host took the order.
External packs share the host's `GLOBAL`/wrappers, while the injector tables are still
granted explicitly on the discovery api. On a stock PUC state only the installer injector slice exists (no proxy, no
LuaJIT surface); ordinary mods take `scrub_env` (stock base).

### 4.4 `ctx` fields used by existing plugins

| Field | Meaning |
|---|---|
| `has_luajit` | LuaJIT VM active |
| `is_client` / `is_windows` | process role / build platform (facts; predicates may read them) |
| `injector` | `GameInjector` / `DS_LUAJIT_*` surface (external packs get it from the host grant) |
| `game_lua_injector` | `GameLuaInjector` framework table (same grant) |
| `config` | function or table of option values |
| `encrypted_mod_manager` / `frostxx_mods` | filled by `jit.tailcall` for `jit.runtime` |

---

## 5. Option rules

Enablement is decided by the host (option gate + `requires`), and only a Lua face adds
`when`/`can_load` on top. Off or gated → `Disabled`, not an error: no `load()` runs and no
event is a failure.

### Native (`OptionRule` in `PluginTypes.hpp`)

| Kind | Meaning |
|---|---|
| `AlwaysOn` | No options gate (still subject to `can_load`) |
| `AllOf` | Every key in `keys` is “on” |
| `AnyOf` | Any key in `keys` is “on” |
| `StringNeq` | `pred_key` string ≠ `pred_expected` |
| `StringEq` | `pred_key` string == `pred_expected` |

“On” for bool-ish keys (`is_bool_on`): `true`, non-zero number, string not empty/`off`/`false`/`0`.

### Which gate applies to which face

| Check | Native face | Lua face |
|---|---|---|
| option gate (`host_gate` rows) | yes, at plan time (the config is frozen, so a later re-check could only repeat it) | same rows, same decision — one gate for both faces |
| `requires` | yes — `is_client` at plan time, `has_luajit` at every phase against that state's VM | the host has already decided; a Lua face never re-reads `requires` |
| `when` / `can_load` | **no** — a manifest predicate is never run before mapping a module | yes, `can_load` then `when`, under `pcall` |
| `IPlugin::can_load` | yes, but **after** the module is mapped and registered | — |
| `native.depends` / `requires_services` | yes, before mapping | — |

Consequence worth knowing before you write a manifest: `when` cannot restrict a native
face. To restrict *when a module may map*, state the condition in `requires` (process
role / VM) or in the option gate (user option); to restrict *what the module does once
mapped*, use `IPlugin::can_load`.

### Lua (no option-rule table any more)

A Lua face no longer declares an `options = { all_of = … }` table. Its gate is the
package's own `configuration_options` `host_gate` rows, projected by
`core/PluginModinfo.cpp` into the cascade and evaluated once by C++ against that owner's
resolved view (`all_of` / `any_of` / AlwaysOn) — the same rows the native face uses, so
turning an option off means the same thing on both faces. `when`/`can_load` remain the
dynamic escape hatch and run inside `run_lua_face` (`can_load` first, then `when`).

`modinfo` `disabled_by` is **already resolved** before Host sees values; Host does not reimplement it.

String enums (profiler/tracy) should use explicit predicates or `any_of` with `is_bool_on` semantics, not raw Lua truthiness alone.

---

## 6. Inventory: depends / conflicts / priority

Current registration (code). Spec inventory may list future rows (e.g. `steam.workshop`); only rows below are live.

### 6.1 Native (dynamic modules under `plugins/`)

| id | Module | Gate / options | Phase | priority | depends | conflicts | Role (`requires` unless noted) |
|---|---|---|---|---:|---|---|---|
| `core.vm` | `plugin_core_vm` | AlwaysOn | EarlyNative | 10 | — | — | always (optional module; missing ⇒ soft skip VM) |
| `render.vbpool` | `plugin_render_vbpool` | `all_of` `EnableVBPool` | EarlyNative | 36 | soft: `render.angle` | — | client (built on Windows only) |
| `render.shadow` | `plugin_render_shadow` | AlwaysOn native; Lua applies `ShadowSunDrive` | EarlyNative + AfterModMain | 35 | — | — | client (built on Windows only) |
| `render.angle` | `plugin_render_angle` | `AlwaysOn` (`AngleBackend` is a parameter) | EarlyNative | 30 | — | — | client (built on Windows only) |
| `network.rpc` | `plugin_network_rpc` | `all_of` `NetworkOpt` | EarlyNative | 40 | — | — | always |
| `network.stats` | `plugin_network_stats` | `all_of` `EnableClientPing` | EarlyNative | 42 | — | — | x86-64 only (`IPlugin::can_load`; anchor/decode failure ⇒ disabled) |
| `network.sim` | `plugin_network_sim` | `all_of` `EnableNetSim` | EarlyNative | 60 | — | — | client + `has_luajit` (built on Windows only; anchors are Win addresses) |
| `save.fork` | `plugin_save_fork` | `all_of` `EnableForkSave` | EarlyNative | 60 | — | — | `has_luajit` + dedicated server |
| `sim.lagcomp` | `plugin_sim_lagcomp` | `all_of` `EnableLagCompensation` | EarlyNative | 60 | — | — | dedicated server + `has_luajit` (built on Windows only); degrades without core.vm context |
| `debug.profiler` | `plugin_debug_profiler` | `any_of` on its four rows (native face) | EarlyNative | 20 | — | — | `has_luajit` |
| `plugin.manager` | `plugin_manager` | AlwaysOn | EarlyNative | 50 | — | — | always (optional DLL; missing ⇒ no package manager and no boot check; inject + other plugins continue) |
| `debug.dummy` | `plugin_dummy` | AlwaysOn | EarlyNative | 1000 | — | — | always |

### 6.2 Lua faces (declared in each package's own manifest)

| id | Options | priority | depends | soft_depends | conflicts | `requires` |
|---|---|---:|---|---|---|---|
| `jit.tailcall` | `always` | 10 | — | — | — | `has_luajit` |
| `debug.profiler` | `any_of` EnableProfiler, EnableTracy, DisableForceFullGC, EnableFrameGC | 20 | — | — | — | `has_luajit` |
| `network.rpc` | `all_of` NetworkOpt | 40 | — | — | — | — |
| `network.stats` | `all_of` EnableClientPing | 42 | — | — | — | — |
| `network.entity` | `option` NetworkOptEntity (Lua face reads it; no native face) | 40 | **`network.rpc`** | — | — | — |
| `fps.render` | `option` TargetRenderFPS | 50 | — | — | — | — (Win-only build; face guards `jit.os`) |
| `save.fork` | `all_of` EnableForkSave | 60 | — | — | — | `has_luajit` + `is_client = false` |
| `sim.lagcomp` | `all_of` EnableLagCompensation | 60 | — | — | — | `has_luajit` + `is_client = false` (Win-only build) |
| `network.sim` | `all_of` EnableNetSim | 60 | — | — | — | `has_luajit` + `is_client = true` (Win-only build) |
| `jit.runtime` | `always` | 70 | — | `jit.tailcall`, `debug.profiler` | — | `has_luajit` |

There is no `when` column: no shipped package declares one. A package that needs a
dynamic condition adds `when`/`can_load`, and that predicate only ever gates its Lua
face (§5).

**Hard depends encoded:** only `network.entity` → `network.rpc`.

**Priority bands (AfterModMain):**

| priority | plugins |
|---:|---|
| 10 | `jit.tailcall` (compat.frostxx folded in) |
| 20 | `debug.profiler` (owns former `gc.policy` FullGC/FrameGC) |
| 40 | `network.rpc` (Lua), `network.entity`, `network.stats` |
| 50 | `fps.render` |
| 60 | `sim.lagcomp`, `network.sim`, `save.fork` |
| 70 | `jit.runtime` (last among jit-related) |

No production `conflicts` entries today; the host still enforces conflicts if you add them (both Enabled → both `Failed` / `Conflict`).

---

## 7. Examples in-tree

### `save.fork` (package dual-face + dedicated gate)

- Package: `plugins/plugin_save_fork/` (`modinfo` + `modmain` + `scripts/fork_save.lua` + native MODULE)
- Discovery: `plugins/plugin_save_fork/modinfo.lua` (§4.2) — nothing lists it
- Options: `EnableForkSave` (the package row; the UI line is generated into `Mod/modinfo.lua`)
- Role gate: `requires = { has_luajit = true, is_client = false }` — no `when`
- `modmain`: `AddGamePostInit` → `modimport("scripts/fork_save")` under package rebind
- Priority 60; sticky unload

### `network.rpc` + `network.entity` (package dual-face + hard dep)

- Native + Lua package: `plugins/plugin_network_rpc/` → EarlyNative when `NetworkOpt`;
  its own `modmain.lua` is the Lua face at priority 40 (the host runs it after the
  package's native face in that phase)
- Lua-only peer: `plugins/plugin_network_entity/` — `depends = { "network.rpc" }`; its Lua face returns
  early when `NetworkOptEntity == false`
- Entity on + rpc off → `MissingHardDep`, entity `load` not called

### `render.vbpool` / `render.angle` / `render.shadow`

- VBPool: `plugin_render_vbpool` — `EnableVBPool` + `requires.is_client` (Windows-only build) → `DS_LUAJIT_set_vbpool_enabled(true)`.
  This package has no Lua face (`modmain.lua`), so the option gates the native face only.
  Soft dep `render.angle` + priority 36: GL 入口点从**引擎自身的 `libGLESv2.dll` IAT 槽**读取（`render.angle` 重绑后的活动渲染器；auto 时即游戏自带 ANGLE），
  不再用 `GetModuleHandleA("libGLESv2.dll")`（那总是游戏自带模块，重绑后其上下文不活动，池调用会静默失效 → 花屏）。
- Angle: `plugin_render_angle` — AlwaysOn + `requires.is_client` (Windows-only build) → `InitGameOpenGl()` (backend string resolved through the cascade as `AngleBackend`)
- Shadow: `plugin_render_shadow` — native AlwaysOn EarlyNative maps exports; Lua AfterModMain (`Mod/plugins/plugin_render_shadow/`) calls `DS_LUAJIT_shadow_set_enabled` / `_set_length_boost` / `_set_state`. Hook installs on enable, before first in-world `GenerateVB`. Options: `ShadowSunDrive` (bool, default false), `ShadowLengthBoost` (0.5–2.0, default 1.0).
  剪影批（`ShadowSilhouetteBatch`）的 GL 入口点同样经 `util/engine_gles.hpp` 从**引擎 IAT 槽**确定活动渲染器模块（`silhouette live GL module=<...>` 日志），只在 IAT 不可用时回退旧的 `ds_*` → `libGLESv2` 名字探测。

### `debug.profiler` (package dual-face: Tracy + FullGC + FrameGC)

- Package: `plugins/plugin_debug_profiler/` → `requires = { has_luajit = true }`, gate
  `any_of` on its four rows; EarlyNative so exports stay mapped when staged
- Lua face: the package's own `modmain.lua` — AfterModMain priority 20 (before `jit.runtime`)
- Owns: `DS_LUAJIT_replace_profiler_api`, `DS_LUAJIT_enable_tracy`, `DS_LUAJIT_enable_framegc`, `DS_LUAJIT_disable_fullgc`, `lj_gc_fullgc_external`
- Options: `EnableProfiler`, `EnableTracy`, `DisableForceFullGC`, `EnableFrameGC` (modinfo keys unchanged; GenGC still disables FullGC/FrameGC via `disabled_by`)
- The former separate `gc.policy` Lua plugin is merged here (that script is gone)
- Soft peers: missing the `plugin_debug_profiler` module → inject continues; GameInjector trampolines no-op; `core.vm` fullgc forwarder calls `oldfn`
- Soft peers: missing `plugin_core_vm` → FrameGC / lua_gc path degrades; profiler DLL still loads
- **L0 has no fullgc reverse dep** (`ds_core_vm_fullgc_*` removed)

### `modworldgenmain.lua`（世界生成阶段隐藏 jit）

- `scripts/mods.lua:579` 的 worldgen 状态只加载 `modworldgenmain.lua`，`modmain` 里的环境交接不会在那里执行 → 若不管，该状态里 `jit`/`ffi` 是暴露的（隐藏本身由 surface 的声明式授权无条件完成，没有开关）。
- 加密模组加载器（风雪/daxsg 家族）会探测 `require("jit")`：取到就走进坏路径（其字节码 VM 报 `attempt to index local 'K'` 或死循环 `lj_BC_TGETV`），把 worldgen 状态带坏（地表世界生成卡在海洋 pass）。
- 本模组在 `Mod/modworldgenmain.lua` 里补一次同样的交接（`scripts/env` + `scripts/luajit_env_bootstrap`）：surface 捕获后共享 `GLOBAL`/`package`/registry 里不再有 `jit`；只作用于**真正的世界生成状态**（`WORLDGEN_MAIN` 由 `scripts/worldgen_main.lua` 在 `ModManager:LoadMods(true)` 前设置，客户端前端/自定义界面等加载路径没有它 → 不受影响）。隐藏是无条件的（声明 `luajit_compatible` 的 mod 才被授予），没有开关；本模组 env 里白名单外的名字一律走 `GLOBAL`。


---

## 8. Testing

| Gate | What | How |
|---|---|---|
| **L-A** Host graph | topo, soft/hard deps, conflict, cycle, phase barrier, priority, sticky unload, per-state `has_luajit` gate | `ctest -R plugin_host_graph --output-on-failure` |
| **L-B** Option rules | all_of / any_of / shorthand / string eq·neq / when | `ctest -R plugin_option_rules --output-on-failure` |
| **ConfigView build** | resolved cascade → schema defaults; Host enable matrix | `ctest -R "config_view_build\|plugin_config_bridge\|config_schema" --output-on-failure` |
| **L-C / L-E** Lua faces | runner env/predicates/imports, dispatch, mapping per phase, config-view fallback | `ctest -R "plugin_package_load\|plugin_dynamic_loader" --output-on-failure` |
| **deploy** | stale `plugins/` pruning, packaged twins, skip rules | `ctest -R plugin_deploy_mod --output-on-failure` |
| **L-D** regressions | `fork_save_lua`, pool / VM name tests as applicable | `ctest -R fork_save_lua --output-on-failure` |
| **L-D0** Dynamic loader | empty dir, noise file, bad library isolation | `ctest -R plugin_dynamic_loader --output-on-failure` |
| **L-F** trunk surface | no feature entrypoints in Inject / LoadGameModConfig / modmain | `ctest -R plugin_trunk_surface --output-on-failure` (`tests/plugin/check_trunk_surface.py`) |
| **L-G** dedicated sim pause | injector + plugins load → world ready → stable pause | `ctest -R plugin_dedicated_sim_pause` — skips without `DST_GAME_DIR`; require game for DoD (`tests/plugin_server/`) |
| **L-H** game test harness | inject mod into `mods/<folder>` → force-enable from env → match stdout/log files → always clean the folder; fixture: `modmain` indexes a nil object (`local t = nil; GLOBAL.print(t.test)`) → `MOD ERROR` + `attempt to index local 't' (a nil value)` → engine handles the failed load: `Disabling <mod> because it had an error.` (current build: mod disabled, startup continues) or the engine-VM startup abort (`Error loading main.lua` / `Error during game initialization!`); the process is not required to exit (the engine retries instead of terminating) | `ctest -R harness_unit` (stdlib-only helpers, no game) / `ctest -R game_mod_throw_abort` — SKIP without a real CMake `GAME_DIR`, FAIL (exit 1) with `DS_REQUIRE_GAME=1` (`tests/harness/`, `tests/game_mods/`) |

Unit binaries for the Host graph/options use manifest-compatible package stand-ins (`register_test_package`) rather than the shipped modules, which pull Frida / game hooks.

### 8.1 C++ test binaries (doctest)

Each `tests/**/*.cpp` stays one executable, but its scenarios are doctest
`TEST_CASE`s named `<file stem>/<scenario>` and all executables share one runner
(`tests/support/doctest_main.cpp`, linked as `ds_test_doctest`). Two executables
keep their own `main` because they own a process protocol:
`test_plugin_process_lock` (`--hold-lock <dir> <ms>` child mode, and the parent
re-spawns itself via `argv[0]`) and `test_elf_plt_symbols` (four positional
library paths, doctest options may follow them).

- Assertions: `REQUIRE` ends the current case, `CHECK` keeps collecting,
  `REQUIRE_MESSAGE` / `CHECK_MESSAGE` attach a message. Use the form that names
  the check instead of the single generic one — `REQUIRE_EQ` / `_NE` / `_LT` /
  `_LE` / `_GT` / `_GE` for a comparison, `REQUIRE_FALSE` / `CHECK_FALSE` for a
  negated condition, `FAIL` / `FAIL_CHECK` for "must never happen". The report
  then names the operation (`REQUIRE_EQ( 3, 2 )`) and the operands stay
  independent of operator precedence inside the macro. Keep plain `REQUIRE` for a
  boolean-returning call or a helper predicate, and remember that
  `x == true/false` stays a comparison (`int == true` means `== 1`, not `!= 0`).
  doctest has no `*_EQ_MESSAGE`: keep the message with
  `{ INFO("why it matters"); REQUIRE_EQ(a, b); }` — the block scopes `INFO` to
  that one check.
- doctest rejects a top-level `&&` / `||` inside an assertion ("Expression Too
  Complex Please Rewrite As Binary Comparison") — split it into one assertion per
  condition.
- A case cannot rely on cleanup that runs *after* an assertion, and `ctest` must
  not depend on execution order: restore environment variables, plugin roots,
  DLL search roots, global function pointers, temp dirs and handles with local
  RAII (`std::jthread` for a joined helper thread). Never assert from a C
  callback, a `noexcept` function or a thread entry point — record the result
  and assert it in the case body.
- List / filter: `tests/<Config>/test_<name>.exe --list-test-cases`,
  `--test-case=test_<name>/<scenario>`, `--test-case-exclude=…`.
- `no-breaks` defaults to on (a failing assertion unwinds instead of raising a
  debugger breakpoint that would stall an attached-debugger run);
  `--no-breaks=false` restores the breakpoint.
- Quick gate: `ctest -j 8 -LE "^(game|game_signatures)$"` skips every test that
  launches the game and every platform signature gate, and keeps the offline
  harness units in the run.
- Scheduling: `ctest -j N` runs one process per executable, so doctest cases run
  serially *inside* a binary. Resource locks are per ctest process and only
  serialize tests that share a resource: `dst_game_server` (real game install,
  injected files/Mod tree, save environment), `ds_relocation_log`
  (`tests/<Config>/FunctionRelocation.log`, path derived from the main module),
  `ds_signature_tool_log` (the signature tools' rotating log). Unrelated tests
  keep running concurrently.

When adding a plugin:

1. Unit: option rule + resolve status (on → Loaded, off → Disabled, hard dep down → Failed).
2. Dual-face: native and Lua ids aligned; L-E matrix row for each option combo that changes enablement.
3. Keep L-F green — no new hard-wires in trunks.
4. Prefer clang++ unit tests + lua/python gates; full Injector rebuild only when native symbols change.

---

## 9. Checklist: new feature as plugin

1. Author widgets on package `configuration_options` + `host_gate` (D5 authoring SSOT). Built-in bake projects into parent; do not hand-copy plugin rows.
2. **Native hooks needed at inject time?** → dynamic module under
   `src/DontStarveInjector/plugins/plugin_<stem>/` + `ds_add_dynamic_plugin`.
   Do **not** register option schema in `ds_plugin_module_init` any more: the
   cascade reads the package's own `configuration_options` rows through
   `register_package_options()` before any module is mapped. **Do not** add a new
   field on `GameJitModConfig`.
3. **Dual-face / Lua + game API?** → package layout:
   - `modinfo.lua` (shared fields + `native = { … }`) + `modmain.lua` (+ `scripts/`)
     next to the native sources
   - no Lua registry edit — C++ discovery finds the package (§4.2)
   - `ds_plugin_modinfo_tool inspect <modinfo.lua>` prints the id/version/native/ABI
     the loader and the release generator will see
4. **Lua-only (no native MODULE this round)?** → a package too: same
   `modinfo.lua` + `modmain.lua`, no `native` table (`plugin_jit_runtime`, …).
5. Set `plugin_id`, `version`, `configuration_options` (`host_gate` rows),
   `depends` / `soft_depends` / `conflicts`, `priority`, and — only if the package
   must be barred by process role or VM — `requires = { is_client = …, has_luajit = … }`.
   Do **not** write `is_windows` or `is_mastersim`: the platform is the artifact set,
   and a mastersim-only behaviour belongs in `when` (`TheWorld.ismastersim`). The
   native face repeats only the id/service subset it needs under `native`.
6. Implement `modmain.lua` only; leave `unload` out unless `support_reload = true`.
7. Do not edit `Inject()` / `LoadGameModConfig` / `_M:Main` feature lists beyond host calls already present: a package is discovered from its `modinfo.lua`, never registered in C++.
8. Extend L-A/L-B/L-C/L-E as appropriate; run L-F; L-G when game binary available; identity gate for dual-face packages.

---

## 10. Key source paths

| Path | Role |
|---|---|
| `src/DontStarveInjector/core/PluginHost.*` | The one plan: candidates, gates, order, activation, state dispatch, per-registry latches |
| `src/DontStarveInjector/core/PluginOptionRules.*` | Option evaluation |
| `src/DontStarveInjector/core/PluginTypes.hpp` | Phases, status, manifest, `IPlugin`, `ConfigView` |
| `src/DontStarveInjector/core/ConfigSchema.*` | `OptionSchemaEntry`, coerce, `BuildCascadeSchema` (L0 identity + VM trio + `AngleBackend`) |
| `src/DontStarveInjector/core/PluginConfigBridge.*` | `BuildConfigView` (resolved cascade + schema defaults) |
| `src/DontStarveInjector/core/PluginPackages.*` | `scan_builtin_plugin_packages` + `register_package_options` (manifest rows into the cascade) |
| `src/DontStarveInjector/config/CascadeEngine.cpp` | `apply_partial`: source mask, coerce, unknown-key ignore |
| `src/DontStarveInjector/core/PluginModuleAbi.hpp` | Dynamic module C ABI (`ds_plugin_module_init`) |
| `src/DontStarveInjector/core/DynamicPluginLoader.*` | Scan / load / isolate dynamic modules |
| `src/DontStarveInjector/core/CoreVmBootstrap.*` | Optional load of `plugin_core_vm` + `ds_core_vm_run_signature_and_replace` |
| `src/DontStarveInjector/plugins/plugin_core_vm/` | Optional `core.vm` package: `signature_load` / `game` / `io` / `injector` / `event` / `optional` + pure VM deps stage; fullgc forwarder only |
| `src/DontStarveInjector/plugins/plugin_debug_profiler/` | Optional `debug.profiler` (Tracy / FullGC / FrameGC) |
| `src/DontStarveInjector/plugins/plugin_manager/` | Optional `plugin.manager` (channel/pin download + one background boot check; soft-absent) |
| `src/DontStarveInjector/plugins/plugin_*/` | Dynamic native feature modules (rpc/sim/vbpool/angle/fork/lagcomp/dummy/…) |
| `src/DontStarveInjector/core/PluginPendingUpdates.*` | L0 pre-load `plugins/update_pending/` moves (no manager needed) |
| `src/DontStarveInjector/core/PluginProcessLock.*` | L0 cross-process lock over a shared `plugins/` tree (pending moves + manager apply) |
| `Mod/plugins/package_load.lua` | The one Lua entry runner (`run_lua_face`, embedded into core.vm) |
| `tools/deploy_mod.py` | Dev deploy: per-file copy + `plugins/` pruning of entries this tree no longer ships |
| `Mod/plugins/plugin_*/` | Installed packages (`modinfo.lua`, `modmain.lua`, `scripts/`, module) |
| `src/DontStarveInjector/core/PluginModinfo.*` | The one manifest parser (`parse_plugin_modinfo`) |
| `tools/plugin_modinfo.cpp` | `ds_plugin_modinfo_tool`: `inspect` / `reserve` over that parser |
| `tools/gen_plugins_manifest.py` | Platform catalogues (`plugin-assets.json`) + package zips (module + modinfo + Lua face) |
| `Mod/modmain.lua` | AfterModMain host call site |
| `tests/plugin/*` | L-A/B/C/E/F + `test_config_view_build` / `test_config_schema` |
| `tests/plugin_server/*` | L-G (+ `--scenario present\|absent\|vm_disabled`) |
| `docs/superpowers/specs/2026-08-03-plugin-architecture-design.md` | Full architecture (D3: AlwaysEnableMod + VM path *gate* remain L0) |
| `docs/superpowers/specs/2026-08-04-core-vm-plugin-design.md` | Optional core.vm (VM **implementation** ownership) |
| `docs/superpowers/specs/2026-08-10-core-vm-module-split-design.md` | Package-internal modules + pure VM overlays (not Host plugins) |
| `docs/superpowers/specs/2026-08-04-debug-profiler-plugin-design.md` | `debug.profiler` owns Tracy + FullGC + FrameGC |
| `docs/superpowers/specs/2026-08-04-gamejitmodconfig-pluginization-design.md` | ConfigView SSOT design |

## 11. Dynamic modules

A module is mapped by the host when the plan reaches its first native phase — never at
Inject time, so a package that this platform does not build, or whose gate is off, is
never `LoadLibrary`'d.

1. Create `src/DontStarveInjector/plugins/plugin_<name>/plugin_<name>.cpp`
2. Export `ds_plugin_module_init` / optional `ds_plugin_module_abi_version` (see `PluginModuleAbi.hpp`)
3. Register `IPlugin*` with static storage duration
4. Add via `ds_add_dynamic_plugin(...)` in Injector CMake (output `Injector/plugins/`)
5. Deploy under the **same mod root as the real Injector** (`<mod>/plugins/`, sibling of `deps/` and the module).
6. Override the root with `DS_LUAJIT_PLUGIN_DIR` (tests/CI/build-tree runs)

EarlyNative business plugins (`network.rpc`, `render.vbpool`, `render.angle`, …) already ship as dynamic modules; an L0-only capability belongs in Injector L0, not in a plugin list.

### 11.1 Deploy list (JIT recommended)

| Artifact | Location | Required? | Notes |
|----------|----------|-----------|-------|
| Winmm / POSIX stub | **game** `bin64` (Linux: `bin64/lib64/libInjector.so`) | **Yes** (shell) | Thin inject shell only; no business logic |
| Injector (real) | **mod** root (`Injector.dll` / `libInjector.so` / `libInjector.dylib`) | **Yes** | L0 inject + PluginHost + DynamicPluginLoader |
| `plugin_core_vm` | **mod** `plugins/` | **Recommended for JIT** | Optional. Missing ⇒ no Signature/ReplaceLuaModule/`GameInjector`; feature plugins still load |
| `plugin_debug_profiler` | **mod** `plugins/` | **Optional (Tracy/FullGC/FrameGC)** | Independent of core.vm |
| `plugin_manager` | **mod** `plugins/` | **Optional (package manager + boot check)** | Missing ⇒ manual install only, no boot check; UI soft-degrades. See **§13** |
| other `plugin_*` | **mod** `plugins/` | Per feature | `network_*`, `render_*`, `save_fork`, `sim_lagcomp`, `dummy`, … |
| third-party runtime deps | **mod** `deps/` | As needed | Shared DLL/SO search for Injector + plugins. Win client ANGLE: `libGLESv2.dll`, `libEGL.dll`, `vulkan-1.dll` from `3rd/angle/win64/bin` (also staged by `tools/deploy_debug_client.py`) |

Override paths: `DS_LUAJIT_INJECTOR` / `DS_LUAJIT_INJECTOR_DIR` (real Injector); `DS_LUAJIT_PLUGIN_DIR` (plugins). Marker: `data/unsafedata/ds_luajit_injector.path`.

There is exactly **one plugin root** per process: `DS_LUAJIT_PLUGIN_DIR` when it names an existing directory, otherwise `plugins_dir_from_module_dir(injector_module_dir())` — i.e. the tree that supplied the real Injector module. A set-but-invalid override yields no root (it does **not** fall through to the module dir). There is no modmain/config, game-mods or UGC fallback: if the resolved module has no `plugins/` sibling, the runtime reports "no plugin root" instead of loading plugins from another install. This is what keeps a dev `DS_LUAJIT_INJECTOR=<repo>/Mod/Injector.dll` from running the game's Workshop plugins (or vice versa). `default_plugin_search_dirs()` therefore returns zero or one path; `core.vm` mapping, the built-in package scan, the signature cache root and the manager inventory all consume the same entry (`DS_LUAJIT_readfile_abs` reads the package files through it); the `MODROOT` hint is only used when no root resolves.

The shell's mod-alias scan (used only when env/marker do not resolve) is equally single-valued for Workshop content: `-ugc_directory` (custom workshop root, `content/322330` appended) **replaces** the Steam default `…/steamapps/workshop/content/322330`; the two are never scanned together.

One copy per plugin stem still wins inside the loader: modules from external enabled packs are deduped against the built-in root (`skipped duplicate module (stem already handled from an earlier root)`), so a pack cannot re-initialize a built-in plugin (host rejects the second registration, `service conflict ds_core_vm_get_game_lua_context`, and unloading that copy crashes with `0xC0000374`).

Boot diagnostics: the shell bootstrap (Winmm / InjectorStub) resets and appends `<game>/data/unsafedata/ds_luajit_boot.log` on every boot — header (time/pid/exe), resolve source + module path, load result, exported-entry result, then the shell's outcome. Useful when a failed inject is invisible (Steam hides stderr). `Mod/install_linux.sh` ends with a `[CHECK]` summary (shell / real module / marker / `ldd`) and offers `install_linux.sh selftest` for a live one-process probe.

`DisableJITWhenServer` (or harness `DS_LUAJIT_FORCE_DISABLE_VM=1`) only skips the VM path; it does **not** skip module mapping. Harness negative path: rename the `plugin_core_vm` module (or its `.pkg` twin) or set `DS_LUAJIT_FORCE_NO_CORE_VM=1`.

Related designs: `docs/superpowers/specs/2026-08-03-dynamic-plugin-skeleton-design.md`, `docs/superpowers/specs/2026-08-04-core-vm-plugin-design.md`.

## 12. ConfigView SSOT (schema-driven options)

`ConfigView` (`unordered_map<string, ConfigValue>`) is the **only runtime truth**
for `PluginHost::resolve` option gates. Business feature options are **not**
typed fields on `GameJitModConfig`.

Design: `docs/superpowers/specs/2026-08-04-gamejitmodconfig-pluginization-design.md`.

### 12.1 Ownership split

| Layer | Owns | Examples |
|---|---|---|
| **L0 core** (typed on `GameJitModConfig`) | Identity + VM / inject gates before plugins | `AlwaysEnableMod`, `DisableJITWhenServer`, `LuaVmType`, `EnabledGenGC`, paths |
| **Schema registry** | Key, type, default, optional `allowed` strings | Registered by L0 seeds + each plugin |
| **Package rows** | The scalar `configuration_options` of every scanned package, projected into the same schema | `NetworkOpt`, `EnableNetSim`, `EnableVBPool`, `AngleBackend` |
| **ConfigView** | Merge result used by Host (and by each external pack's own owner view) | resolved cascade → schema defaults for keys nobody set |

### 12.2 Registering an option (native plugin)

An option is a `configuration_options` row in the package's own `modinfo.lua`:

```lua
configuration_options = {
    { name = "EnableMyFeature", default = false, host_gate = true },
}
```

The module registers nothing: `core/PluginModinfo.cpp` projects the scalar row
(name, type, default, allowed values) and `register_package_options()` puts it into
the cascade with the legacy `ModinfoDefault | SaveFile | EnvOrCmd` mask before any
module is mapped. Preset keys (L0 identity, the VM trio, `AngleBackend`) win; two
packages may share a key only with an identical definition, and a package whose row
differs from an earlier one is rejected whole. Gate the plugin with `host_gate`
(derived from the same rows) — `render.angle` + `AngleBackend` is the parameter-only
case.

The row itself comes from the package's `modinfo.lua` (`configuration_options` /
`host_gate`), which `scan_builtin_plugin_packages` projects into the same cascade schema;
there is no second registration API.

### 12.3 BuildConfigView merge order

```text
modinfo default  → luajit config file → client save / server overrides → env/cmd
  (resolved once, against the schema: preset rows + every package's rows)
  → BuildConfigView fills defaults for keys nobody set
```

Call site in `Inject()` (packages come from their manifests, not from a C++ list):

```cpp
BuildCascadeSchema();                       // L0 / VM trio rows
scan_builtin_plugin_packages(root);         // modinfo -> candidates + scalar rows
refresh_cascade_for_plugins(g_option_schema); // one frozen config
discover_enabled_external_plugins(is_client, this_mod_root);
host.resolve_startup(is_client, is_windows, has_luajit);
host.activate_native(PluginPhase::EarlyNative);  // core.vm bootstraps in this pass
```

### 12.4 Cascade parse (save / modoverrides)

`refresh_cascade_for_plugins(schema)` resolves once against the complete schema
(preset rows + every package's projected rows), and `apply_partial` walks each
source's saved options:

- Known key, source allowed → coerce (Bool / String / Number; String may use `allowed`)
- Invalid present value → error log, keep prior/default
- Nil/absent → skip silently
- Unknown key → ignored (`ignored_unknown`), so a stale key left in a save file by a
  removed option is harmless
- A key whose `allowed_sources` excludes this source → ignored (`ignored_source`)

`allowed_sources` is what keeps a key from being set by a source it should not be:
the package rows keep the legacy `ModinfoDefault | SaveFile | EnvOrCmd` mask, L0
identity keys are `LuajitConfig` only, and the VM trio / `AngleBackend` take all
sources. There is no `business_options` map and no `GameJitModConfig` field per
business key: the resolved view *is* the configuration plugins read.

### 12.5 Plugin-owned types

Enums and feature-local types live **with the plugin**. Example:
`DstAngleBackend` is only under `plugins/plugin_render_angle/`. L0 stores the
string key `AngleBackend`; `GameOpenGl.cpp` converts string → enum at use.

The env/cmd source (`DST_ANGLE_BACKEND`, then `ANGLE_DEFAULT_PLATFORM`) writes the same
string key into the resolved view, not a typed enum; the string → enum conversion happens
where the backend is used.

### 12.6 Shipped business schema (today)

Rows come from the packages that ship them; `AngleBackend` is the one hand-written preset
row (it lives in `Mod/modinfo.lua` and is code-generated into
`ModConfigurationOptions::AngleBackend`, so no package may re-declare it — the bake step
refuses a collision).

| Key | Type | Default | Owner plugin | Gate |
|---|---|---|---|---|
| `NetworkOpt` | Bool | `true` | `network.rpc` | `all_of` |
| `NetworkOptEntity` | Bool | `true` | `network.entity` (Lua only — the face reads it) | `all_of` |
| `EnableClientPing` | Bool | `true` | `network.stats` | `all_of` |
| `EnableNetSim` | Bool | `false` | `network.sim` | `all_of` |
| `EnableVBPool` | Bool | `false` | `render.vbpool` | `all_of` |
| `EnableForkSave` | Bool | `true` | `save.fork` | `all_of` |
| `EnableLagCompensation` | Bool | `false` | `sim.lagcomp` | `all_of` |
| `TargetRenderFPS` | Number | `60` (`60` = off) | `fps.render` | `all_of` |
| `AngleBackend` | String | `auto` (`auto,vulkan,d3d11,d3d9`) | preset (`Mod/modinfo.lua`) | AlwaysOn (parameter) |
| `ShadowSunDrive` / `ShadowSilhouetteBatch` | Bool | `false` | `render.shadow` | none (AlwaysOn); the face reads them |
| `ShadowLengthBoost` | Number | `1.0` (`0.5–2`) | `render.shadow` | none (AlwaysOn) |
| `ShadowHemisphere` | String | `north` (`north,south`) | `render.shadow` | none (AlwaysOn) |
| `EnableProfiler` | String | `off` (`off,fzvp,Gz`) | `debug.profiler` | `any_of` |
| `EnableTracy` | String | `off` (`off,on`) | `debug.profiler` | `any_of` |
| `DisableForceFullGC` | Bool | `true` | `debug.profiler` | `any_of` |
| `EnableFrameGC` | Bool | `true` | `debug.profiler` | `any_of` |

`debug.dummy`, `core.vm`, `plugin.manager` and `network.tick` ship no rows (AlwaysOn).
`EnabledJIT` is a hand-written UI row in `Mod/modinfo.lua`, **not** a package row — a
package Lua face reads it through `GetModConfigData`, and a native face cannot see it at
all (it is not in the schema).

## 13. Plugin install paths and optional `plugin.manager`

Design: `docs/superpowers/specs/2026-08-05-plugin-manager-design.md` (**Accepted** — fully optional / non-core).

**Manual install is first-class.** The optional `plugin.manager` module is pure upside (in-game pin/download). Deleting it must never break Inject, PluginHost, or any business plugin.

### 13.1 Manual install (baseline — no manager required)

| Source | How |
|---|---|
| `{platform}_Mod.zip` | Unpack the monorepo release zip; keep `plugins/` under the **mod** root (not game `bin64/plugins`). `install.bat` (Windows) only copies the inject shell `bin64\windows\Winmm.dll` into game `bin64`; `install_linux.sh` stages the Linux stub + launcher. Injector/plugins/deps ship in place. |
| Per-plugin zip | From the same Release: `plugin_<stem>-<ver>-<platform>.zip` (e.g. `plugin_network_rpc-1.0.0-windows.zip`). Extract the module **and its `modinfo.lua`** (plus the optional `modmain.lua`/`scripts/`) into `plugins/<stem>/`. There is no identity sidecar. |
| `plugins/update_pending/` | Drop replacement modules here when the live DLL is locked. L0 `apply_pending_plugin_updates` runs **before** `LoadLibrary` on every inject — no manager needed. |

Also published for humans and tools: `plugin-assets.json` (`schema_version = 2`; ids, versions, assets, sha256, per-platform `package`/`build_config`, and `abi_version`, which must equal this build's `DS_PLUGIN_ABI_VERSION` — `"3"` today). CI stages `plugins/` via `install(TARGETS … DESTINATION plugins)` so Mod zips include modules even without the manager.

```text
Release assets (manual baseline):
  {platform}_Mod.zip              full mod + shell package + real Injector + plugins/ + deps/
  plugin-assets.json              catalog (schema 2 + module ABI "3")
  plugin_<stem>-<ver>-<platform>.zip   single module package
```

After any manual copy, **restart the game / dedicated process** so DynamicPluginLoader can LoadLibrary the new files. There is no FreeLibrary hot-swap.

### 13.1.1 Workshop layout: modules are published as `<name>.pkg`

Steam updates a Workshop item by applying the item's file delta: it overwrites and deletes the
files the new version lists. A DLL this process has mapped can be neither overwritten nor
deleted (`ERROR 5`), so an item that publishes `Injector.dll` / `deps/*.dll` /
`plugins/<stem>/<stem>.dll` can never finish an update while the game runs — the item stays on
the old version until every process is closed.

`tools/update_workshop_tags.py --push-content` therefore stages every module the game maps
under `<name>.pkg`:

| Published (in the item) | Materialized at boot (same folder) |
|---|---|
| `Injector.dll.pkg` | `Injector.dll` |
| `deps/lua51DS.dll.pkg` | `deps/lua51DS.dll` |
| `plugins/<stem>/<stem>.dll.pkg` | `plugins/<stem>/<stem>.dll` |

- `.pkg` files are never mapped, so Steam can replace them at any time.
- The canonical name is (re)written from its `.pkg` twin immediately before it is opened:
  shell `InjectorBootstrap` (module resolve + `deps/`), `DynamicPluginLoader` (package
  candidates), `CoreVmBootstrap` (`plugin_core_vm`). Shared logic: `core/PackagedModule.hpp`.
- Refresh is decided by PE build stamp (`TimeDateStamp` + `SizeOfImage`): an identical twin is
  not rewritten, and a canonical file another process already mapped is kept — that boot uses
  what is on disk, the same version skew as before this layout.
- A package member the item stops shipping leaves its canonical derivative behind; inside a
  packaged tree `DynamicPluginLoader` drops any module whose `.pkg` twin is gone. A source
  tree has no twins at all, so a developer build is never deleted.
- **Concurrent boots are safe.** Every process stages into its own temp
  (`<name>.ds_materialize_tmp_<pid>_<n>`) and publishes with one atomic replace
  (`MoveFileEx(REPLACE_EXISTING)` on Windows, `rename` elsewhere), so a peer sees either the
  old file or the complete new one — never a missing or half-written module. The exclusive
  create loses cleanly when another process promoted first, a canonical already mapped by a
  peer is left untouched, and a twin captured mid-rewrite is re-read once and refused when the
  copy is incomplete (a truncated PE has sections past EOF). No writer ever truncates a target
  in place: the same rule applies to `update_pending` moves and to `plugin.manager` installs.
- `--no-filter` still uploads the tree as-is (canonical names): dev push only, not
  workshop-safe.
- **Local dev deployment is a copy, never a junction.** A junction
  (`…\workshop\content\322330\3444078585` → repo `Mod/`) let Steam updates, `--push-content`
  staging and the materializer write into the source tree. Instead `cmake --install` ends by
  running `tools/deploy_mod.py`: one-way, per-file, pruning `plugins/` entries this tree
  no longer ships (platform-only packages, retired host scripts), and it also copies
  `bin64/windows/Winmm.dll` into the game `bin64` (what `install.bat` does for a release).
  Target: `-DDS_DEPLOY_MOD_DIR=…` when set, else the Workshop item folder when it exists, else
  `<game>/mods/<DS_DEPLOY_MOD_FOLDER>`. Disable with `-DDS_DEPLOY_AFTER_INSTALL=OFF`.
  `tools/pre_push.py` runs `cmake --build` for the configuration it is about to test *before*
  CTest (`--no-build` skips it) and the same `cmake --install` after the tests pass
  (`--no-deploy` skips it); deploy only warns when it fails — a running game has the modules
  mapped. The build step exists because the gate picks RelWithDebInfo first while a developer
  usually builds Debug: testing the stale tree runs yesterday's generator and verifier (a
  stale `libsignature_updater.so` wrote a `lua_getfuncchunkname` signature pointing at an
  unrelated list walker, which crashed the injected client) with no relation to the sources
  under review.
  Inside a packaged tree (any `<name><module suffix>.pkg` present) every deployed module is
  also written to its published twin: a canonical-only copy is reverted by `materialize`
  (older-stamped twin wins) and a module without a twin is deleted by
  `prune_unpackaged_module`.
- The **release package uses the same layout**: `.github/workflows/release.yaml` (Windows leg)
  runs `tools/pack_payload.py Mod` right before zipping, so `windows_Mod.zip` also ships
  `<name>.pkg`; `install.ps1` accepts either name in its self-check.
  **`cmake --install` itself never renames** — the install rules keep producing canonical
  names (`Injector.dll`, `plugins/<stem>/<stem>.dll`, `deps/*.dll`); packing is the packaging
  tool's job (`tools/pack_payload.py`, shared with the workshop push), so a build-tree
  `cmake --install Mod/` stays a normal dev tree and the materializer is a no-op there.
- **Linux/macOS need none of this.** POSIX lets a mapped file be replaced by `rename()`: the
  running process keeps the old inode and the next start sees the new one (verified in WSL — a
  holder still reports `version()` == 1 after `mv` over the loaded `.so`, a fresh process reads
  2). What must never happen is an **in-place truncating write**: it zeroes the mapped pages and
  the holder dies with `SIGILL` (also verified). Every writer here replaces by rename
  (`PluginPendingUpdates::apply_one`, `PluginApply::copy_file_overwrite`,
  `PackagedModule::materialize`), so Linux/macOS payloads stay canonical
  (`libInjector.so` / `.dylib`) and `dlopen` keeps its plain `$ORIGIN/deps` resolution.

### 13.2 Optional `plugin.manager` (when present)

| Field | Value |
|---|---|
| Logical id | `plugin.manager` |
| Module stem | `plugin_manager` (`plugin_manager.dll` / `.so` / `.dylib`) |
| Phase | EarlyNative, AlwaysOn if loaded, priority 50 |
| Core dependency | **No** |

When the module is staged:

1. **Config** — independent `data/unsafedata/luajit_plugins.json` (override env `DS_LUAJIT_PLUGINS_CONFIG`). Channel (`repo` / `stable|preview` / tag / `follow_latest`), download (`github_base`, `gh_proxy_base`, `prefer_proxy=auto|always|never`, `auto_update_on_boot=true|false`, default **false** — opt in to the automatic boot check; with `false` the manager and its UI work but nothing is fetched or installed at boot), per-id pins, soft `prefer_present` (default empty — never blocks boot). A legacy `download.auto_apply_on_boot` key is ignored (superseded by `auto_update_on_boot`); deleting `plugin_manager.dll` still removes both the UI-driven manager and the boot check.
2. **Download** — GitHub Releases; gh-proxy wrap when direct probe fails (`prefer_proxy=auto`).
3. **Apply** — extract allowlisted files into `plugins/` or `plugins/update_pending/` if locked; set `needs_restart`.
4. **UI** — this mod’s `ModConfigurationScreen` action-bar **Plugin Manager / 插件管理** (all platforms). Full list / channel / pin / apply when exports present.
5. **Boot check (dedicated + client)** — `plugin.manager` itself runs one background check per boot on a detached thread: reload pin config → `fetch_manifest_blocking` → `apply_blocking` → one log line. Off by default: the automatic check only runs when `download.auto_update_on_boot=true` (otherwise it logs `boot check disabled by config` and does no request); never forces a restart.

GameInjector surface (registered only when the module loads): `DS_LUAJIT_plugin_config_path`, `DS_LUAJIT_plugin_manager_status_json`, `DS_LUAJIT_plugin_config_reload`, `DS_LUAJIT_plugin_config_set_json`, `DS_LUAJIT_plugin_pin_set` / `pin_clear`, `DS_LUAJIT_plugin_fetch_manifest`, `DS_LUAJIT_plugin_manifest_json`, `DS_LUAJIT_plugin_plan_apply_json`, `DS_LUAJIT_plugin_apply`, `DS_LUAJIT_plugin_needs_restart`.

Native services (same names, typed, for plugin callers — **not** Lua exports):
`DS_LUAJIT_plugin_config_reload` (`bool(void)`), `DS_LUAJIT_plugin_needs_restart` (`bool(void)`).
The boot check and its helpers stay module-internal (`run_boot_check` → `fetch_manifest_blocking` / `apply_blocking`), so nothing outside the manager can hard-depend on them; each performs HTTP/download **with the manager mutex released**, so `DS_LUAJIT_plugin_manager_status_json` keeps answering (< 100 ms) while a check is in flight. `apply_blocking` returns `true` when nothing failed — an empty plan (“already up to date”) counts as success, and a partial install returns `false` while keeping what it installed (no rollback).

Installing is serialized **across processes** (client + Master/Caves shards share one `plugins/`); see §13.4.

Lua always soft-looks up these names. Missing export ⇒ `nil` / popup with manual install guidance — never a hard Injector error.

#### Boot check (inside `plugin.manager`)

`plugin_manager`'s EarlyNative `load()` reloads the pin config and starts **one** detached worker (`run_boot_check`), which logs exactly one outcome line:

```text
[plugin_manager] up to date
[plugin_manager] updates installed; restart required to load them
[plugin_manager] another process is checking for updates (deferred)
[plugin_manager] boot check failed (non-fatal)
[plugin_manager] boot apply incomplete (non-fatal)
```

Failures are non-fatal; a successful install only sets `needs_restart` (never a forced restart). This is why the manager owns the whole update path: there is no separate trigger plugin, no service dependency, and no enable/disable key — deleting `plugin_manager.dll` removes both the UI-driven manager and the boot check.

#### Per-plugin pins, upgrades and downgrades

The unit of update is **one plugin id**, never the whole bundle: the manifest lists each plugin with its own version/asset, `build_plan_actions` plans per id, `apply_plan` downloads/installs per id (partial success is reported), and `DS_LUAJIT_plugin_apply(id)` / the UI apply act on a single id. A plugin's own members (module + meta + Lua face) move together atomically, but plugins never block each other.

Pins are per id and drive upgrades **and** downgrades (`pins[id].version`, `source: "override"`), resolved ahead of the channel version. Spec rule "cross-tag pin": an override asset must exist on the **current channel tag** (no full-history search), so

- `status.plugins[].state = "pin_unavailable"` when the pinned version is not the version this tag publishes,
- applying such a pin is refused before any download with `pinned X is not on this release tag (manifest has Y) — switch channel/tag first`,
- to actually move a plugin to another release's build, switch `channel.release_tag` (or pin a version that this tag publishes).

#### Build-configuration stamp (mixed Debug/Release trees)

Loading a DLL built for another configuration (Release asset into a Debug tree, or the reverse) fails at `LoadLibrary` — CRT/STL mismatch, observed as an instant boot crash. Installs are therefore stamped and gated:

| | |
|---|---|
| Stamp | `build_config` in the catalogue platform slot **and** in the installed package's `modinfo.lua` (`plugin_build_config`, appended by the CMake staging step; the source tree stays unstamped); values `Debug` / `Release` / `RelWithDebInfo` / `MinSizeRel` / `any` (raw CMake config name, for humans) |
| Compatibility | compared as **classes**, not exact names: on Windows/MSVC `Debug` is isolated (debug CRT `ucrtbased.dll`/`msvcp140D.dll`, `/MDd`, `_ITERATOR_DEBUG_LEVEL=2`, `d`-suffixed vcpkg deps) while `Release` / `RelWithDebInfo` / `MinSizeRel` are interchangeable (`/MD`, IDL 0, differing only in optimisation/debug-info flags). POSIX shares one libstdc++/libc++ ABI, so no pair is rejected there |
| Producer | `tools/gen_plugins_manifest.py --build-config <cfg> --manifest-tool <exe>`; every installed package's stamp must equal `--build-config` or the run fails. CI passes one job-level `PLUGIN_BUILD_CONFIG` that also drives `cmake --build --config`, so the shipped assets and the published stamps cannot drift |
| Consumer | `plugin_manager` compares the slot stamp with its own `DS_PLUGIN_BUILD_CONFIG` (CMake `$<CONFIG>`) |
| Mismatch | an **incompatible class** is refused before any download (see `build_config_compatible`): no bytes fetched, nothing written, counted as `refused` (never as a failure) — `attempted == succeeded + refused` means “nothing failed” |
| Visible as | `[plugin_manager] apply refused <id>: build mismatch …` (stderr), progress message `refused N/M (build config mismatch)`, boot log `[plugin_manager] refused N update(s): build config mismatch`, `status.build_config` (this build) and per-plugin `status.plugins[].build_config` / `build_mismatch` (from the local `modinfo.lua`) |
| `any` | explicit opt-out stamp; also the default for ad-hoc/non-CMake builds, so nothing is over-constrained |

### 13.3 Soft absence / non-core guarantee

| Rule | Detail |
|---|---|
| Dependency class | Optional enhancement only |
| Missing module | Same as any absent `plugin_*`; loader skips; no Injector error |
| Other plugins | **Must not** list `plugin.manager` in `depends` / `soft_depends` or `DS_LUAJIT_plugin_*` in `requires_services` / `soft_requires_services` (the manager's boot check is internal, so nothing needs to) |
| Pins / prefer_present | Missing file or soft preference never blocks boot |
| First install of manager | Manual (full Mod.zip or `plugin_manager-*-<platform>.zip`) |
| Self-update | When present, manager may pin/update/remove itself (no special bootstrap lock) |

**Grep guard (CI/review):** no production plugin outside `plugin_manager` may hard-depend on manager APIs.

### 13.4 Restart after apply

Successful replace writes new files (or `update_pending/`) and reports `needs_restart`. Sticky modules are not reloaded in-process. User/UI must restart (client Quit/`DoRestart` confirm; dedicated process restart) before the new modules load. Pending dir is applied on the **next** inject before LoadLibrary.

#### Concurrent processes (shared `plugins/` tree)

A Steam client plus every shard of a dedicated cluster (Master/Caves) run **separate game processes** that share one mod `plugins/` directory. The manager's mutex is per-process, so installing is serialized by a cross-platform advisory **file lock** over that tree:

| | |
|---|---|
| Lock file | `<plugins_dir>/.ds_plugin_update.lock` (byte 0 is the lock; bytes ≥ 64 hold a `pid=… host=…` stamp for diagnostics) |
| Implementation | `core/PluginProcessLock.*` (`LockFileEx` on Windows, `flock` elsewhere) — shared by L0 and the manager |
| One lock per tree | check and apply share it, so at most one of {check, apply} runs per tree at a time — a check can never scan the inventory while another process installs into it |
| L0 `update_pending/` moves | wait ≤ 5 s; on contention **defer** (files stay pending, applied on the next inject) |
| `plugin.manager` check (boot worker) | single attempt, no wait: if another process holds the tree, this process **defers without touching the network** (`status.progress.phase = "deferred"`, `last_error` stays null, `status.check_deferred` → true). That is what makes a multi-process boot wave perform **one** check: whoever takes the lock runs the whole check + install for that wave |
| `plugin.manager` check (UI, user-triggered) | single attempt; on contention the click fails visibly with `fetch_manifest: another process is checking this plugins dir [pid=… host=…]` instead of silently deferring |
| `plugin.manager` apply (boot worker + UI) | wait ≤ 30 s; while waiting `status.progress` says *waiting for another process's update…*; on timeout the apply fails with `another process is updating this plugins dir [pid=… host=…]` |
| Plan re-check | after acquiring, the plan is rebuilt from the current inventory, so a process that waited does not re-download or re-install what another process just installed (it then reports *another process already updated plugins; restart required* and sets `needs_restart`) |
| Deferred ≠ failed | a deferred process keeps its `needs_restart` untouched (it installed nothing) and learns the result on its next boot; the process that owns the lock reports the install outcome for its own status/UI |
| No locking support | if the file cannot be created/locked (odd filesystem, permissions), both paths log a note and keep the legacy unlocked behavior instead of failing boot |

Status/plan/manifest buffers are emitted UTF-8-safely: strings that can originate from an HTTP body, an on-disk meta file or a non-UTF-8 source code page are scrubbed (invalid bytes become `?`) instead of making `json::dump()` throw.

The lock file is never deleted by the code (deleting it while held would let a third process lock a fresh file); it is ignored by the plugin loader and by the inventory scan, and it is safe to delete manually while no game process is running.

#### Install layout (package dirs, not flat)

`plugins/<stem>/<stem>.{dll,so,dylib}` is the **only** supported layout (what `install(TARGETS … DESTINATION plugins/<name>)` and the release zips produce). Flat `plugins/plugin_<stem>.<ext>` modules are not plugins: the loader ignores them (logged), the inventory does not list them, and updates always install into the package dir. All plugin discovery paths (`DynamicPluginLoader`, `ExternalPluginDiscovery`, inventory) follow this rule.

| | |
|---|---|
| Manifest | catalogue `schema_version: 2` + `abi_version` (both must match this build); platform slot needs explicit `package`, `module`, `files[]`, `build_config`; `module` (**must be `<package><ext>`**) and `files[]` are **relative to that dir** and must list the module and `modinfo.lua` |
| Install target | `<plugins_dir>/<package>/<member>` with subdirs preserved; a locked/live target falls back to `<plugins_dir>/update_pending/<package>/<member>`, moved in next boot. A legacy flat pending member (`update_pending/plugin_x.dll`) is translated into its package dir by the mover |
| Atomicity | a package update moves as **one unit**: if any member cannot be written in place (the module is loaded/locked), every member goes to `update_pending/<package>/`, so a running boot never mixes a new Lua face/meta with the old module |
| Inventory | a package is a `plugins/<stem>/` dir with a current-platform module and a valid `modinfo.lua` (native face required); a missing/unreadable manifest or an id two packages declare keeps it out of the updatable list |
| Verified apply | after extraction the zip's own `modinfo.lua` must match the catalogue (id, version, native, `build_config`); otherwise nothing is written and the staging copy is dropped |
| Generator | emits `package`; when a build tree holds both layouts, one entry per stem (package preferred) |

Safety is unchanged: `package` must be a single safe segment and every member is validated as a safe relative path (no absolute/drive/`..`/backslash), so a hostile manifest cannot write outside `<plugins_dir>/<package>/`.

### 13.5 Absence hardening checklist

```text
[ ] Delete plugin_manager.dll → dedicated/client still injects
[ ] Other plugins load; no MissingService for manager APIs
[ ] Boot check absent (no `[plugin_manager]` boot-check line); UI shows manual guidance
[ ] UI shows manual guidance
[ ] Restore DLL → manager functions
[ ] Manual copy of a business plugin zip still works without manager (unpack into `plugins/<stem>/`; a flat `plugin_<stem>.dll` at the plugins root is ignored with a warning)
```

Related plan: `docs/superpowers/plans/2026-08-05-plugin-manager.md`.

## 14. External plugin packs (one enabled DST mod == one plugin)

An external pack is **another enabled DST mod** that opts in. Its **mod root is the
package root**: there is no container level, and `<mod>/plugins/` is not scanned
(one `legacy_container_layout` warning). `plugin_id` is that plugin's only identity;
there is no package id. `luajit_plugin_pack` is a boolean opt-in marker and carries
no identity.

### Layout

```text
mods/<external_mod>/
  modinfo.lua                      -- marker + plugin_id + normal DST fields
                                   -- client native also needs client_only_mod = true
  modmain.lua                      -- optional DST entry; the game runs it once
  plugin_main.lua                  -- optional Lua face; the Lua PluginHost runs it
  plugin_<anything>.<dll|so|dylib> -- optional native module (at most one, this platform)
  scripts/                         -- optional modimport root for the Lua face
```

### Enablement (two independent gates)

| Role | Who decides | Rule |
|---|---|---|
| Native (`EarlyNative`) | Startup profile, not the game list | Client: `<client_save>/modindex(_dev)` of the current Steam account, entry `enabled == true` and none of `temp_disabled` / `disabled_bad` / `disabled_incompatible_with_mode`, plus root `client_only_mod == true`. Server: the one `modoverrides.lua` chosen by `GetServerModOverridesForAdmission` (explicit `-ownerdir`, standard shard path, cluster-level file, or exactly one non-account owner directory), entry `enabled == true` |
| Lua face (`AfterModMain`) | The game's actual selection | `ModManager.mods` `env.modname` filtered by `KnownModIndex:IsModCompatibleWithMode`, handed to the per-`lua_State` admission builder |

`modsettings.lua` (`ForceEnableMod`), runtime `-force_enable_mods` and temporary
in-game enables never grant native execution in the running process: enabling a
native pack requires a restart. Client shared mods (`all_clients_require_mod`) may
carry a Lua-only root; a shared mod with a native module needs the client profile
record above.

### Rules

- Native module: only `plugin_*<current-platform ext>` files at the root. 0 = Lua-only,
  1 = native (the file name need not match the id), >= 2 = `ambiguous_module` (both
  faces refused).
- Identity: `plugin_id` must be non-empty, <= 96 bytes, valid UTF-8, with no `/ \ : ..`,
  whitespace or control bytes. C computes the stem by replacing every non-`[A-Za-z0-9_]`
  byte with `_`.
- Dedup: built-in ids/stems and this process's published native registrations are
  reserved. Candidates are processed in mod-name byte order; the first wins and a loser
  loses both faces (`duplicate_stem`).
- Lua reads: `DS_LUAJIT_external_pack_root(modname)` returns
  `root, plugin_id, stem, has_lua_face` (or `nil, reason`);
  `DS_LUAJIT_pack_readfile(modname, relpath)` returns source (or `nil, reason`). Both
  query the current `lua_State`'s admission table only (`worldgen` builds none). Every
  `pack_readfile` read is `O_NOFOLLOW` / `GetFinalPathNameByHandleW` verified: symbolic
  links, absolute paths and escapes are refused. The runtime's Lua face loader no longer
  uses `pack_readfile`: it loads `modinfo.lua`/`plugin_main.lua`/`modimport` targets with
  the engine `kleiloadlua` under the admitted root.
- `modinfo.lua` is parsed once in a restricted PUC 5.1 sandbox (memory and instruction
  budgets; no `_G`/`package`/`io`/`os`/`debug`/`coroutine`/`load*`/`dofile`/`pcall`/
  `collectgarbage`/`string.dump`). `pack_readfile("modinfo.lua")` returns the bytes that
  were reviewed, never a re-execution of a changed file.
- Lua face isolation: `external = true`, `config_modname = modname`; `when`/`can_load`
  and `load` all receive a context without `mod_env`/`controller`. The host grants
  `injector`/`game_lua_injector` explicitly on the discovery api (forwarded to every pack):
  the pack env's raw globals are `GameInjector`/`GameLuaInjector`, and `when`/`can_load`
  see `ctx.injector`/`ctx.game_lua_injector`. Discovery now only records candidates; the Lua
  face is loaded from the `InitializeModMain` env hook after the owning env has been routed
  to the shared `declared` layer, so the pack env's parent is that owner env, `GLOBAL` is the
  shared proxy and `rawget`/`rawset` are the surface wrappers. The owner env never supplies the
  injector tables (`GLOBAL.GameInjector` is installer-only).

### Author checklist

1. Ship a normal DST-compatible mod; keep its `modinfo.lua` at the root.
2. Set `luajit_plugin_pack = true` and a safe `plugin_id`.
3. Put `plugin_main.lua` at the root if there is a Lua face; `modmain.lua` is DST's.
4. Put at most one current-platform `plugin_*.<ext>` at the root, with `scripts/` beside it.
5. `client_only_mod = true` for a client-native pack. Users enable the mod normally.

Author-facing guide: `docs/external-plugin-guide.md` (layout, manifest sandbox limits,
enablement, migration from the container layout, read-API reasons).

Design history: `docs/superpowers/specs/2026-08-08-external-plugin-discovery-design.md`
(superseded in part by the 2026-11-26 single-plugin plan).

## 15. Signature providers (fixed-pattern signatures)

Every hand-written byte pattern in the repository now has **one** definition, owned
by the plugin (or L0 component) that consumes it, and is resolved through a shared
registry. No plugin scans for itself and no second copy of a pattern list exists.

### 15.1 Contract

`src/DontStarveInjector/core/SignatureProvider.hpp` (POD, cross-DLL safe):

| Member | Purpose |
|---|---|
| `entry_count` / `entry_at` | **names** — this provider's stable names + description/applicability |
| `get_cached` | **cache** — the known record from `ctx->cache_path` (never scans/repairs/writes) |
| `extract_from_file` | **cache** — same record from an explicit file (tools) |
| `resolve` | read-only scan + address rule + verifier |
| `repair` (optional) | re-derive a stale entry; create/update only, never check |

Rules the contract enforces:

* Names are `<owner>.<symbol>` and never derived from the pattern
  (`network.rpc.rpc4_signal`, not `rpc4_48_81_EC_...`); the Lua DB keeps its
  export-name keys and is untouched.
* Fixed entries never enter the Lua `funcs` map: different key space, different
  address domain (Lua offsets are relative to the Lua module base).
* A name may be defined once **per platform variant** (disjoint `platform_mask`):
  Windows pins a body offset where Linux resolves the exact FDE entry. Duplicate
  names with overlapping masks are rejected as one atomic registration failure.
* **Definitions are filtered at compile time by target.** Each provider table is
  wrapped in `#if defined(DS_SIG_TARGET_WINDOWS_X64) / _LINUX_X64 / _MACOS_*`
  (`core/SignatureProvider.hpp`), so a Windows build contains no Linux/macOS
  pattern and a Linux build contains no win64 one: nothing foreign is emitted
  into the image, enumerated at runtime or written to the cache. A provider that
  ships no pattern for the current target is not compiled at all — its
  `*Signatures.hpp` defines one `DS_SIG_HAVE_<OWNER>` switch from the compiler's
  platform macros, and the provider TU, the plugin's `module_init` registration
  and the offline tool's provider table all use that switch, so no
  empty-descriptor state can exist.
* `platform_mask`, `client_only` and `server_only` stay as the runtime-level
  check on top of that (a plugin DLL can be copied between trees) and as the
  cache-section key; they describe where the entry *exists* and are independent
  of whether a feature option is enabled — a disabled feature still gets a
  listed entry and installs no hook.
* `definition_revision` must be bumped whenever the scan/decode contract changes;
  a cache record with a different revision is stale, never reused.

### 15.2 Registration lifecycle

1. **L0 (`injector` owner)** — registered by the Injector itself before
   `LoadGameModConfig()`, because `injector.set_thread_name` has to be resolvable
   before that call and no plugin is loaded yet.
2. **Plugins** — `ds_plugin_module_init` builds its POD table
   (`ds::sig::make_provider`) and stages it with
   `host->register_signature_provider(&table)`. Staging is all-or-nothing; a
   malformed descriptor or a duplicate name rejects the whole provider.
3. `DynamicPluginLoader` publishes staged providers **only when init returned
   true** (and discards them before `close_library` otherwise), then the Injector
   adopts the published set into `SignatureManager` — the single runtime registry.
4. Consumers resolve at hook-install time:
   `ds::sig::host_resolve("render.shadow.generate_vb", &report)` (POD export
   `ds_signature_resolve_ex`). The Manager memoizes the verified address for the
   process lifetime, so a second query after the caller's own hook is installed
   never re-scans patched bytes. Resolution never runs in a frame callback.

### 15.3 Cache file

`plugin_signatures_{client,server}.json` at the mod root (next to the Lua DBs),
`format_version` 1, one section per `<system>-<arch>`:

```json
{"format_version": 1,
 "platforms": {"windows-x64": {
   "module": {"digest": "fnv1a64", "size": 7811072, "version": "762172"},
   "owners": {"network.rpc": {"entries": {"network.rpc.rpc4_signal": {
     "pattern": "48 81 EC …", "pattern_offset": -7, "hits_policy": 0,
     "resolve_kind": 0, "definition_revision": 1, "platform_mask": 1,
     "client_only": false, "raw_hit_rvas": [3898215], "target_rva": 3898208}}}}}}
```

* Identity is the target binary's **content digest** (plus version text and the
  definition revision); an unchanged version file with a changed binary is stale.
* Only raw/resolved **RVAs** are stored, never process addresses.
* Runtime is read-only: a record is reused only after its own bytes re-match and
  its verifier still passes; otherwise the entry is re-scanned (and never written).
* A run rewrites only its own platform section and only the owner it just ran:
  other platforms and other owners survive, and entries that no longer verify are
  dropped rather than re-stamped with the new identity.

### 15.4 Tools

| Command | Behaviour |
|---|---|
| `signature_updater` (no arg) | Auto: in-game semantics (create when missing, update when stale) |
| `signature_updater create` | Lua DB rebuilt from scratch; fixed providers fully re-scanned/verified/rewritten |
| `signature_updater update` | Lua DB re-resolved; fixed providers validated, re-scanned, optional repair re-verified |
| `signature_updater check` | **Read-only**: parses both DBs, re-scans, compares; never writes, never repairs |

* CMake targets: `create_signatures`, `update_signatures`, `check_signatures`
  (POSIX enters through the preload library with `SIGNATURE_TOOL_MODE`).
* `SIGNATURE_TOOL_OUTPUT_DIR=<dir>` redirects every write (tests must never touch
  `Mod/`), and applies to both the Lua and the fixed cache.
* Exit codes: `0` all applicable entries pass, `1` a check/update failed, `2` bad
  arguments. Client and server always both run; one side's failure never skips
  the other.
* Output is per entry: `owner`, `name`, status (`resolved`, `not-applicable`,
  `unsupported`, `pattern-missing`, `pattern-ambiguous`, `decode-failed`,
  `cache-missing`), RVA, raw hit count, cache state and failure detail.
* The tool links every provider TU directly (`tools/Creater/signature_providers.cpp`)
  — it never loads the Injector or a plugin DLL.

### 15.5 Adding a signature

1. Add an `EntryDef` to the owning plugin's `*Signatures.cpp` (owner, stable name,
   pattern list, offset, platform mask, hit policy, resolve kind, revision, and a
   read-only verifier when the consumer decodes the window) inside the
   `#if defined(DS_SIG_TARGET_…)` block of the platform it belongs to — an entry
   is emitted only for the target it is compiled for.
2. Register it: nothing to do in `module_init` if the plugin already calls
   `ds::sig::register_provider_with_host(...)`; otherwise add that call.
3. Add the new `*Signatures.cpp` to `tools/Creater/signature_providers.cpp` so the
   offline tool sees it.
4. Replace the consumer's own `MemorySignature` with
   `ds::sig::host_resolve("<owner>.<symbol>", &report)`.
