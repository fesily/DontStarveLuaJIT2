# Changelog

> Only user-visible changes: what you notice while playing, what no longer breaks, and what mod or plugin authors have to change. Implementation, build and test details live in the git history.
> New entries are inserted at the top.

## Unreleased

- Renamed native SDK CMake library targets to `native_sdk_*` and the compiler target and executable from `dst-sdk` to `native-sdk`. CLI arguments are unchanged. `src/ModuleHost` retains the `dst_module_host` link alias.

- Added **macOS x86_64 build/runtime support for a self-built Mod package**: `CMAKE_OSX_DEPLOYMENT_TARGET=13.3` pins every artifact's minos (the host SDK default would refuse to load on older macOS); `x64-osx-custom` sets `VCPKG_OSX_ARCHITECTURES=x86_64` (ports otherwise built silently for the arm64 host); `cmake/ports/curl` overlay + `fmt` 11.2.0 override; `3rd/lua51original/cmake/dist.cmake` keeps its `USE_RPATH` block off on Apple (the CACHE FORCE assignments leaked `@executable_path/../lib` and `$ORIGIN` rpaths into every later target); `Findkeystone` accepts `.dylib`; `Injector` uses `@loader_path` rpaths and resolves libsteam_api at `@executable_path/../Library` (one Steam API state); `tools/setup_frida_gum.py` forwards the deployment target on its link line and includes it in the fingerprint; `tools/steam_env.py` / `deploy_mod.py` / `update_steam_paths.py` agree on the macOS game root (`<app>.app/Contents`).

- Fixed **macOS runtime resolution and boundaries**: `lua_signature_base()` derives the DB base from the `core.vm.lua_module` anchor (the anchor sits inside the image; runtime and `tools/Creater` share the rule); `CoreVmSignatures` gained `decode_rip_lea_target` for the embedded version string; `SignatureJson::current_version` caches only a positive answer (an early-boot scan failure no longer pins the process); `MemorySignature::scan` walks readable runs and rejects bad spans (a logical `.text` span can cross Mach-O protection runs); `Signature::scan_by_short_body` bounds the train address to the reference image; `PackagedModule` validates Mach-O headers; the `plugin_network_entity` / `GameNetwork` cNetwork entity channel is not registered off Windows (the Lua face already guards on `ctx.is_windows`); the Windows-only `realloc(p, 0)` assertion became a portable contract; `test_packaged_module` / `test_plugin_path` use `_NSGetExecutablePath` / `weakly_canonical` on macOS.

- Added **`src/lua51/build_lua51_macos.sh`, the pinned recipe for the reference `Mod/deps/liblua51.dylib`** (Homebrew clang-14 `-Os -fomit-frame-pointer -fno-strict-aliasing -DDST`) and rebuilt the library with it. Mach-O has no `.comment`; the toolchain was recovered by a codegen sweep against verified export anchors.

- Fixed: **module path resolution failed when the process was started as `./binary`.** `ModuleSections::get_module` compared the caller's string against gum's module path literally, while `_NSGetExecutablePath()` reports `<dir>/./<binary>` for that spelling, so `lua_signature_base` failed closed by contract (log: `cannot resolve the module's __text for '.../MacOS/./dontstarve_steam_1'`). The path is now normalised with `std::filesystem::path{path}.lexically_normal()` before comparing, and `test_macho_function_discovery` gained a `<dir>/./<binary>` case (mutation-checked: dropping the normalisation fails at that REQUIRE).

- Fixed: **on macOS every command-line option was silently ignored.** `get_cmd()`, `get_cmds()`, `GamePaths::utf8_command_line()` and the shell's `production_cmdline_tokens()` all read `/proc/self/cmdline`, which Darwin does not have, so every `-key=value` fell back to its default: `-force_enable_mods=` (how the client harness injects its probe mod), `-lua_vm_type=`, `-DST_Master` (`server_is_master()` was always false), `-enable_lua_debugger`, `-ugc_directory`; `get_cmd()` additionally called `pop_back()` on the empty string (UB), and its `static` cache answered for every pid. Added `util/DarwinCmdline.hpp` (own argv via `_NSGetArgv/_NSGetArgc`, another process' via `sysctl(KERN_PROCARGS2)`; header-only so the shell's static library shares it), routed all four readers through it, and dropped the cross-pid cache. Effect: `plugin_client_inject_smoke` and `plugin_client_host_smoke` now pass (the probe mod had never been loaded - the log did not even reach `Mod not found`). Added `test_host_cmdline` for "argv options must be visible"; mutation-checked: restoring the old behaviour fails it at `REQUIRE_FALSE(tokens.empty())`.

- **Changed**: Linux now implements the `AppVersionDevPatch` engine branch patch. `core.vm.build_type` matches `48 8D 05 ?? ?? ?? ?? C3` on linux-x64 and filters by the `"release"` string at the lea target (about 190 same-shaped literal getters per binary) before taking the FDE entry; the `GetBuildType` -> `"dev"` replacement is compiled on Windows and Linux; macOS has no such accessor, so the flag keeps its injector-side meaning there (`modconfiguration_*_dev` / `modindex_dev`) and never attempts a signature resolve, and `engine_reports_dev_build` returns false on macOS without reading an engine value. Also fixed FilteredLowest entries being rejected by `host_resolve_hook` on multiple hits, and caches deriving the target from the lowest unverified candidate (the verified candidate is now `raw_hit_rvas[0]`). Verified: linux client/dedicated server (765779) `signature_updater update`/`check` both `status=resolved cache=ok` (192/190 hits), the live dedicated server logs `patched GetBuildType ...` and reads `modindex_dev` while the control run reads `modindex`; `linux_signatures_{client,server,cache_*}`, `enabled_dst_mods` and `signature_provider_registration` pass.

## 3.6.1

- **Fixed**: the system-level functions the vanilla engine removes (`os.execute`, `os.exit`, `os.getenv`, `os.remove`, `os.rename`, `os.setlocale`, `os.tmpname`, `io.popen`, `io.tmpfile`) are no longer exposed to the game or mods, and `package.loadlib` cannot rebuild them through `luaopen_os`/`luaopen_io`; the injector completes `os.getenv` for vanilla Lua at VM init (LuaJIT already has it), and the injection surface then runs the same pass on both VMs: the entry is stripped from the shared table together with the other six and granted only to admitted plugin environments (vanilla Lua never had those six, so there plugin environments get `os.getenv` back; built-in diagnostic scripts keep working). `io.popen`/`io.tmpfile` are not provided to any environment (the injector's own `io2` service carries same-named entries, granted only to admitted plugins). The standalone Lua 5.1 form trims the same functions at library registration.

## 3.6.0

- **Fixed**: with "lag compensation" enabled on a cluster, the client and the dedicated server stayed on the loading screen and never entered the world (the engine disabled this mod as a whole). The option works now.

- **Fixed**: when the mod was installed but the native injector never ran (`-DontStarveInjectorDisable`, install.bat/.sh not executed, injection skipped in safe mode), the mod raised `MOD ERROR` and the engine restart-looped. It now prints one installation notice and the game starts normally on vanilla Lua; world generation no longer aborts either.

- **Fixed**: a client running vanilla Lua (`lua_vm_type=game`) failed to load the mod at all on a dev-branch build, and every mod was disabled. It loads now.

- **Fixed**: with "VB Pool" enabled, host memory climbed for as long as you played; the pool budget no longer admits a buffer after a single eviction, and one over-budget buffer is never pooled.

- **Fixed**: on Linux the preload shell and the injector shared identically named read-only data, and the process crashed at startup.

- **Fixed**: the "Network entity" option only changed the UI and still wrapped the spawn path when turned off; it now takes effect. `fps.render` and `debug.profiler` no longer claim to be option-controlled while always running.

- **Fixed**: after the state hand-off, the network-sync, save-fork and lag-compensation built-in plugins could not see the injector API and silently did nothing.

- **Fixed**: switching the VM from vanilla Lua to LuaJIT at runtime permanently disabled every plugin that requires LuaJIT (features silently disappeared); the gate now compares against the VM each load actually has.

- **Fixed**: a mod declaring `luajit_compatible` was rejected by strict when it declared a new global through `GLOBAL`, and `rawget`/`rawset` on `GLOBAL` did not reach the real global table. Both now behave like vanilla.

- **Fixed**: `string.dump` silently returned LuaJIT bytecode when the conversion bridge was missing (a fingerprint mods could detect); it now reports a clear error. `loadstring`'s precompiled-chunk message and chunk name now match vanilla PUC 5.1.

- **Changed**: global allocation now uses mimalloc (on by default, `DS_ALLOC_SHIM=off` disables it), cutting allocation cost and fragmentation.

- **Changed**: a mod's `string.dump` returns real PUC Lua 5.1 bytecode; mods are no longer recorded or refused for it, and `unsafedata/luajit_mod_blacklist.json` is no longer produced.

- **Added**: `jit.puc_dump_clear()` releases the source kept for `string.dump` on demand, and this mod calls it once 30 seconds into every world, lowering memory use in long sessions. Calling `string.dump` afterwards on a function compiled before the cleanup returns `source unavailable`.

- **Changed**: every plugin has one manifest at its package root (`modinfo.lua`) and the module ABI is now 3; an installed manifest that disagrees with the release is not overwritten, and old-ABI plugins must be rebuilt. Phases, dependencies and conflicts come only from the manifest, and a name in the wrong id space fails at configure time.

- **Changed**: plugin loading is driven by one startup plan: a module is mapped at its package's first native phase (once per process), each state's Lua phases run once as declared, and identity conflicts are arbitrated by mod name with the loser loaded on neither face.

- **Changed**: an external plugin pack is "one mod directory = one plugin"; `<mod>/plugins/` is no longer scanned (one warning at discovery). Its Lua face loads in the owning mod's authorised environment and receives the injector API.

- **Changed**: `network.sim`, `sim.lagcomp` and `render.*` ship on Windows only; Linux and macOS no longer carry them (they could not load there before), and deployment removes the stale directories.

- **Changed**: `require`/`kleiloadlua` file redirection now happens at the C entry point, so the Lua side sees no wrapper (`debug.getinfo` still reports `C`, and the registry holds no patch records).

- **Added**: the installers accept preview builds: `-Pr`/`--pr`, `-Branch`/`--branch`, `-Tag`/`--tag` and `-Channel pr-<N>`. The default and preview channels never install an unmerged branch's preview.

- **Removed**: the `HideGlobalJIT` option. Hiding `jit` now depends only on whether a mod declares `luajit_compatible`; a stale key in an existing config is ignored.

- **Changed (source builds)**: the LuaJIT submodule and the pristine Lua 5.1 sources moved under `3rd/`; an old clone that already initialised the submodules needs `git submodule sync --recursive && git submodule update --init --recursive` and must drop its stale build output directories.

## 3.5.4

- **Fixed**: files inside a Workshop mod opened through `dofile`/`loadfile`/`io2` had their path built as `<content root>/<id>/<id>/<file>`, pointing at a directory that does not exist - a dedicated server reported `cannot open ../mods/workshop-<id>/main/...: No error` and the engine then disabled that mod (Island Adventures - Core). Only the part after the id is appended now.

- **Fixed**: under LuaJIT, `dofile` used the injector's own path rules while `io`/`modimport` used the engine's file access, so one filename had two sets of rules (the previous entry is how that bit `dofile`). `dofile` in a LuaJIT state now uses an engine-equivalent implementation: same chunk name, same hashbang and precompiled-chunk messages, same read channel; `loadfile` keeps the engine behaviour.

## 3.4.3

- **Added**: a mod calling `string.dump` is recorded by caller and refused: the call immediately raises `[luajit] Mod '<name>' is incompatible with LuaJIT`, the folder name goes into `unsafedata/luajit_mod_blacklist.json`, and the next load returns a refused chunk for `modmain.lua`/`modworldgenmain.lua` with every other script replaced by an empty chunk (no code runs), while `modinfo.lua` stays readable. Engine and console dumps are unaffected. Later releases return real PUC 5.1 bytecode instead - see Unreleased.

- **Changed**: the installers overwrite the marker instead of deleting the whole `unsafedata` directory: all four entry points write this installation's absolute module path into `data/unsafedata/ds_luajit_injector.path`, so a previous install or another library can no longer win, and the user's `luajit_plugins.json` is left alone. Self-check now fails on a missing marker, a marker from another tree, or one pointing at a missing file; on Linux a root install hands the new directory and marker back to the game's user.

- **Fixed**: with `-ugc_directory` pointing at a custom Workshop directory the shell no longer also scans Steam's default one; the value used to be treated as a content directory and never matched.

- **Fixed**: an install path with non-ASCII characters made every plugin disappear or the injector unfindable (on Windows the environment variables and `-ugc_directory` were decoded through the ANSI code page). They are read as UTF-8/wide now, and the Lua side lists and loads packages from that same native root.

- **Fixed**: injecting the repo's `Injector.dll` still loaded the other `plugin_*` set from Workshop or save config (editing `Mod/plugins` had no effect, plugins and injector version mismatched). The plugin root is now resolved once; pointing it at a wrong directory reports `no plugin root` instead of falling back to another install.

- **Fixed**: the client's `render.shadow` silhouette path failed on the current build (`silhouette helper Rel32 failed`, silhouettes permanently off); the offset is corrected for that build.

- **Fixed**: under the package layout no plugin loaded at all - the candidate path was `<plugins>/<stem>.dll`, so every package directory gave `candidate=0`; it is `<plugins>/<stem>/<stem>.dll` now.

- **Fixed**: after the 2026-11-06 game update four signatures stopped matching: the RPC probe silently did not install, the entity channel was skipped entirely, and the shadow offsets read the wrong fields. All four match uniquely on the new build now.

- **Fixed**: the Windows client and dedicated server stopped handing the engine's execution-error slot to the replaced VM (0 hits on the new build, so `lua_setexecutionerror` and friends degraded to no-ops and error text disappeared). It is located again and decoded by register provenance, still fail-closed on any mismatch.

- **Fixed**: a cold-started dedicated server burned an extra round of vanilla Lua (`need restart` in the mod log, about 55 extra seconds per start): `lua_vm_type` from the environment variable, the modinfo default and `modoverrides` all failed at once and fell back to the game's default VM. The three VM keys now come from the cascade schema in one place; side effect: with `core.vm` absent, `DisableJITWhenServer=true` now really soft-skips.

- **Fixed**: on Linux `network.stats` no longer matched on build 762172 (`network.stats.update_net_stats is missing`) and the plugin did nothing; the pattern and the decoder are rewritten for the new function body.

- **Fixed**: installing the mod into `mods/Luajit` as the README said left the injector unable to find it and the game only showed "the LuaJIT mod is not installed correctly" (Linux/macOS are case-sensitive and the boot log only said `resolve: FAILED`). The aliases now include `Luajit`/`Luajit2`/`dontstarveluajit2`, and the README example is `DontStarveLuaJit2`.

- **Fixed**: enabling LuaJIT crashed the game at startup (a `call` in `lua_gc` jumping to a non-canonical address such as `0x56415741fa1e0ff3`): an exported C function of the profiler plugin collided with a same-named LuaJIT data variable, and the VM's own reference resolved to that function's code address. The callback is renamed and the VM's writable data symbols are `protected` on ELF, so it no longer depends on load order.

- **Fixed**: a folder name under the Klei save root that the ANSI code page cannot represent made the dedicated server exit at startup (`0xE06D7363`, error 1113). Owner-directory scanning no longer narrows paths and a bad entry only logs a warning; config reads and writes use wide paths, so configs in such a directory also work.

- **Removed**: the `AlwaysEnableMod` option and its config handling; `force_enable_mod.lua` replaces it - with the injector present, the LuaJIT checkbox on the client and the world-creation screen stays ticked and greyed out, and the game may still disable the mod after a crash or an incompatibility.

- **Changed**: `install.bat` now deletes the package's stale canonical DLLs that have a `.pkg` twin (nothing under `bin64\` and nothing without a twin), so a stale copy can no longer shadow the packaged one.

## 3.4.1

- **Fixed**: replacing a `.pkg` by hand or through Steam did not update the matching DLL (you had to delete the `.dll` first), and a same-size rebuild was judged to be the same build; the canonical file is now compared and refreshed by PE timestamp before loading.

- **Added**: a process-wide log-level switch `log_level` (environment `log_level=info` or `-log_level=info`, values `trace|debug|info|warn|err|critical|off`; an unknown value logs an error and keeps the default instead of muting everything). The startup log is appended now, so the evidence from a failed run is no longer wiped by the next one.

- **Fixed**: when signature generation failed on first start you only saw the progress bar at 0%, the window vanish and the process exit, with no error text and no dump; the error is written to the log first and then shown in a foreground dialog, and unexpected exceptions take the same failure path.

- **Fixed**: every Lua plugin silently did nothing (changing `TargetRenderFPS` still gave 60fps, the log only said `plugin system disabled: package discovery failed`): the package list arrived as userdata and `MODROOT` is an engine path, not a disk path. Both are fixed, and plugins inside Workshop items are discovered too.

- **Removed**: the `ForceDisableTailCall` option - the 5.1 tail-call frame semantics are unconditional at compile time; a stale config key is ignored.

- **Changed**: encrypted-mod detection is always on and turns JIT off directly: the `AutoDetectEncryptedMod` option is gone and every chunk loaded by a detected mod runs with JIT disabled; mods declaring `luajit_compatible` are unaffected.

- **Removed**: the `SlowTailCall` and `AnyModDisableTailCall` options - they only wrote names into a table nobody read, so they never did anything.

## 3.4.0

- **Fixed**: the same plugin set loaded from two search roots initialized twice and crashed the process at startup (`0xC0000374`); each plugin name is handled once now and the second root logs that it skipped it.

- **Changed**: development deployment copies instead of symlinking: `cmake --install` writes the package into the mod directory the game actually loads (the Workshop item first) and copies the shell into the game's `bin64`. Steam updates and `--push-content` no longer write into the source tree.

- **Fixed**: with LuaJIT enabled you could not unravel or weave skins (the UI only said "Failed to contact Klei Servers"): the client validates the item call stack by formatting each frame's chunk name with the embedded PUC 5.1 layout, and under LuaJIT every frame becomes `[**untrusted**]`, so the check always failed. The two chunk-name functions now go through the replacement pipeline and the check passes.

- **Fixed**: the Linux/macOS package broke its whole plugin registry by referencing a Windows-only plugin (every plugin was lost); the plugin list is discovered from what is on disk, and a single bad package only logs.

- **Changed**: the Workshop now separates "published name" from "loaded name": `<name>.pkg` is uploaded and the canonical name is generated from the PE build stamp right before `LoadLibrary`. Mapped DLLs no longer appear in the manifest, so a Steam update of the Workshop item no longer gets stuck on the old version.

## 3.3.2

- **Fixed**: the crash sentinel and `luajit_config.json` lived in a different root from Klei's mod io sandbox (mods only see a relative `unsafedata/` under the save directory, the injector used `<game>/data/unsafedata`), so the mod's cleanup never cleared the sentinel: "skip injection after a crash" stayed latched forever, injection was permanently skipped and `GameInjector` was nil - users only saw "the mod is not installed". Both sides share one root now, the sentinel skips only one start, and the retry dialog after a crash is back.

- **Changed**: `install.ps1` prefers the Workshop directory: when the game's library has `steamapps\workshop\content\322330` it installs into `…\3444078585` (what subscribers actually load), and only falls back to `<game>/mods/<dir>` when that directory is absent.

- **Changed**: `install.ps1` asks before overwriting while the game is running: it prints the process names and pids and only kills them on `y`/`yes`; any other answer, or a non-interactive shell, aborts with nothing written to disk (`-AllowKill`/`DSJ_ALLOW_KILL=1` skips the question).

- **Added**: `install.ps1` prints Chinese or English according to the system display language, with the strings in `install.zh.json` and an English fallback when they are unavailable.

## 3.3.1

- **Fixed**: the Linux dedicated server exited at startup (`nucleus_analyze_file(lua51) failed`): the CI image has no `binutils-dev`, so the shipped loader had no BFD support at all. Linux now uses a built-in ELF64 loader whose function tables match the BFD path entry for entry.

- **Fixed**: glibc ≥ 2.41 (Ubuntu 25.04+/WSL2) refuses to load a `libfrida-gum.so` that needs an executable stack, and the game failed to start; it is linked with `-z noexecstack`.

- **Changed**: injection failures now carry the loader's own reason (`nucleus load_binary failed: <path> (<reason>)`) instead of a detail-free wrapper string.

## 3.3.0

- **Added**: on Windows, LuaJIT trace symbols can be published to the Microsoft-JScript ETW provider (off at runtime by default, enabled with `require("jit.profile").etw(true)`, queried with `etw()`). Once enabled, WPA/PerfView resolve samples inside trace machine code to `LuaJIT::TRACE_<n>::<chunk>:<line>`; disabling reports unloads and stops immediately.

- **Fixed**: with `render.angle` on the Vulkan backend the Steam overlay was unusable or hung the game (presenting failed once the overlay was active and the render thread blocked forever in ANGLE's error-logging path, spamming `framebuffer not complete`). ANGLE's `supportsSwapchainMaintenance1` is disabled now, restoring the classic present path, and the user's Vulkan environment variables are no longer touched.

- **Fixed**: `dump_lua_mods` failed or wrote an illegal filename for chunks loaded through `loadstring`/buffers, and encrypted mods dumped only the tail of the source (one `lua_load` fed in slices and re-entered). The full source is written in one go now, chunks that cannot be mapped go to `thunk.lua`, and files are written in binary mode.

- **Added**: CI publishes a separate `windows_symbols.zip` (PDBs stay out of the mod package and out of the Workshop); add it to the debugger's symbol path to resolve a released build. Linux `.so` files already carry DWARF, so no symbol package is needed there.

- **Changed**: `dev_init` now writes `<game>/bin64/steam_appid.txt`, so it no longer has to be created by hand from the debugging docs.

## 3.2.2

- **Changed**: `install.bat` / `install_linux.sh` only install the shell now: they place `Winmm.dll` / `libInjector.so` in the game directory and rewrite the launcher, and no longer migrate mod files or clean old DLLs out of the game directory (canonical DLLs with a `.pkg` twin under the package root are still deleted). Running them twice changes nothing.

- **Fixed**: the Windows release package was actually a Debug build (a workflow variable expanded to an empty string and `cmake --config ""` silently fell back to Debug), so performance and runtime libraries were wrong while the manifest still claimed `RelWithDebInfo`. It is built in the target configuration now, and the installed artifacts are verified byte-for-byte against the build output.

## 3.2.1

- **Added**: one-line installers, `install.ps1` (Windows, `irm … | iex`) and `install.sh` (Linux, `curl … | sh`): they pick the newest release/preview, locate the game, unpack, call the package's install script and finally overwrite the injector marker.

- **Added**: injection is diagnosable: every shell start writes the resolution source, module paths, load and export results to `<game>/data/unsafedata/ds_luajit_boot.log`; `install_linux.sh` self-checks shell/real module/marker and prints a `[CHECK]` verdict, and `install_linux.sh selftest` runs the real chain once.

## 3.2.0

- **Added**: the plugin manager takes a cross-process lock on the plugin tree: client and Master/Caves starting together do one update check and never write the tree concurrently; a waiting install re-plans under the lock after at most 30 seconds.

- **Changed**: plugin installs only accept the package layout (`plugins/<stem>/<stem>.<ext>`); flat modules are ignored with a warning. When one member is in use the whole package goes to the pending-update area, so you never get "new Lua face, old module".

- **Changed**: the manifest and the in-package meta carry a `build_config` stamp, so incompatible assets (Debug vs the Release family, for example) are refused before download.

- **Fixed**: encrypted mods (the frostxx/daxsg family, e.g. Myth Words) hung or crashed world generation on a server: their loader probes `require("jit")` and takes a broken path under LuaJIT. A new `modworldgenmain.lua` hides `jit` in the real world-generation state only.

- **Fixed**: the vertex buffer pool together with an explicit ANGLE backend (e.g. `AngleBackend=vulkan`) produced a garbled picture; GL entry points now come from the engine's own `libGLESv2.dll` IAT slot and fail closed when the slot is unavailable.

- **Fixed**: `render.shadow` silhouettes stopped working entirely after the October 2026 game update: `LoadShader` is signature-located now, the shader sources carry the trailing NUL the engine expects, and shader assets ship inside the plugin package.

- **Changed**: engine 5.1 alignment (against the macOS client): the process-wide execution error slot, the `LUA ERROR stacktraceback:` format and indentation, the `debug.getsize` contract, and C/FF tail calls and traceback naming all match the engine; any failure in mode/decode/export publishes nothing.

- **Fixed**: an arena-GC crash when clobbering `L->base` (on x64 the saved registers sat in the Win64 shadow space and the barrierback prologue overwrote them).

- **Fixed**: on the explicit Vulkan ANGLE backend DST's mediump/lowp shaders were demoted by the driver; `enablePrecisionQualifiers` is disabled now (and a missing API warns instead of silently falling back).

- **Changed**: the engine `lua_load` hook also dumps chunks loaded through `luaL_loadbuffer`/`luaL_loadfile` into `dumped_lua_mods/` (and LuaJIT gains `LJ_DS_LOADLOG`).

- **Added**: decryption/encryption scripts and a procedure for the frostxx/Fengxun protected mods (offline CLI with `--selftest` and round-trip verification; output goes to a separate directory and the mod itself is left untouched).

## 3.1.0

- **Fixed**: a stale signature DB put `luaL_loadbuffer`/`luaL_loadstring` 0x20 too low, so every mod reported `unexpected symbol near 'char(N)'`. The update path now zeroes failed offsets and re-infers them, and the duplicate-RVA guard only looks at this round.

- **Fixed**: `alloc_rpc_channel` raised an error when `namespace_or_code` was nil.

- **Changed**: a console is allocated automatically when `Debug.config` is present.

## 3.0.0

- **Changed**: V3 architecture - plugins use the DST mini-mod package layout, the loader discovers package subdirectories and `package_load` runs with a modinfo sandbox; dual-face plugins such as `save.fork` all moved over.

- **Added**: external plugin packs: enabled DST mods are enumerated and third-party LuaJIT plugin packs are loaded through a modinfo trust gate (path jail plus an in-package module list), with a confirmation before enabling.

- **Added**: plugin options are baked into the parent `modinfo.lua`: `configuration_options`, `host_gate`, `AddSection` separators, and config reads bound to the owning modname.

- **Changed**: install layout: the shell is separated from the core injector (the shell goes into the game directory, the real injector into the mod's `bin64`) and the shared runtime ships in `mod/deps`.

- **Changed**: function discovery uses `.pdata` / `.eh_frame_hdr` function starts as seeds, soft matching and a reverse graph search; 740477 client/server signatures 102/102.

- **Changed**: ANGLE ships `libGLESv2`/`libEGL` in the package and rebinds the engine IAT at runtime instead of linking statically.

- **Added**: the `render.shadow` plugin: a sun-driven `GenerateVB` hook fed by Lua state, with `ShadowSunDrive`, `ShadowSilhouetteBatch`, `ShadowLengthBoost` and `ShadowHemisphere` options.

- **Fixed**: LuaJIT `debug.getlocal` crashed at tail-call levels.

- **Added**: a debug+ASAN test suite and a game smoke runner; the release workflow stops building macOS.

## 2.9.1

- **Added**: save branching (`save.fork`) on Windows: win32 backend, usable at startup, child-process status polling, timeout shutdown, and going through master when the server exits.

- **Changed**: more Gen GC work: fullgc validation cost gating (skipped in ASAN builds), chunked ClearMarks with arena-slice yield, and a mark-quantum drain budget.

- **Added**: the `HideGlobalJIT` option: the global `jit` is injected only into mods declaring `luajit_compatible` and hidden from every other mod environment (removed again in Unreleased).

- **Changed**: ANGLE is decoupled from the main vcpkg manifest (`tools/angle` plus a prebuilt `3rd/angle`), so a CI cache reset no longer rebuilds it.

- **Fixed**: an ASAN SEGV from static initialization order (a constructor ran before the library-name `std::string` and `loadlib` got nullptr).

- **Fixed**: a potential nil reference in `TheWorld`'s periodic task.

- **Fixed**: Windows build/release and game-VM errors; client/server signatures updated.

## 2.8.0

- **Added**: LuaJIT generational GC (generational and frame GC, Full GC disabled).

- **Added**: Fork Save for existing saves.

- **Added**: a vertex buffer pool (VB Pool) with hit-rate statistics (EMA).

- **Changed**: Linux signatures updated; the local server config directory renamed.

- **Fixed**: a Linux recursive crash, lua-debug mode, and the `profiler_push` signature.

## 2.7.3

- **Changed**: the SlowTailCall checker moved to the C side.

## 2.7.2

- **Fixed**: bugs in the network simulator (netsim).

## 2.7.1

- **Fixed**: GameLuaModule bugs.

## 2.7.0

- **Added**: client render vertex cache, server lag compensation, a network packet-loss simulator, a stress-test bot framework, visual disabling of mod config options, and platform environment injection into modinfo.

- **Fixed**: a network-optimization bug and reading the wrong configuration file.
