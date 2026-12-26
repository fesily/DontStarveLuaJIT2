# plugin_server (L-G harness)

Automated dedicated-server tests for plugin architecture, VM replacement and
service APIs.

## Fixtures and assertions

- `probe_mod` is a normal stock mod. It asserts `GameInjector` and
  `GameLuaInjector` are absent (`LG_INJECT_SCRUBBED`; no `LG_INJECT_LEAK`) and
  emits `LG_API_READY tick=<number> paused=<bool> api_ok=<bool>` from the real
  engine API (`TheSim:GetTick`, `TheNet:IsServerPaused`).
- `physics_jolt_probe` emits the Jolt lifecycle/position/contact tokens and the
  same normal-mod injector-globals check.
- `service_probe` is a test-only external Lua plugin. Its `plugin.json`
  requires `DS_LUAJIT_net_client_ping` and `DS_LUAJIT_fork_save_poll` through
  `ctx.services:get`; it publishes no service, writes no global, checks private
  `require("jit")`, identity/empty/unknown/nil ping errors and wrapper errors,
  scans `TheNet:GetClientTable()` + `AllPlayers` for a real client ping, polls
  fork-save status, and triggers one real `SaveGame(false, callback)` when
  `TriggerForkSave` is enabled.
- `probe_mod_negative` is the pre-paused negative control for the direct API
  Tick check.

## Dedicated sim-pause driver

```bash
python tests/plugin_server/run_dedicated_sim_pause.py [--scenario present|absent|vm_disabled]
```

`present` requires LuaJIT replacement (`signature + ReplaceLuaModule OK
vm=luajit`), tab-separated VM type line, native plugins and direct API Tick
evidence. `absent` (`DS_LUAJIT_FORCE_NO_CORE_VM=1` with `plugin_core_vm` hidden)
and `vm_disabled` (`DS_LUAJIT_FORCE_DISABLE_VM=1`) require the native plugin
path but no signature/replace. The cluster sets `pause_when_empty = false` so
the pre-pause Tick check is meaningful.

`sim_pause_checks.py` drives `TheNet:SetServerPaused` from the server console
and measures wall time externally with `time.monotonic()`. It verifies:
`TheSim:GetTick()` advances before pause, stays constant for the full external
hold, and advances again after resume. Missing markers, `api_ok=false`, a
pre-paused server, a short wall window or any non-advancing Tick returns
nonzero. `run_live_acceptance.py --negative-api-tick` runs the real pre-paused
negative control and exits `1` when the direct API Tick rejection is observed.

## Isolated live acceptance runners

Both runners take explicit paths; they do not read a developer machine's game
or Klei paths. They require a private game copy (no symlinks/hardlinks, private
`data/unsafedata`, empty `mods/`), a private state tree for `HOME`/`KLEI_ROOT`/
`TMPDIR`/persistent storage roots, and an unpacked distribution tree.

```bash
python tests/plugin_server/run_live_acceptance.py \
    --game-dir <private-game> --dist-unpacked <unpacked-dist> \
    --evidence-root <evidence-work> [--preflight <gate.py>] \
    [--hold-seconds 30] [--tick-window 3] [scenarios...]

python tests/plugin_server/run_live_acceptance.py \
    --game-dir <private-game> --dist-unpacked <unpacked-dist> \
    --evidence-root <evidence-work> --preflight <gate.py> --negative-api-tick

python tests/plugin_server/run_plugin_services_live.py \
    --game-dir <private-game> --dist-unpacked <unpacked-dist> \
    --evidence-root <evidence-dir> --state-root <private-state> \
    --preflight <gate.py> --scenario all \
    --steam-client-lib <steamclient.so> --steam-pid-file <steam.pid> \
    --display :0 --xdg-runtime-dir /run/user/1000
```

`run_live_acceptance.py` runs the original ten live scenarios with corrected
assertions: anonymous-loaded plugin/provider ELFs (`[native-sdk] loaded
module:` markers) instead of impossible file-backed maps, co-located
`plugins/plugin_physics_jolt/libdj_backend.so` + `libJolt.so` file mappings
only when Jolt is active, `libInjector.so` + `deps/liblua51DS.so` mapped from
the scenario distribution, real LuaJIT replacement and tab-separated VM line,
stock-mod injector-global absence, private `data/unsafedata` marker/boot log,
and degradation counterexamples (Jolt disabled/plugin absent/missing backend/
missing libJolt/missing provider; legacy `sdk/` and undeclared provider ignored).
`live_09` runs the six repository Jolt cases directly; `live_10` verifies the
direct API Tick/pause/resume check.

`run_plugin_services_live.py` covers the real client and save paths:
`client_ping` launches the private dedicated server plus a real
`dontstarve_steam_x64` client with an isolated HOME (copied `steamclient.so`
and live `steam.pid`, private KLEI root, persistent roots and UGC root), forces
`plugin_lc_probe;stress_test_bot`, waits for `LG_CLIENT_PLAYER_ACTIVE`, and
requires server-side `SVC_PLAYER_VALID` plus three or more real native/wrapper
ping samples and error contrasts; `fork_save` triggers the asynchronous
`SaveGame(false, callback)` path, verifies `running -> idle` poll states,
callback, child exit status 0, readable snapshot + metadata + shard index/time
files, then restarts with the same private persistent root and verifies
`Loading world: session/<same-session>/<snapshot>` and the same world session
ID.

Launch-plan preflight checks every actual invocation before `Popen` (private
paths, exact game binary hashes, allowlisted argv/env, no symlinks/hardlinks,
no shared protected inodes, immutable injector/stub hashes). `run_physics_jolt.py`
remains the harness-based helper for Jolt-only runs; `run_live_acceptance.py`
reuses its `check_common` assertions.

## CTest

CTest registers `plugin_dedicated_sim_pause`; it is skipped when the server
binary is unavailable. Set `DS_REQUIRE_GAME=1` (or `LG_REQUIRE_GAME=1`) to make
a missing game a failure.
