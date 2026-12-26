# plugin_server (L-G harness)

Automated dedicated-server tests for plugin architecture, VM replacement and
service APIs.

## Initialized private sandbox

Live runners require an explicitly initialized private sandbox produced by the
repository script (no external gate/prep file):

```bash
python tests/plugin_server/prepare_private_sandbox.py \
    --real-game-dir <real DST install, read-only> \
    --dist-source <canonical unpacked dist> \
    --sandbox-root <fresh non-existing sandbox root>
```

It creates `game/` (link-free copy, empty private `data/unsafedata` and `mods/`),
empty `state/`, and `evidence/` with `dist-unpacked`, each carrying a marker
file recording its exact root path and executable/distribution hashes. It
never reads or copies host Steam files. Every later write/delete is refused
unless the target root marker matches and any path component is a real
non-symlink, `..`-free path; roots must be mutually non-overlapping and outside
the repository and source game tree.

## Portable schema-2 protected snapshot and comparison

`protected_snapshot.py` is the repository-delivered fail-closed schema-2
snapshot generator and comparator. Every root is supplied explicitly (no
developer-machine constants); any walk/lstat/readlink/hash/git error aborts
without replacing the output. It records protected trees, symlink targets,
Steam top-level/log/userdata/config metadata, `appworkshop_322330.acf` and
`appmanifest_322330.acf` hashes plus parsed ACF fields, and git head/status
for each supplied `--git-root`.

```bash
python tests/plugin_server/protected_snapshot.py create \
    --output <snap.json> \
    --real-game-dir <game> --workshop-content-dir <workshop> \
    --klei-dir <klei> --steam-home <steam-home> \
    --steam-install-dir <steam-install> \
    --git-root current_worktree=<worktree> \
    --sandbox old_sandbox_v3=<old-sandbox>
```

Pass explicit `--appworkshop-acf`/`--appmanifest-acf` when they are not under
the default `steam-install/steamapps/...` paths. `--sandbox old_sandbox_v2`
and `--sandbox old_sandbox_v3` keep the existing section names; additional
`--git-root`, `--sandbox`, `--tree`, and `--file-section` labels are generic.

```bash
python tests/plugin_server/protected_snapshot.py compare \
    base.json new.json --report diff.json
```

Comparison requires zero changes in all non-Steam protected sections, git
sections, appmanifest, symlink records and ACF `TimeLastAppRan` /
`WorkshopItemsInstalled` / `WorkshopItemDetails`. Steam daemon background
changes (top-level entries, logs, userdata, config, appworkshop metadata,
`TimeLastUpdated`) are **reported in full** under `steam_drift` rather than
masked; `--require-steam-clean` makes any Steam drift nonzero. A snapshot is
rejected as incomplete/truncated/non-schema-2. Offline unit tests cover the
generator/parser/comparator (temp trees only).

## Fixtures and assertions

- `probe_mod` is a normal stock mod. It asserts `GameInjector` and
  `GameLuaInjector` are absent (`LG_INJECT_SCRUBBED`; no `LG_INJECT_LEAK`) and
  emits `LG_API_READY tick=<number> paused=<bool> api_ok=<bool>` from the real
  engine API (`TheSim:GetTick`, `TheNet:IsServerPaused`).
- `physics_jolt_probe` emits the Jolt lifecycle/position/contact tokens and the
  same normal-mod injector-globals check. Its mod/prefab Lua binds `rawget`
  through `GLOBAL.rawget`/uses `GLOBAL.COLLISION` (DST mod sandboxes do not
  expose bare `rawget`).
- `service_probe` is a test-only external Lua plugin. Its `plugin.json`
  requires `DS_LUAJIT_net_client_ping` and `DS_LUAJIT_fork_save_poll` through
  `ctx.services:get`; it publishes no service, writes no global, checks private
  `require("jit")`, identity/empty/unknown/nil ping errors and wrapper errors,
  scans `TheNet:GetClientTable()` + `AllPlayers` for a real client ping and
  emits `SVC_PLAYER_SOURCES` (both table exact userids match) alongside
  `SVC_PLAYER_VALID`, polls fork-save status, and triggers one real
  `SaveGame(false, callback)` when `TriggerForkSave` is enabled.
- `probe_mod_negative` pre-pauses the direct simulation pause API before the
  API-Tick negative control.
- `windows_client/` is reserved for the coordinator-owned Windows private
  client fixture; formal joint runs happen after both fixture commits are
  integrated.

## Isolation gate and refusal controls

`preflight_isolation_check.py` is delivered in this directory and run
synchronously by both runners immediately before every `Popen`, after all mod
staging and `unsafedata` clearing. It validates an actual launch plan against
markers, the frozen schema-2 protected-host snapshot, allowlisted argv/env,
required server `-ugc_directory` under a private state/evidence root, safe
composed storage paths, fail-closed tree walks (game, staged dist, HOME, XDG,
TMPDIR, KLEI_ROOT, persist and UGC roots), no symlinks/hardlinks and no shared
inodes with the protected host. Launch logging uses one source (merged
stdout/stderr) so duplicated lines cannot hide a stalled simulation; stale
Injector logs are removed before each launch.

`test_isolation_guards.py` exercises the positive gate and refusal
counterexamples offline (temp directories only; no DST/hook launch): `.`/`..`
cluster traversal, persist/UGC inside game, missing/dotted flags, duplicate
`LD_LIBRARY_PATH`, symlinked game/staged/unsafedata paths, unmarked real-like
game, overlapping roots, marker/exe tamper, non-empty unsafedata, protected
inode/hardlink collisions, schema-2 snapshot validation, portable snapshot
generator/comparator and SHA-256 userid/port/process-UDP helpers. It is
registered as offline CTest `plugin_server_isolation_guards`.

## Dedicated sim-pause driver and real dedicated pause semantics

```bash
python tests/plugin_server/run_dedicated_sim_pause.py [--scenario present|absent|vm_disabled]
```

`present` requires LuaJIT replacement (`signature + ReplaceLuaModule OK
vm=luajit`), tab-separated VM type line, native plugins and direct API Tick
evidence. `absent` (`DS_LUAJIT_FORCE_NO_CORE_VM=1` with `plugin_core_vm` hidden)
and `vm_disabled` (`DS_LUAJIT_FORCE_DISABLE_VM=1`) require the native plugin
path but no signature/replace. The cluster sets `pause_when_empty = false`.

On DST 768999, `TheNet:SetServerPaused` is the client/admin global-pause path:
an empty dedicated server with no admin client ignores it (observed in
Stage A; `pause_when_empty` only controls automatic pause when the server is
empty and cannot be toggled live). `sim_pause_checks.py` therefore drives the
headless simulation pause through the direct engine API
`TheSim:IsDebugPaused` / `TheSim:ToggleDebugPause` while still measuring
`TheSim:GetTick` externally with `time.monotonic()`: pre-pause Tick must
advance, paused Tick must stay constant for the full hold, and resumed Tick
must advance again. Markers keep the historical names `LG_SIM_PAUSED` /
`LG_SIM_RESUMED`. The old `GetServerPaused`/bare `SetServerPaused` probe claim
is not used as proof. `run_live_acceptance.py --pause-diagnostic` is an
independent diagnostic sub-scenario that logs the real `TheNet` /
`TheSim` API capabilities, attempts `TheNet:SetServerPaused` (recording
whether it froze Tick), then runs the strict debug-pause Tick cycle.
`run_live_acceptance.py --negative-api-tick` uses `probe_mod_negative` to
pre-pause via the same direct API and must exit `1` with the exact rejection
`server was already paused before the pre-pause progress check` and zero
`engine error:` lines.

## Isolated live acceptance runners

Both runners require explicit initialized paths and a frozen schema-2 full
protected-host snapshot (`--protected-snapshot`); every server launch passes a
private `-ugc_directory` and an explicit private persistent root. Offline LAN
servers are constrained by DST to ports `10998..11018`; all acceptance
scenarios pick a free port in that range. No host Steam file or IPC is used.

```bash
python tests/plugin_server/run_live_acceptance.py \
    --game-dir <sandbox>/game \
    --dist-unpacked <sandbox>/evidence/dist-unpacked \
    --evidence-root <sandbox>/evidence \
    --protected-snapshot <full_protected_snapshot.json> \
    --hold-seconds 30 --tick-window 3 [scenarios...]

python tests/plugin_server/run_live_acceptance.py \
    --game-dir <sandbox>/game \
    --dist-unpacked <sandbox>/evidence/dist-unpacked \
    --evidence-root <sandbox>/evidence \
    --protected-snapshot <full_protected_snapshot.json> \
    --negative-api-tick

python tests/plugin_server/run_live_acceptance.py \
    --game-dir <sandbox>/game \
    --dist-unpacked <sandbox>/evidence/dist-unpacked \
    --evidence-root <sandbox>/evidence \
    --protected-snapshot <full_protected_snapshot.json> \
    --pause-diagnostic

python tests/plugin_server/run_plugin_services_live.py \
    --game-dir <sandbox>/game \
    --dist-unpacked <sandbox>/evidence/dist-unpacked \
    --evidence-root <sandbox>/evidence \
    --state-root <sandbox>/state \
    --protected-snapshot <full_protected_snapshot.json> \
    --scenario client_ping --port 10999 --join-timeout 1800

python tests/plugin_server/run_plugin_services_live.py \
    --game-dir <sandbox>/game \
    --dist-unpacked <sandbox>/evidence/dist-unpacked \
    --evidence-root <sandbox>/evidence \
    --state-root <sandbox>/state \
    --protected-snapshot <full_protected_snapshot.json> \
    --scenario fork_save
```

`--log-level` defaults to `info`; `--log-level unset` omits the Injector
`log_level` environment variable for controlled no-log-level A/B comparisons
(both forms pass the same private preflight gate). Jolt lifecycle/status/counter
assertions consume only original stderr `[native-sdk]` lines; timestamped
spdlog mirrors (including mirrors appended to unfinished progress lines) are
excluded so each real status row is kept once and a genuine stalled step
sequence still fails strict progress checks.

`run_live_acceptance.py` runs the original ten live scenarios with corrected
assertions: anonymous-loaded plugin/provider ELFs (`[native-sdk] loaded
module:` markers), co-located `plugins/plugin_physics_jolt/libdj_backend.so` +
`libJolt.so` file mappings only when Jolt is active, `libInjector.so` +
`deps/liblua51DS.so` mapped from the scenario distribution, real LuaJIT
replacement and tab-separated VM line, stock-mod injector-global absence,
private `data/unsafedata` marker/boot log, and degradation counterexamples
(Jolt disabled/plugin absent/missing backend/missing libJolt/missing provider;
legacy `sdk/` and undeclared provider ignored). `live_09` runs the six Jolt
cases via direct isolated launches (not the harness launcher) with the
original helper assertions applied to the single stdout log source.

`run_plugin_services_live.py --scenario fork_save` triggers the real
asynchronous `SaveGame(false, callback)` path, verifies `running -> idle` poll
states, callback, child exit status 0, readable snapshot + metadata + shard
index/time files, then restarts with the same private persistent root after
clearing private unsafedata and stale logs, and verifies `Loading world:
session/<same-session>/<snapshot>` and the same world session ID.

`--scenario client_ping` is a server-only external-client join mode for
offline LAN only. It requires fixed `--port` in `[10998, 11018]` (default
10999; out-of-range or occupied fails with no fallback). Before readiness it
requires the actual engine log `Lan Server Started on port: <port>` to equal
the requested port and verifies the server process owns a UDP socket on that
port via `/proc/<pid>/net/udp*` + `/proc/<pid>/fd`. It resets to a fresh
private world, generates a unique non-sensitive `run_id`, writes
`<evidence>/logs/client_ping_server_ready.json` (schema 2, with `run_id`,
`port`, `actual_log_port`, `process_udp_verified`, `fresh_world`, deadline),
prints/flushes `SVC_RUN_ID run_id=<id>` and
`SVC_SERVER_READY port=<port> build=<version>`, then waits up to
`--join-timeout` (default 1800s). It requires one valid `AllPlayers` player
in both `TheNet:GetClientTable` and `AllPlayers` (`SVC_PLAYER_SOURCES`
matched), at least three real native/wrapper RTT samples and the error
contrast token. Only then it prints per-table SHA-256 userid summaries:
`SVC_USERID_HASH run_id=<id> clienttable=<sha256> allplayers=<sha256>
matched=true` and `SVC_PING_STABLE userid_hash=<sha256> ...` plus
`SVC_PING_ERROR_CONTRAST`, where each hash is
`SHA-256(UTF-8(run_id + ":" + userid))` with no newline. Raw userids remain
only in local raw server evidence; messages/PR/repo must only carry the hash
summary. The server is held alive for `--exit-grace` (default 60s) for a
normal external-client exit; absence of external client evidence times out
and fails. Server-side result is written to
`<evidence>/logs/client_ping_result.json` with
`external_client_evidence_paired=false`; external client proof is paired
separately (see `windows_client/README.md`), and never claimed as complete
here.

## CTest

CTest registers `plugin_dedicated_sim_pause`; it is skipped when the server
binary is unavailable. Set `DS_REQUIRE_GAME=1` (or `LG_REQUIRE_GAME=1`) to make
a missing game a failure.
