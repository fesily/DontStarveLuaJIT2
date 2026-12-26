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
inode/hardlink collisions, schema-2 snapshot validation and `prepare_dist()`
return. It is registered as offline CTest `plugin_server_isolation_guards`.

## Dedicated sim-pause driver

```bash
python tests/plugin_server/run_dedicated_sim_pause.py [--scenario present|absent|vm_disabled]
```

`present` requires LuaJIT replacement (`signature + ReplaceLuaModule OK
vm=luajit`), tab-separated VM type line, native plugins and direct API Tick
evidence. `absent` (`DS_LUAJIT_FORCE_NO_CORE_VM=1` with `plugin_core_vm` hidden)
and `vm_disabled` (`DS_LUAJIT_FORCE_DISABLE_VM=1`) require the native plugin
path but no signature/replace. The cluster sets `pause_when_empty = false`.

`sim_pause_checks.py` drives `TheNet:SetServerPaused` from the server console
and measures wall time externally with `time.monotonic()`. It verifies
`TheSim:GetTick()` advances before pause, stays constant for the full external
hold, and advances again after resume. Missing markers, `api_ok=false`, a
pre-paused server, a short wall window or any non-advancing Tick returns
nonzero. `run_live_acceptance.py --negative-api-tick` runs the real pre-paused
negative control and exits `1` when the direct API Tick rejection is observed.

## Isolated live acceptance runners

Both runners require explicit initialized paths and a frozen schema-2 full
protected-host snapshot (`--protected-snapshot`); every server launch passes a
private `-ugc_directory` and an explicit private persistent root. No host Steam
file or IPC is used.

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

python tests/plugin_server/run_plugin_services_live.py \
    --game-dir <sandbox>/game \
    --dist-unpacked <sandbox>/evidence/dist-unpacked \
    --evidence-root <sandbox>/evidence \
    --state-root <sandbox>/state \
    --protected-snapshot <full_protected_snapshot.json> \
    --scenario client_ping --port 11998 --join-timeout 1800

python tests/plugin_server/run_plugin_services_live.py \
    --game-dir <sandbox>/game \
    --dist-unpacked <sandbox>/evidence/dist-unpacked \
    --evidence-root <sandbox>/evidence \
    --state-root <sandbox>/state \
    --protected-snapshot <full_protected_snapshot.json> \
    --scenario fork_save
```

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
offline LAN only. It uses fixed `--port` (default 11998; conflict fails with no
fallback), waits up to `--join-timeout` (default 1800s) and, once the world is
connectable, prints/flushes `SVC_SERVER_READY port=<port> build=<version>` and
writes `<evidence>/logs/client_ping_server_ready.json`. It requires one valid
`AllPlayers` player, at least three real native/wrapper RTT samples and the
error-contrast token; only then it prints `SVC_PING_STABLE userid=...` and
`SVC_PING_ERROR_CONTRAST`, holds the server alive for `--exit-grace` (default
60s) so the external client can leave normally, and reports
`external_client_paired=true`. Missing external client evidence times out and
fails; it is never claimed as passed. External client proof is paired
separately (see `windows_client/README.md`).

## CTest

CTest registers `plugin_dedicated_sim_pause`; it is skipped when the server
binary is unavailable. Set `DS_REQUIRE_GAME=1` (or `LG_REQUIRE_GAME=1`) to make
a missing game a failure.
