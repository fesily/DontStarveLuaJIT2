# Jolt adapter prototype

The [standalone adapter](../../../3rd/jolt_adapter/README.md) owns the host and
guest sources. This directory contains fixtures and historical experiments.

For hosted DST, see the [current experiment map](../results/soak/README.md)
and [six-run comparison](../results/soak/TRIPLE_LONG.md). The two isolated
checks below do not start DST.

1. Native Bullet 2.82 world -> `InputSync` -> C ABI -> native Jolt -> sealed output.
   Shadow leaves Bullet in charge. In this path only fixture tests exercise writeback.
2. Synthetic Android ELF -> Mac.apk shim -> the same native Jolt dynamic library.
   This checks loading, ABI, stepping, worker creation and teardown, not Bullet object access.

```sh
cmake -S tests/jolt -B builds/jolt-proto-fetch -DCMAKE_BUILD_TYPE=Release -DDJ_ADAPTER_TESTS=ON
cmake --build builds/jolt-proto-fetch -j 8
ctest --test-dir builds/jolt-proto-fetch --output-on-failure
# macOS arm64 with the local shim and LLVM linker:
bash tests/jolt/adapter/runtime/check.sh
```

## Hosted world ownership

Build the conservative guest and its native host from the repository root
on the macOS arm64 fixture machine. The guest embeds the absolute host path.
Use a fresh guest output directory for each build.
Generate the [Android SDK contracts](../../../sdk-android/README.md) first.
The overlay keeps the SDK module lifecycle and symbol patcher; both the game
and module world vtables receive the six typed hooks. Loading the resulting
guest requires a matching SDK loader.

```sh
cmake -S sdk-android -B builds/sdk-android -G Ninja -DDST_SDK_CLANG_ROOT=/opt/homebrew/opt/llvm@16
cmake --build builds/sdk-android --target android-contracts
cmake -S 3rd/jolt_adapter -B builds/jolt-host -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build builds/jolt-host --target dj_backend -j 6
python3.12 -B tests/jolt/tools/build_runtime.py builds/jolt-guest --host builds/jolt-host/libdj_backend.dylib
```

| Build switch | Scope |
| --- | --- |
| Default | No guest measurement API or host phase timers. ABI timing returns zero; profile and block callbacks are null. |
| `--optimized` | Guest only: `DJ_RUNTIME_OPTIMIZED` enables per-world DBVT freezing and intermediate motion batching. |
| `-DDJ_EXPERIMENTS=ON` | Host phase timing, ablation and scheduler controls for diagnostic guests. The standalone benchmark always enables these, independently of the host. |
| `-DDJ_FLIGHT=ON` | Diagnostic recorder and replay; implies host experiments. |
| `-DDJ_WARM_CLEAR100=ON` | Optional solver trial used in the historical long runs. Independent of timers, incompatible with flight recording. |

The [six-run wall comparison](../results/soak/RUNTIME_WALL_RESTORED.md)
predates the host timer split; it does not measure the new default build.
The capture builder retains [`--multi-runtime`](../results/soak/RUNTIME_SMOKE.md) for compatibility. Its
[step entry](../../../3rd/jolt_adapter/runtime_step.hpp) retains Bullet broadphase maintenance and
per-substep position sync. `--multi-runtime-optimized` enables
[per-world DBVT guards](../../../3rd/jolt_adapter/runtime_queries.hpp) and intermediate motion batching
without measurement windows. See [runtime validation](../results/soak/RUNTIME_OPTIMIZED.md).

The generated guest is a single translation unit. Include `live.hpp` first,
then `replace_live.hpp` for takeover, then `multi.hpp` for multi-world builds.
The builder stages the implementation headers alongside these entry points.

- [World registration](../../../3rd/jolt_adapter/world_registry.hpp) owns one context per Bullet world.
  A new registration gets a fresh serial even at a reused address.
- [Outer step](../../../3rd/jolt_adapter/multi.hpp) brackets the original step. [Substeps](../../../3rd/jolt_adapter/replace_live.hpp)
  validate the host output before writeback and copy contacts before host release.
- [Contact dispatch](../../../3rd/jolt_adapter/contact_dispatch.hpp) resolves the live identities again
  before each callback. `report()` retains the queue allocation across windows;
  `reset_events()` releases it at teardown, never during dispatch.
- [Window diagnostics](../../../3rd/jolt_adapter/multi_diagnostics.hpp) and [solver diagnostics](../../../3rd/jolt_adapter/solver_diagnostics.hpp)
  implement experiment reports and detailed failure dumps. Runtime guests omit
  both headers but retain input, output, identity and thread checks.

### World inputs

`live.hpp` owns the per-world state. Its implementation headers are staged by
`stage_live()` for both single-world and multi-world builds.

1. [Host bridge](../../../3rd/jolt_adapter/host_bridge.hpp) checks the ABI and creates one host per world.
   The dense, terrain and sparse step calls all use the same command buffer.
2. [Body sync](../../../3rd/jolt_adapter/body_sync.hpp) compares [snapshots](../../../3rd/jolt_adapter/body_snapshot.hpp) against
   the last committed state. Only trace fixtures need `tools/trace.hpp`.
3. [Body slots](../../../3rd/jolt_adapter/body_slots.hpp) maps proxy UIDs to generation-checked handles.
   [Shape conversion](../../../3rd/jolt_adapter/body_shapes.hpp) can rebuild a primitive on the host
   without invalidating the game handle. [Boat sync](../../../3rd/jolt_adapter/boat_sync.hpp) unbinds
   old joints before missing bodies are retired.
4. Takeover saves the baseline after writeback and recycles retired slots after
   dispatch. The [shadow step](../../../3rd/jolt_adapter/shadow_step.hpp) saves Bullet's result before
   running Jolt and recycles after host release, without game callbacks.

## Native fixture ownership

Create one `dj::WorldAdapter` per stable world, on the calling thread. For
shadow, call `beginShadow()` immediately before the original Bullet outer step,
always run Bullet, then `finishShadow(fixedDt, actualSubsteps)` on successful
begin. Count executed substeps, not requested steps. Call finish before any
new gameplay writes. No extra worker waits across frames, no gameplay
notifications from Jolt. Both solvers run serially; this is not a timing baseline.
Discard a failed adapter. Do not switch modes in place.

`simulateFixture()` uses Jolt alone and checks all motions before writing.
It updates broadphase bounds and MotionState, then commits the input baseline
before synchronous contact consumption. Keep membership stable through callbacks;
defer deletion, destruction and structural changes until return. Do not retry
partially executed steps. No game-side interpolation, callback ABI or query
coverage is claimed. See [input restrictions](../../../3rd/jolt_adapter/input/README.md).

## In-process shadow

The Android stock overlay uses minimal C++ headers; the native C++ adapter uses
STL containers. Do not pass `btRigidBody *` or C++ objects across the ELF boundary.
[Drop shadow](../results/shadow/REPORT.md) uses `shadow.hpp` to collect initial
values before Bullet applies gravity and advance a separate host world after
each outer step. This fixed-membership probe does not run the STL WorldAdapter.
[Live stress shadow](../results/live/REPORT.md) uses `live.hpp` for bounded
UID tracking, step-boundary deltas and diagnostic timing on both stress scenes.
Real worlds contain unsupported meshes; full-world scans must fail closed.
Only Bullet should touch game state, queries or callbacks during this test.
See [runtime evidence](runtime/README.md) and [access audit](audit/physics_access.md).

## Controlled takeover

[Replace drops](../results/replace/REPORT.md) is a separate, destructive-to-the-test-process
diagnostic mode for the eight scripted capsules only. It reuses shadow initialization,
isolates the selected bodies through Bullet prediction, solve and integration, then
commits Jolt output. It must not be used with arbitrary scenes or persistent saves.

[Stress takeover](../results/takeover/REPORT.md) replaces the five measured
stage bodies for the 1504 and 1060 fixtures. Jolt advances once per substep;
Bullet retains the outer clock, tick hooks, motion synchronization and query
proxies. Static triangle meshes are query-only. Contacts are validated but
not dispatched. The runner's `stock` label denotes the build profile, not
the solver. This mode is not a fallback-capable production adapter.

## Batch notifications

The [event matrix](../results/events/REPORT.md) uses `--events-1`,
`--events-4` or `--events-auto` with a rebuilt host library. These modes
retain the stress takeover's bounds and mesh restrictions, but replace
per-substep logging with one window summary. They require the scheduler
suffix of `DJApi` (`create_adaptive`, `update_budget`).

The fixture copies contact values before releasing the host output. After
the original outer step returns, the measurement thread resolves both
handles against the current world array and proxy UID, then calls the
game's registered processed callback. The contact midpoint fills both
world points, the normal points from B to A, and lifetime is zero.
The queue grows on demand. If removal moves another object, dispatch
relocates that object in the live array and verifies its proxy UID.
Missing objects and UID mismatches skip the event (`JSKIPPED`, cumulative).
Invalid handles, wrong thread or recursive stepping still terminate the
fixture. Do not destroy the world during callbacks.

For spheres and upright capsules (including a single Y-offset child),
`live.hpp` compares shape dimensions, offset, inverse mass, friction and
restitution each substep. Changes replace the Jolt body under the same
game handle, losing cached contacts. A sleeping-to-active transition
without velocity changes reuses the velocity command to wake the body.
This does not implement forced sleep or live mesh and joint edits.
See [mutation regression](../results/multi/CONTACT_AUDIT.md#运行时变更回归).

Takeover reads Bullet's accumulated force after gravity, subtracts the
world gravity contribution already supplied by Jolt and submits nonzero
residuals once per active dynamic body per substep. `DJ_FORCE` requires
the `supports_force` suffix and exactly one update; it does not wake a
sleeping body. Central impulses already change Bullet velocity. `JFORCE`
counts residual commands in the selected window, not gameplay API calls.
Torque and CCD remain unsupported.

The [boat lifecycle audit](../results/boats/REPORT.md) uses stock Bullet.
It identifies the 32 fixed constraints seen before warmup and shows why
body creation and constraint binding must be handled independently.

`--boats-shadow DYLIB` and `--boats-events DYLIB` opt into the
[in-game boat fixture](../results/boats/REPORT.md#真实游戏接管). The v1
table includes `supports_boats`; check size and capability before use.
Only the observed hull/rim profiles and disjoint enabled fixed pairs are
accepted. The original game mesh remains the query proxy. These modes do
not support arbitrary mesh geometry, joint frames or structural changes
inside callbacks.

`--terrain-shadow DYLIB` and `--terrain-events DYLIB` extend the boat
fixture with [static terrain](../results/terrain/REPORT.md). Only these
modes upload static triangle meshes. They require the optional `step_mesh`
suffix of `DJApi`. The shoreline coordinates in the diagnostic counters
are specific to the auto1060 snapshot.

`--audit-world` observes all outer calls, including plane-only worlds.
`--world-shadow DYLIB` and `--world-events DYLIB` start on the first
populated auto1060 world and retain its host across measurement start.
Measurement stop still ends the experiment. See the [startup and reuse
report](../results/world/REPORT.md) for the single-world restriction.
The live adapter now recycles retired slots with incremented generations
after dispatch, not between substeps with pending notifications.

`--multi-shadow DYLIB` and `--multi-events DYLIB` use independent
contexts for all worlds, including those with only a plane. Bullet
construction registers an instance; destruction releases its host.
The Lua window selects metrics only. See [multi-world results](../results/multi/REPORT.md)
for observed lifetimes, limits and reproduction.

`--multi-bench DYLIB` uses the same takeover as `--multi-events`, without
per-step fleet and terrain logs. Its timer includes lookup and dispatch.
All event modes grow a per-world contact buffer across substeps, reuse it
after dispatch and free it at final report. `JPEAK` is the maximum queued
count since creation, not a measurement-window count. See the
[paired stress results](../results/multi/PERFORMANCE.md).

`--multi DYLIB` is the standard adaptive Jolt takeover with
[flag-based event filtering](../results/multi/SPARSE.md). `--multi-sparse`
is its original spelling. Use `--multi-bench` for full delivery.
It requires the optional `step_sparse` ABI suffix. Each substep borrows a
slot-indexed generation table until all workers finish. The flag is a proxy,
not proof of Lua subscription. Either side matching retains all points for
that pair. Dispatch uses current callbacks; registering during dispatch
cannot recover discarded points but can affect retained events in the batch.
Run `tools/contact_audit.py DIR MODULE DYLIB --sparse --late --run` for
the real delivery control, distinct from the full-stream audit below.

`--multi-ablation DYLIB` is a disposable diagnostic only. `tools/ablation.py`
sets `DJ_ABLATION` per process and uses the same fixed-four module for all
six modes. Only the measured world's window changes delivery; other worlds,
warmup and the post-window steps retain full events. Some modes intentionally
suppress callbacks. See [measurements](../results/multi/ABLATION.md).

`--multi-blocks DYLIB` uses the same module for fixed budgets 1 and 4.
`tools/ablation.py --blocks` alternates A/D/E/F within the measured world.
See [within-world crossover](../results/multi/BLOCKS.md).

`--multi-audit DYLIB` keeps full dispatch and checks the sparse decision
against actual Lua entry. See [subscription timing](../results/multi/CONTACT_AUDIT.md)
for a reproduced same-batch false negative.
