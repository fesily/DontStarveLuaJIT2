# DST Jolt experiments

For the independent hosted build see [runtime build switches](adapter/README.md#hosted-world-ownership).
Historical phase timings and ablation runs require a host built with `-DDJ_EXPERIMENTS=ON`.

Start with the [hosted game results and implementation map](results/soak/README.md)
for the current takeover experiment. The [adapter](adapter/README.md) retains
Bullet objects and the outer clock. No experiment changes the default game backend.

## Standalone prototype

Independent prototype for step 1 of
[`docs/bullet-jolt-compat-design.md`](../../docs/bullet-jolt-compat-design.md):
a value-only backend boundary around a per-world Jolt `PhysicsSystem`, with
same-frame input freeze, `Update` x N, final-transform extraction, merge, and
caller-thread motion/contact commit.

The standalone probe does not link Bullet or load DST or Lua.

## Layout

- [Adapter sources](../../3rd/jolt_adapter/README.md) build independently of these tests.
- `3rd/jolt_adapter/src/types.hpp` — value types, `EntityHandle` (slot + generation), commands,
  `StepInput` / `StepOutput`, status and stats.
- `3rd/jolt_adapter/src/jolt_backend.{hpp,cpp}` — Jolt backend. Jolt headers stay in the `.cpp`;
  the public boundary exposes only values and handles.
- `3rd/jolt_adapter/src/contact_merge.{hpp,cpp}` — canonical A/B + normal normalization, stable
  sorting, explicit capacity errors, deterministic hashing.
- `src/driver.{hpp,cpp}` — game-side simulation table and consumer: fixed-step
  accumulator, command queue, handle validation, real transform writes, contact
  callback dispatch, recursive-step refusal.
- `src/scenario.{hpp,cpp}` — reproducible scenes and per-step command streams.
- `src/self_test.cpp` — correctness checks for the 2.1/2.2 requirements.
- `src/bench.cpp`, `src/main.cpp` — benchmark process and CLI.
- `tools/run_experiment.py` — interleaved multi-process 5-round experiment and
  report generator.

## Build

Fresh builds pin Jolt `v5.7.0` (`cf16769bb0ede9c45d57d06068ff0689e9702f5c`).
Use a separate build directory and `-DDS_JOLT_COMMIT=0373ec0dd762e4bc2f6acdb08371ee84fa23c6db`
for historical v5.3.0 results. Fixed Jolt options are set in
`3rd/jolt_adapter/CMakeLists.txt` (single precision, asserts off, RTTI/exceptions off, LTO off,
debug renderer/profiler off).

```sh
cmake -S tests/jolt -B builds/jolt-proto -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build builds/jolt-proto -j
```

CMake fetches the pinned Jolt commit with `FetchContent`. For an offline build,
clone that commit and pass `-DDS_JOLT_SOURCE_DIR=/path/to/JoltPhysics`; CMake
checks the checkout's `HEAD`.

## Correctness self-test

```sh
./builds/jolt-proto/jolt_same_frame_probe --self-test
# or: ctest --test-dir builds/jolt-proto --output-on-failure
```

Covered checks:

- zero-substep update still applies inputs and extracts transforms; three
  requested substeps clipped to two return three while executing two;
- zero-substep teleport is visible immediately and does not replay old
  collisions;
- multi-substep early contact is retained while the committed transform is the
  final separated position;
- a just-slept body is still extracted every step, with no synthesized contacts;
- contact midpoint lies on the contact plane, normal is unit and points B → A;
  swapping receivers swaps A/B and flips the normal;
- serial vs parallel extraction produce identical transforms/events; shuffled
  raw contact chunks merge identically;
- callback deletion reuses the slot with a new generation, later stale events
  are skipped; callback failure reports the first failing index; recursive step
  is refused;
- explicit contact capacity overflow error; filter suppression/restoration;
  sealed output must be released before the next step;
- create/destroy cycles return mappings to zero; moving/dense scenarios consume
  motion and contacts.

## Single-process benchmark

```sh
./builds/jolt-proto/jolt_same_frame_probe \
  --scenario heavy --config JN+ --threads 4 \
  --warmup 120 --sample 600 --round 0 --seed 1234
```

Configurations:

- `J1`: thread budget 1 (caller only), serial extraction.
- `JN`: thread budget N including caller, serial extraction.
- `JN+`: same as `JN`, parallel extraction in stable slot chunks.

Scenarios:

- `small`: 256 dynamic spheres moving in free space (no contacts, zero gravity).
- `heavy`: static floor + 128 stacks × 16 boxes = 2048 dynamic bodies in dense
  contact with little movement (2049 alive bodies including floor).
- `move_no_contact`, `dense_contact`: 64-body versions used by correctness tests.

The process prints JSON with one row per sample step (`input_us`, `update_us`,
`extract_us`, `merge_us`, `commit_motion_us`, `commit_contact_us`, `total_us`,
`tasks`, `motions`, `contacts`, `buffer_peak`, `growths`, observed thread
counts, pending tasks, normalized hashes) plus totals and checks.

## Revised experiment

Use separate fresh output directories for collection. Run sequentially without
other load. Analysis is offline and can be repeated against the archived
`results/pipeline` and `results/scaling` directories instead.

```sh
python3 tests/jolt/tools/pipeline.py builds/jolt-proto/jolt_same_frame_probe builds/jolt-main
python3 tests/jolt/tools/analyze_pipeline.py builds/jolt-main
python3 tests/jolt/tools/pipeline.py builds/jolt-proto/jolt_same_frame_probe builds/jolt-scale --sweep
python3 tests/jolt/tools/analyze_pipeline.py builds/jolt-scale
python3 tests/jolt/tools/test_pipeline.py
```

Each process runs one configuration. Rotate the starting configuration and
reverse order on alternate rounds. The main matrix runs 56 configurations for
five rounds of 120 warmup + 600 measured steps. The exploratory `ground` sweep
uses 128 through 8192 dynamic bodies, 1/2/4/6/8 threads including the caller,
60 warmup + 120 measured steps, one full verification and three lightweight
runs per combination. All runs use the same seed, not independent worlds.
The archived build used `builds/jolt-proto-fetch`, Release, pinned Jolt.

`--mode` selects the final stage of a cumulative pipeline:

| Mode | Last included work |
| --- | --- |
| `physics` | Apply commands and run Update without a listener |
| `collect` | Listen on workers and gather raw contacts on caller |
| `extract` | Read final transforms and count active bodies |
| `merge` | Pack motions, normalize and sort contacts, seal output |
| `consume` | Write entity state, check handles and sum selected fields |
| `hash` | Replace lightweight sum with full bytewise FNV (legacy default) |

`update_us` includes work inside Update, not `gather_us`. Total time includes
input freeze and output release, not scenario command generation, file I/O or
process startup. Neither consumer calls Lua. Compare per-stage timings as
well as total p50/p95; do not infer scheduling time from Update. The lightweight
sum is not a correctness hash. Only `hash` reads every output field for FNV.

Field scenarios use `--count` (default 1024) upright, translation-only
capsules plus a static floor. `capsule` uses a centered shape; `ground`
uses a single child offset by +1 Y. Both have spacing 2. `crowd` reduces
spacing to 0.995 for diameter 1; `mask` rejects contacts between checkerboard
neighbors. This tests dense contact, not a verified island count. `sparse`
allows 15/16 of the spaced grid to sleep. `churn` replaces 1/64 of the grid
per step. `--subscription` filters notifications, not physical collisions,
using a deterministic slot sample of dynamic bodies only. The floor never
opts in for partial subscriptions. The 1% and 10% cases emit 12 and 106 points.

`manifest.json` records the ordered cases, executable digest and self-test.
`steps.zip` contains `<round>-<case index>.json`. The analyzer refuses missing
samples, unexpected counts, skipped commits, pending extraction tasks, invalid
timings or mismatched per-step signatures within each comparable output mode.
It checks motion invariance across subscription levels. Hash checks do not
cover partial pipelines without output. The generated `summary.json` retains
per-round metrics; `REPORT.md` compares medians, absolute costs and paired wins
per workload rather than making a single deployment decision.

## Adaptive experiment

[Results](results/adaptive/REPORT.md). To collect into a fresh directory or
recompute the archived results without running any physics:

```sh
python3 tests/jolt/tools/adaptive.py builds/jolt-auto --exe builds/jolt-proto-fetch/jolt_same_frame_probe
python3 tests/jolt/tools/adaptive.py tests/jolt/results/adaptive
```

`--config auto --threads 4` keeps a caller-only executor and a three-worker
pool alive. All substeps of one outer update use the same executor. Extraction
stays serial. No world cloning, thread creation on transition or frame delay.
Use completed-step observations, not clock time, to keep decisions repeatable:

```
A = active rigid bodies at end of update
P = floor(total listener contact points before subscription filtering / substeps)
score = A + 2 * max(P - A, 0)
```

Start serial. Promote after two consecutive scores >= 1536, demote after
four <= 1152. Other scores reset the pending streak. Zero-substep calls do
not vote. These are experimental M4 thresholds, not portable defaults.
`physics` mode has no listener and therefore only uses A. Counted points
are manifold reports, not unique pairs or solver constraints.

`wave` uses the same bodies throughout: each 300 steps, relocate and reset
velocities at step 120 (dense grid) and 240 (spaced grid). Sample steps
60 through 659 inclusive. The primary measure is mean wall time including
all relocations, not p50 which mostly reflects the spaced phase. The
analyzer checks all 600 per-step budgets, point counts, motion and contact
signatures within each mode, including motion invariance when notifications
are disabled. The transition window includes relocation and cannot be
interpreted as the cost of switching executors alone.

Godot reference: at `a7f39f70ebe0a8a03018e136473c2d10f0d344a7`,
[JoltSpace3D](https://github.com/godotengine/godot/blob/a7f39f70ebe0a8a03018e136473c2d10f0d344a7/modules/jolt_physics/spaces/jolt_space_3d.cpp#L193)
passes its stored job system to Update, and
[JoltJobSystem](https://github.com/godotengine/godot/blob/a7f39f70ebe0a8a03018e136473c2d10f0d344a7/modules/jolt_physics/spaces/jolt_job_system.cpp#L163)
gets concurrency from the worker pool. The explicit switch here is our own
experiment. Jolt's [collision job sizing](https://github.com/jrouwe/JoltPhysics/blob/0373ec0dd762e4bc2f6acdb08371ee84fa23c6db/Jolt/Physics/PhysicsSystem.cpp#L786)
is a separate internal mechanism.

## Workload transfer experiment

[Results](results/workloads/REPORT.md). The question is whether predicting
load from commands transfers beyond the long, periodic `wave` fixture.
Keep `auto` unchanged. `fast` promotes immediately on at least 256 create or
teleport commands, or after one high score instead of two. The four-step
demotion rule stays fixed. This tests the combined policy, not the two
signals independently. The policy never reads the scenario or future inputs.

```sh
python3 tests/jolt/tools/workloads.py builds/jolt-workloads --exe builds/jolt-proto-fetch/jolt_same_frame_probe
python3 tests/jolt/tools/workloads.py tests/jolt/results/workloads
```

Use 576 and 1024 upright capsules on a floor. The same four seeds and rotated
policy order apply to all three scenes. Keep all transition frames. After a
144-step warmup, sample 576 steps (12 burst cycles or four traffic cycles).

| Scene | Intervention | Question |
| --- | --- | --- |
| `burst` | Compress the grid for 1-8 steps every 48 steps, then spread it out. | Does promotion arrive before the burst ends? |
| `scatter` | Same command counts and timing, but translate the spaced grid. | How much do false positives cost without extra contacts? |
| `traffic` | Frictionless opposing lanes driven by seeded velocities every 12 steps; reverse every 72. No teleports. | Does steady interaction get missed by a contact-count threshold? |

Compare four policies on each paired seed. `loop_wall_us` and `loop_cpu_us`
cover the sample loop including scenario commands and recording, but not
startup, warmup or JSON serialization. On this macOS build `std::clock`
measures process CPU time, not energy or game-thread latency. The distribution
of `total_us` covers only the driver step. Report both: the 99th percentile
is based on only about six samples per run. Check full output signatures in a
separate process, and compare workload counts and budgets to measured runs.

Do not promote a new default on mean wall time alone. Inspect burst tails,
false-positive overhead, and process CPU against both fixed alternatives.
These fixtures are not evidence of the frequency of any workload in DST.
Before further threshold tuning, collect per-step distributions of commands,
active bodies, contacts, event subscriptions and actual game-side consumption
from representative sessions. Replay entire sessions with a held-out map or
save, keeping time order and measuring the whole game tick under CPU contention.

## Captured stress worlds

[Reconstruction report](results/stress/REPORT.md) and [per-snapshot profiles](results/stress/summary.json).
The archive contains numeric physics inputs only, not game saves, scripts, mesh geometry,
memory addresses or persistent IDs. No game installation is needed for replay:

```sh
python3 -B tests/jolt/tools/stress_world.py tests/jolt/results/stress --exe builds/jolt-proto/jolt_same_frame_probe
python3 -B tests/jolt/tools/test_stress_world.py
```

The source is the Android 2.3.1 hosted fixture under Mac.apk, not a phone or
a dedicated server. Both scenes use `tests/performance/stress_scenes.py`.
The first window measures sustained combat; the second includes freezing
and a steep drop in activity. Source counts include ambient objects and
secondary spawns. One accepted diagnostic run per scene; the harness
terminates the process after the end checks, not a graceful shutdown test.

`worlds.zip` stores one JSON member per scene. Its `fields` names each
column of the body rows. Every 60th prediction entry captures the whole
collision array before damping and solving. `index` is local to that frame.
Every collision pass records manifold and point totals. The input captures
Y capsules (sx radius, sy cylinder half-height, sz up axis), spheres, local
Y offsets, mass via inverse mass, filters, material, linear velocity and
activation. Inputs have identity rotations and locked dynamic rotation.
The importer validates these assumptions and uses the observed horizontal
plane, gravity -40 and 1/60 s step. Static triangle meshes are counted but
excluded; any observed mesh contact rejects the archive. Missing broadphase
work from those meshes still matters for timing.

Each snapshot starts a new Jolt world twice, using one and four threads.
The replay requires the same initial awake count and equal full output
hashes across those budgets. It does not equate Jolt reports to Bullet
cached contacts. Coefficients are copied numerically, not calibrated for
different damping, material mixing or solver equations. No force history,
warm-start impulses, persistent contact cache, per-tick AI commands or
entity lifetimes are reconstructed. Do not time this as continuous gameplay.

To recapture, follow the [Android fixture prerequisites](../android/README.md)
and use trusted local snapshots. The diagnostic overlay uses the stock
replacement builder with a generated wrapper in a fresh build directory;
never use these timings as an uninstrumented baseline. Example paths from
this checkout (use new output names on subsequent runs):

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/jolt-capture
export ORCA_BACKGROUND_LAUNCH=1
python3.12 -B tests/android/stress_ab.py --arms stock --stock-module builds/jolt-capture/libbullet282_stock.so \
  --scene 1504 --snapshot builds/fixture-v2/world --fixed-spawn 0,0 --warmup-ticks 180 --ticks 300 \
  --menu-timeout 90 --output builds/model1504
python3.12 -B tests/android/stress_ab.py --arms stock --stock-module builds/jolt-capture/libbullet282_stock.so \
  --scene 1060 --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 --warmup-ticks 60 \
  --ticks 150 --menu-timeout 90 --output builds/model1060
python3.12 -B tests/jolt/tools/stress_world.py builds/model-report --exe builds/jolt-proto/jolt_same_frame_probe \
  --capture builds/model1504 builds/model1060
```

## Continuous replay and small objects

[Behavior report](results/trace/REPORT.md). Replay the value-only archive without a game install:

```sh
python3.12 -B tests/jolt/tools/trace_world.py tests/jolt/results/trace --exe builds/jolt-proto/jolt_same_frame_probe
```

For new data use the captured-world commands above with `--trace` after
the build directory in `build_capture.py`, fresh directories and
`trace_world.py` instead of `stress_world.py` for the final import.
The archived 1504 run predates the additional 1060 position probe.

Trace IDs are local broadphase proxy IDs, not game entity IDs. A proxy
replacement appears as removal and creation. Compare the previous completed
outer step to the next prediction entry, applying only changed axes of
linear velocity, explicit position differences, damping, filters and
lifecycle changes. These are inferred boundary deltas: identical writes,
forces and intermediate script calls are not observable. No periodic resets.
The static mesh exclusion is the same as for snapshot imports. Integrity
checks on command counts and source logs are not solver similarity checks.

Stress acceptance only guards against failed updates, nonfinite dynamic
positions/speeds, extreme excursions and falling far through the floor.
The bounds are scenario-specific. Separately, watch the 1060 radius-0.2
capsules (group 1024, mask 32). Position samples are taken before prediction;
compare each with the prior Jolt step's result, excluding creation. Reject
position corrections on watched tracks. Report differences in visible arc,
first approach to the ground, horizontal endpoint and brief vertical motion
before removal. This is an open-loop observation test, not a requirement for
matching every coordinate, nor proof of matching landing events or gameplay.
The ballistic control removes subsequent velocity commands for these objects.

## Runtime adapter

See [adapter build, native fixtures and hosted ELF checks](adapter/README.md).
These are separate tests, not an in-game backend switch.

## Controlled small bodies

[Drop and slide report](results/drops/REPORT.md). Offline replay of the eight
launches and optional stability runs with product material mixing:

```sh
python3.12 -B tests/jolt/tools/drops.py tests/jolt/results/drops \
  --exe builds/jolt-proto-fetch/jolt_same_frame_probe --stress tests/jolt/results/trace/inputs.zip
```

Use `--check` to avoid rewriting the summary. With Python 3.10+ CTest runs
the small-body comparison without the stress archive. For a fresh capture:

```sh
python3.12 -B tests/jolt/tools/build_capture.py builds/drop-module --drops
ORCA_BACKGROUND_LAUNCH=1 python3.12 -B tests/jolt/tools/capture_drops.py \
  --stock-module builds/drop-module/libbullet282_stock.so \
  --snapshot builds/fixture-v2/auto1060/world.snapshot --fixed-spawn=-16,-16 \
  --menu-timeout 90 --output builds/drop-fixture
python3.12 -B tests/jolt/tools/drops.py builds/drop-report --capture builds/drop-fixture \
  --exe builds/jolt-proto-fetch/jolt_same_frame_probe --stress tests/jolt/results/trace/inputs.zip
```

## Legacy hash experiment

```sh
python3 tests/jolt/tools/run_experiment.py \
  --warmup 120 --sample 600 --rounds 5 --threads 4
```

Runs the self-test, then each `(scenario, config, round)` in its own process
with configurations interleaved by round. Writes:

- `builds/jolt-legacy/summary.json`
- `builds/jolt-legacy/REPORT.md`

Stable-gain criterion from the design: heavy scenario paired p50 decreases in
all five rounds, and regular scenario median p95 increase is at most 5%.
`commit ratio` is `(sum(commit_motion_us) + sum(commit_contact_us)) / sum(total_us)`
over the same sample window.

## Contract and implementation notes

- Handles are `slot + generation`; destroy invalidates the handle before release
  and slot reuse gets a new generation. The contact listener reads a frozen
  body-index → handle snapshot.
- Each substep calls `PhysicsSystem::Update(fixedDt, 1, ...)`, waits for
  completion and checks the update error mask. Worker threads copy contact
  values into per-thread scratch buffers only.
- Extraction runs after all simulation jobs complete, while the world is
  read-only. It reads every alive body (including sleeping and teleported), by
  stable slot order into disjoint slot slots; parallel extraction uses Jolt
  jobs in chunks of 128 slots. Output buffers are sealed until `releaseOutput()`.
- Contact `point` is the midpoint of Jolt's On1/On2 world contact points;
  `normal` is unit and points from B to A. Each reported manifold point is kept.
  A/B and normal are canonicalized by handle order, then sorted by
  `(substep, a, b, point, normal)` for worker-order independence.
- Collision filters use a 32-bit group membership/accept mask. Sensors currently
  produce contact notifications the same way as ordinary bodies; the game's
  actual sensor notification rule is still unverified.
- Not in this prototype: Bullet object/vtable layout, game query bridge,
  MotionState interpolation, constraints/vehicles/soft bodies, Lua dispatch
  parameters, or Android shadow-mode integration.

## Results

[Main matrix](results/pipeline/REPORT.md) | [Ground scaling](results/scaling/REPORT.md)
| [Interpretation and original run](results/REPORT.md)
