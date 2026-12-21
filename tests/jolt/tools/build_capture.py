"""Build a hosted runtime or diagnostic overlay without modifying Android sources."""
from pathlib import Path
import json
import sys
from multi_overlay import ADAPTER

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "android"))
import build_bullet282_full as builder

RUNTIME_MODES = ("--multi-runtime", "--multi-runtime-optimized")
FREEZE_MODES = ("--multi-freeze-audit", "--multi-freeze", "--multi-freeze-long", "--multi-motion",
                "--multi-motion-abba", "--multi-optimized")
SPARSE_MODES = ("--multi", "--multi-sparse", "--multi-phases", "--multi-phases-skip", "--multi-queries", *FREEZE_MODES)
BENCH_MODES = (*SPARSE_MODES, "--multi-bench", "--multi-ablation", "--multi-blocks", "--multi-audit")


def multi_overlay(output, wrapper, events):
    from multi_overlay import configure
    return configure(builder, output, wrapper, events, Path(sys.argv[3]).resolve(strict=True),
                     runtime=sys.argv[2] in RUNTIME_MODES,
                     bench=sys.argv[2] in BENCH_MODES,
                     phases=sys.argv[2] in ("--multi-phases", "--multi-phases-skip"),
                     skip_equal=sys.argv[2] == "--multi-phases-skip",
                     queries=sys.argv[2] in ("--multi-queries", *FREEZE_MODES),
                     freeze=sys.argv[2] in FREEZE_MODES,
                     continuous=sys.argv[2] in ("--multi-freeze-long", "--multi-motion", "--multi-motion-abba",
                                                "--multi-optimized"),
                     motion_abba=sys.argv[2] in ("--multi-motion-abba", "--multi-optimized"),
                     optimized=sys.argv[2] in ("--multi-optimized", "--multi-runtime-optimized"),
                     motion=sys.argv[2] == "--multi-motion",
                     detailed=sys.argv[2] == "--multi-freeze-audit",
                     audit=sys.argv[2] == "--multi-audit",
                     ablation=sys.argv[2] in ("--multi-ablation", "--multi-blocks"),
                     blocks=sys.argv[2] == "--multi-blocks",
                     sparse=sys.argv[2] in SPARSE_MODES)


def main():
    clock = None
    transitions = sys.argv[2:3] == ["--runtime-transitions"]
    if transitions:
        del sys.argv[2]
        if len(sys.argv) != 4 or sys.argv[2] != "--multi-runtime-optimized":
            raise ValueError("--runtime-transitions requires --multi-runtime-optimized DYLIB")
    if len(sys.argv) >= 4 and sys.argv[2] == "--thread-clock":
        clock = Path(sys.argv[3]).resolve(strict=True)
        del sys.argv[2:4]
        if sys.argv[2:] and sys.argv[2] not in ("--multi", "--multi-queries"):
            raise ValueError("thread clock supports stock, --multi or --multi-queries")
    output = Path(sys.argv[1]).resolve()
    output.mkdir(parents=True, exist_ok=False)
    wrapper = builder.WRAPPER_SRC.read_text()
    replace = len(sys.argv) == 4 and sys.argv[2] == "--replace-drops"
    shadow = replace or (len(sys.argv) == 4 and sys.argv[2] == "--shadow")
    early = len(sys.argv) == 4 and sys.argv[2] in ("--world-shadow", "--world-events")
    terrain = early or (len(sys.argv) == 4 and sys.argv[2] in ("--terrain-shadow", "--terrain-events"))
    boats = terrain or (len(sys.argv) == 4 and sys.argv[2] in ("--boats-shadow", "--boats-events"))
    schedules = {"--events-1": 1, "--events-4": 4, "--events-auto": 0, "--boats-events": 0, "--terrain-events": 0}
    schedules["--world-events"] = 0
    events = len(sys.argv) == 4 and sys.argv[2] in schedules
    takeover = events or (len(sys.argv) == 4 and sys.argv[2] == "--replace-live")
    live = boats or takeover or (len(sys.argv) == 4 and sys.argv[2] == "--live")
    terrain_audit = sys.argv[2:] == ["--audit-terrain"]
    audit = terrain_audit or sys.argv[2:] in (["--audit"], ["--audit-drops"])
    drops = terrain_audit or shadow or sys.argv[2:] in (["--drops"], ["--audit-drops"])
    trace = drops or sys.argv[2:] == ["--trace"]
    lifecycle = sys.argv[2:] == ["--audit-world"]
    stock_runtime = sys.argv[2:] == ["--stock-runtime"]
    multi = len(sys.argv) == 4 and sys.argv[2] in (*RUNTIME_MODES, "--multi-shadow", "--multi-events", *BENCH_MODES)
    if sys.argv[2:] and not (trace or live or audit or lifecycle or multi or stock_runtime):
        raise ValueError("expected OUTPUT [--multi-runtime DYLIB|--multi-runtime-optimized DYLIB|--multi-optimized DYLIB|--multi-motion-abba DYLIB|--trace|--drops|--audit|--audit-drops|--audit-terrain|--shadow DYLIB|"
                         "--audit-world|--replace-drops DYLIB|--live DYLIB|--replace-live DYLIB|"
                         "--events-1 DYLIB|--events-4 DYLIB|--events-auto DYLIB|"
                         "--boats-shadow DYLIB|--boats-events DYLIB|--terrain-shadow DYLIB|--terrain-events DYLIB|"
                         "--world-shadow DYLIB|--world-events DYLIB|--multi DYLIB|--multi-queries DYLIB|--multi-freeze-audit DYLIB|--multi-freeze DYLIB|--multi-freeze-long DYLIB|--multi-motion DYLIB|--multi-phases DYLIB|--multi-phases-skip DYLIB|--multi-shadow DYLIB|--multi-events DYLIB|--multi-bench DYLIB|--multi-sparse DYLIB|--multi-ablation DYLIB|--multi-blocks DYLIB|--multi-audit DYLIB]")
    edits = [
        ("static void replace_predict_probe(World *world, float dt)\n{",
         '#include "capture.hpp"\n'),
        ("    g_orig_predict(world, dt);", "    capture_input(world, dt, g_metrics.predict_calls);\n"),
        ("    sample_world_state(world);", "    capture_contacts(world, g_metrics.predict_calls - 1);\n"),
    ]
    if multi:
        wrapper, edits = multi_overlay(output, wrapper, sys.argv[2] != "--multi-shadow")
        if transitions:
            wrapper = "#define DJ_RUNTIME_TRANSITIONS\n" + wrapper
    elif stock_runtime:
        from multi_overlay import runtime_wrapper
        wrapper, edits = runtime_wrapper(wrapper, None), []
    elif clock:
        edits = []
    if lifecycle:
        edits = [
            ("static int replace_step_probe(World *world, float time_step, int max_sub_steps,\n",
             '#include "capture.hpp"\nextern "C" unsigned long pthread_self();\n'),
            ("    bool track = track_world(world);", """
    auto &w = *reinterpret_cast<btDiscreteDynamicsWorld *>(world);
    u64 shapes = 0;
    int dynamic = 0;
    for (int i = 0; i < w.getNumCollisionObjects(); ++i) {
        auto *obj = w.getCollisionObjectArray()[i];
        unsigned type = obj->getCollisionShape()->getShapeType();
        shapes |= 1ull << (type < 63 ? type : 63);
        dynamic += !obj->isStaticOrKinematicObject();
    }
    emit_model("JWORLD %p %lu %d %d %d %d %llu %g %g %g %g\\n", world, pthread_self(),
               int(measuring), w.getNumCollisionObjects(), dynamic,
               w.btDiscreteDynamicsWorld::getNumConstraints(), shapes,
               w.getGravity().x(), w.getGravity().y(), w.getGravity().z(), fixed_time_step);
"""),
        ]
    if live:
        library = Path(sys.argv[3]).resolve(strict=True)
        adapter = ADAPTER
        from multi_overlay import stage_live
        stage_live(adapter, output)
        edits[:2] = [
            ("static int measurement_boundary(lua_State *L)",
             '#include "capture.hpp"\n'
             f'#define DJ_BACKEND_PATH {json.dumps(str(library))}\n#include "live.hpp"\n'),
            ("    g_orig_predict(world, dt);", "    if (dt != 1.f / 60) live::fail(\"dt\");\n"),
            ("        measuring = false;", "        live::finish();\n"),
            ("    u64 started = track ? now_ns(kClockMonotonic) : 0;",
             "    const auto base = g_metrics.predict_calls;\n    if (track) live::prepare(world);\n"),
            ("    return result;", "    if (track) live::advance(world, base, g_metrics.predict_calls);\n"),
        ]
        if boats:
            edits[0] = (edits[0][0], "#define DJ_BOATS\n" + edits[0][1])
        if terrain:
            (output / "terrain.hpp").write_bytes((adapter / "terrain.hpp").read_bytes())
            edits[0] = (edits[0][0], "#define DJ_TERRAIN_MODE\n" + edits[0][1])
        if takeover:
            from multi_overlay import stage_solver
            stage_solver(adapter, output)
            edits = [(edits[0][0], edits[0][1] + '#include "replace_live.hpp"\n'), edits[2]]
            if events:
                edits[0] = (edits[0][0], f"#define DJ_SCHEDULE {schedules[sys.argv[2]]}\n"
                            "#define DJ_EVENTS\n" + edits[0][1])
                edits[1] = (edits[1][0], "        takeover::report();\n        takeover::reset_events();\n" + edits[1][1])
                edits.extend([
                    ("        measuring = true;", "        takeover::owner = pthread_self();\n"),
                    ("    int result = g_orig_step(world, time_step, max_sub_steps, fixed_time_step);",
                     "    if (track) takeover::enter();\n"),
                    ("    if (track) {\n#ifdef BT_FIXTURE_MOTION\n        g_metrics.stepping = nullptr;",
                     "    if (track) takeover::dispatch(world);\n"),
                ])
            for name, args, call in [
                ("predict", ", dt", "begin(world, dt)"),
                ("collision", "", "clear_warmup(world)"),
                ("islands", "", "validate(world)"),
                ("solve", ", info", "solve()"),
                ("integrate", ", dt", "commit(world)"),
            ]:
                anchor = f"\n    g_orig_{name}(world{args});"
                if wrapper.count(anchor) != 1:
                    raise RuntimeError(f"fixture changed: {anchor}")
                wrapper = wrapper.replace(anchor, f"\n    fixture.{call};")
        edits = [(anchor, text.replace("live::", "fixture.").replace("takeover::", "fixture."))
                 for anchor, text in edits]
        context = "takeover::Solver" if takeover else "live::World"
        edits[0] = (edits[0][0], edits[0][1] + f"static {context} fixture;\n")
        if early:
            header = adapter / "world_scope.hpp"
            (output / header.name).write_bytes(header.read_bytes())
            edits[0] = (edits[0][0], edits[0][1] + '#include "world_scope.hpp"\n')
            edits.extend([
                ("        g_metrics = {};", "        world_scope::boundary();\n"),
                ("        measuring = false;", "        world_scope::close();\n"),
                ("    bool track = track_world(world);", "    world_scope::select(world);\n"),
            ])
            guard = "    if (!measuring || world_body_count(world) <= 0) return false;"
            if wrapper.count(guard) != 1:
                raise RuntimeError("world guard changed")
            wrapper = wrapper.replace(guard, "    if (!world_scope::selected(world)) return false;")
            edits.append(("static bool track_world(const World *world)",
                          "namespace world_scope { bool selected(const World *); }\n"))
    if trace:
        edits[0] = ("static int replace_step_probe(World *world, float time_step, int max_sub_steps,\n",
                    '#include "capture.hpp"\n#include "trace.hpp"\n')
        edits[1] = ("    g_orig_predict(world, dt);", "    trace_before(world, dt, g_metrics.predict_calls);\n")
        edits.append(("    int result = g_orig_step(world, time_step, max_sub_steps, fixed_time_step);",
                      "    if (track) trace_first = true;\n"))
        anchor = "    int result = g_orig_step(world, time_step, max_sub_steps, fixed_time_step);"
        after = "\n    if (track && !trace_first) trace_after(world);"
        if shadow:
            library = Path(sys.argv[3]).resolve(strict=True)
            adapter = ADAPTER
            for path in [adapter / "include/backend_api.h", adapter / "shadow.hpp"]:
                (output / path.name).write_bytes(path.read_bytes())
            edits[0] = (edits[0][0], edits[0][1] +
                        f'#define DJ_BACKEND_PATH {json.dumps(str(library))}\n#include "shadow.hpp"\n')
            edits[-1] = (anchor, edits[-1][1] +
                         "    const auto before = g_metrics.predict_calls;\n"
                         "    if (track && !before) shadow_begin(world);\n")
            edits[1] = (edits[1][0], edits[1][1] + "    shadow_dt(dt);\n")
            if replace:
                header = adapter / "replace_drops.hpp"
                (output / header.name).write_bytes(header.read_bytes())
                edits[0] = (edits[0][0], edits[0][1] + '#include "replace_drops.hpp"\n')
                edits[1] = (edits[1][0], edits[1][1] + "    takeover::isolate(world);\n")
                edits.append(("    g_orig_solve(world, info);", "    takeover::check(world);\n"))
                after = "\n    if (track && !trace_first) takeover::publish(world);\n" + after
            else:
                after += "\n    if (track) shadow_end(before, g_metrics.predict_calls);"
        wrapper = wrapper.replace(anchor, anchor + after)
        (output / "trace.hpp").write_bytes((HERE / "trace.hpp").read_bytes())
        (output / "body_snapshot.hpp").write_bytes((ADAPTER / "body_snapshot.hpp").read_bytes())
    if drops:
        edits[0] = (edits[0][0], edits[0][1] + '#include "drops.hpp"\n')
        edits.append(("    g_metrics.integrate_ns_total += now_ns(kClockMonotonic) - started;",
                      ("    takeover::commit(world, g_metrics.predict_calls);\n" if replace else "") +
                      "    observe_drops(world, g_metrics.predict_calls);\n"))
        (output / "drops.hpp").write_bytes((HERE / "drops.hpp").read_bytes())
    if audit:
        if terrain_audit:
            (output / "terrain.hpp").write_bytes((ADAPTER / "terrain.hpp").read_bytes())
            edits[0] = (edits[0][0], edits[0][1] + '#include "terrain.hpp"\n#define DJ_TERRAIN_AUDIT\n')
        edits[0] = (edits[0][0], edits[0][1] + '#include "audit.hpp"\n')
        edits[1] = (edits[1][0], '    audit_inputs(world, g_metrics.predict_calls);\n')
        (output / "audit.hpp").write_bytes((HERE / "audit.hpp").read_bytes())
    if clock:
        edits.extend([
            ("static void (*original_openlibs)", f'#define DJ_CLOCK_PATH {json.dumps(str(clock))}\n' + """
extern "C" void *dlopen(const char *, int);
extern "C" void *dlsym(void *, const char *);
extern "C" void lua_pushnumber(lua_State *, double);
static int thread_clock(lua_State *L)
{
    using Clock = double (*)(u64 *);
    static Clock read_clock;
    if (!read_clock) {
        void *lib = dlopen(DJ_CLOCK_PATH, 2);
        if (!lib) return 0;
        read_clock = reinterpret_cast<Clock>(dlsym(lib, "dj_thread_clock"));
        if (!read_clock) return 0;
    }
    u64 id = 0;
    double value = read_clock(&id);
    lua_pushnumber(L, value);
    lua_pushnumber(L, static_cast<double>(id));
    return 2;
}
"""),
            ("    lua_pushcclosure(L, measurement_boundary, 0);",
             '    lua_pushcclosure(L, thread_clock, 0);\n    lua_setfield(L, -10002, "DJ_THREAD_CLOCK");\n'),
        ])
    for anchor, insertion in edits:
        if wrapper.count(anchor) != 1:
            raise RuntimeError(f"fixture changed: {anchor}")
        wrapper = wrapper.replace(anchor, insertion + anchor)
    if not stock_runtime and not any(mode in sys.argv for mode in RUNTIME_MODES):
        wrapper = "#define DJ_EXPERIMENTS\n" + wrapper
    builder.WRAPPER_SRC = output / "capture.cc"
    builder.WRAPPER_SRC.write_text(wrapper)
    if not stock_runtime and not any(mode in sys.argv for mode in RUNTIME_MODES):
        (output / "capture.hpp").write_bytes((HERE / "capture.hpp").read_bytes())
    sys.argv = [sys.argv[0], "--profile", "stock", "--output", str(output), "--jobs", "8"]
    return builder.main()


if __name__ == "__main__":
    sys.exit(main())
