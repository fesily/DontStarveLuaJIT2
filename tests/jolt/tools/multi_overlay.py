"""Per-world diagnostic overlays, generated only in the run's build directory."""
import json
import re
from pathlib import Path

ADAPTER = Path(__file__).resolve().parents[3] / "3rd/jolt_adapter"


def stage_live(adapter, output, runtime=False):
    for header in ("include/backend_api.h", "body_snapshot.hpp", "live.hpp", "host_bridge.hpp",
                   "body_slots.hpp", "body_shapes.hpp", "body_sync.hpp", "boat_sync.hpp"):
        path = adapter / header
        (output / path.name).write_bytes(path.read_bytes())
    if not runtime:
        (output / "shadow_step.hpp").write_bytes((adapter / "shadow_step.hpp").read_bytes())


def stage_solver(adapter, output, runtime=False):
    for header in ("replace_live.hpp", "contact_dispatch.hpp"):
        (output / header).write_bytes((adapter / header).read_bytes())
    if not runtime:
        (output / "solver_diagnostics.hpp").write_bytes((adapter / "solver_diagnostics.hpp").read_bytes())


def replace(src, old, new):
    if src.count(old) != 1:
        raise RuntimeError(f"fixture changed: {old}")
    return src.replace(old, new)


def query_sources(paths, directory, output, freeze=False, detailed=False, runtime=False):
    names = []
    permitted = {"addCollisionObject", "removeCollisionObject", "createProxy", "destroyProxy",
                 "getOverlappingPairCache", "processAllOverlappingPairs", "insert", "remove"}
    for key, (file, cls, methods) in enumerate((
        ("btCollisionWorld", "btCollisionWorld",
         "rayTest convexSweepTest contactTest contactPairTest updateSingleAabb updateAabbs "
         "performDiscreteCollisionDetection addCollisionObject removeCollisionObject"),
        ("btDbvtBroadphase", "btDbvtBroadphase",
         "rayTest aabbTest getAabb setAabb setAabbForceUpdate calculateOverlappingPairs "
         "createProxy destroyProxy getOverlappingPairCache"),
        ("btOverlappingPairCache", "btHashedOverlappingPairCache", "findPair processAllOverlappingPairs"),
    )):
        path, = [p for p in paths if p.stem == file]
        code = path.read_text()
        prefix = "void dj_query(const void *, unsigned, unsigned);\n"
        if (freeze or runtime) and key == 1:
            methods += " getBroadphaseAabb collide"
        if runtime:
            prefix = "void dj_runtime_query(const void *, unsigned, bool);\n"
            if key == 0:
                # Proxy cleanup needs the cache but does not consume spatial results.
                prefix += "class btCollisionWorld; class btOverlappingPairCache;\n" \
                          "btOverlappingPairCache *dj_cleanup_cache(btCollisionWorld *);\n"
                anchor = "btCollisionWorld::removeCollisionObject(btCollisionObject* collisionObject)"
                before, after = code.split(anchor)
                code = before + anchor + replace(after, "getBroadphase()->getOverlappingPairCache()->cleanProxyFromPairs",
                                                 "dj_cleanup_cache(this)->cleanProxyFromPairs")
        if freeze and key == 0:
            prefix += """
unsigned long long dj_remove_clock();
void dj_remove_done(const void *, unsigned long long);
struct DjRemoval {
    const void *world;
    unsigned long long start;
    ~DjRemoval() { dj_remove_done(world, start); }
};
"""
        for method in methods.split():
            if freeze and not detailed and method in ("updateSingleAabb", "setAabb"):
                continue
            name = f"{cls}::{method}"
            pattern = rf"{name}\s*\([^;{{}}]*\)\s*(?:const\s*)?{{"
            probe = f"\n    dj_query(this, {key}, {len(names)});"
            if runtime:
                if method in permitted and method != "getOverlappingPairCache":
                    continue
                confirm = int(method == "calculateOverlappingPairs")
                probe = f"\n    dj_runtime_query(this, {key}, {confirm});"
            if freeze and method == "removeCollisionObject":
                probe += "\n    DjRemoval removal{this, dj_remove_clock()};"
            code, n = re.subn(pattern, lambda m: m[0] + probe, code)
            if n != (2 if method == "getOverlappingPairCache" else 1):
                raise RuntimeError(f"unexpected query sites: {name} {n}")
            names.append(name)
        if detailed and key == 1:
            for method, expected in (("collideTV", 6), ("collideTTpersistentStack", 6),
                                     ("insert", 4), ("remove", 5)):
                # Preserve single-statement if/else bodies at each DBVT call site.
                pattern = rf"(?m)^(\s*)([^;\n]*(?:m_sets\[\d\]\.|btDbvt::){method}\([^;\n]+;)"
                code, n = re.subn(pattern, lambda m: m[1] + "{ dj_query(this, 1, " +
                                  str(len(names)) + "); " + m[2] + " }", code)
                if n != expected:
                    raise RuntimeError(f"unexpected DBVT sites: {method} {n}")
                names.append(f"btDbvt::{method}")
        (directory / path.name).write_text(prefix + code)
    if runtime:
        return
    (output / "query_names.inc").write_text(",\n".join(map(json.dumps, names)))
    if freeze:
        (output / "query_guard.inc").write_text(", ".join(
            str(int(name.split("::")[-1] not in permitted)) for name in names))
        (output / "query_dbvt.inc").write_text(str(names.index("btDbvtBroadphase::calculateOverlappingPairs")))


def runtime_wrapper(wrapper, library):
    # Keep the stock loader and its original function pointers, not the Lua benchmark API.
    def splice(text, first, after, replacement=""):
        if text.count(first) != 1 or text.count(after) != 1:
            raise RuntimeError(f"runtime wrapper changed: {first} .. {after}")
        start = text.index(first)
        return text[:start] + replacement + text[text.index(after, start):]

    wrapper = splice(wrapper, "struct Timespec {", "using u8 =", """
extern "C" long write(int, const char *, unsigned long);
extern "C" char __ehdr_start[];
""")
    wrapper = splice(wrapper, "static constexpr int kClockRealtime", "using StepSimulationFn =")
    wrapper = splice(wrapper, "static int g_step_hit_logged;", "static void *full_replace_symbol(", f"""
#include "btBulletDynamicsCommon.h"
extern "C" int snprintf(char *, unsigned long, const char *, ...);
template<class... Args>
static void emit_model(const char *fmt, Args... args) {{
    char line[1024];
    int n = snprintf(line, sizeof(line), fmt, args...);
    if (n > 0 && n < int(sizeof(line))) write(2, line, n);
}}
#define DJ_BACKEND_PATH {json.dumps(str(library))}
#include "runtime_step.hpp"

""")
    wrapper = splice(wrapper, "#ifdef BT_FIXTURE_LUA_CONTACTS\n    if (same_str", "    u64 address = 0;")
    wrapper = splice(wrapper, "#ifdef BT_FIXTURE_LUA_CONTACTS\n    original_pcall", "    dst::sdk::hook::ImagePatchStats")
    if library is None:
        # Keep the stock symbol replacements and installation receipt, no step hooks.
        wrapper = splice(wrapper, "using StepSimulationFn =", "static void *full_replace_symbol(")
        wrapper = splice(wrapper, "    u64 own_vtable = own_world_vtable_symbol();", "    if (module_predict &&")
        wrapper = splice(wrapper, "    static dst::sdk::hook::Patch probe_patches",
                         "    char buf[256];\n    char *p = buf;\n    p = append_text(p, \"[bullet-full-replace] installed")
    return wrapper


def overlay_sources(original, output, queries=False, freeze=False, detailed=False, runtime=False,
                    optimized=False, motion_abba=False, motion=False, phases=False):

    def sources(source, parallel):
        paths = original(source, parallel)
        path, = [p for p in paths if p.name == "btDiscreteDynamicsWorld.cpp"]
        overlay = output / "obj/diagnostics" / path.name
        overlay.parent.mkdir(exist_ok=True)
        if queries:
            query_sources(paths, overlay.parent, output, freeze, detailed)
        if runtime and optimized:
            query_sources(paths, overlay.parent, output, runtime=True)
        code = path.read_text()
        for anchor, name in (("m_latencyMotionStateInterpolation(true)\n\n{", "attach"),
                             ("btDiscreteDynamicsWorld::~btDiscreteDynamicsWorld()\n{", "detach")):
            code = replace(code, anchor, anchor + f"\n    multi::{name}(this);")
        if motion_abba or (runtime and optimized):
            code = ("namespace multi { void stage(void *, unsigned); }\n" + code)
            for indent, kind in (("\t\t\t", "i + 1 < clampedSimulationSteps ? 1 : 2"), ("\t\t", "0")):
                call = "\n" + indent + "synchronizeMotionStates();"
                code = replace(code, call, f"\n{indent}multi::stage(this, {kind});" + call)
            anchor = 'BT_PROFILE("synchronizeMotionStates");'
            code = replace(code, anchor, anchor + """
    extern bool dj_motion_sync(btDiscreteDynamicsWorld *, btAlignedObjectArray<btRigidBody *> &,
                               bool, bool, float, float);
    if (dj_motion_sync(this, m_nonStaticRigidBodies, m_synchronizeAllMotionStates,
                       m_latencyMotionStateInterpolation, m_fixedTimeStep, m_localTime)) return;""")
        if motion:
            code = replace(code, "internalSingleStepSimulation(fixedTimeStep);\n\t\t\tsynchronizeMotionStates();",
                           "internalSingleStepSimulation(fixedTimeStep);\n"
                           "\t\t\tmulti::sync(this, i + 1 < clampedSimulationSteps ? 1 : 2);\n"
                           "\t\t\tsynchronizeMotionStates();")
            code = replace(code, "\n\t\tsynchronizeMotionStates();",
                           "\n\t\tmulti::sync(this, 0);\n\t\tsynchronizeMotionStates();")
            setter = "body->getMotionState()->setWorldTransform(interpolatedTransform);"
            code = replace(code, setter, "multi::observe(this, body, &interpolatedTransform);\n\t\t\t" + setter)
            code = ("class btRigidBody; class btTransform; namespace multi { void sync(void *, unsigned); "
                    "void observe(void *, btRigidBody *, const btTransform *); }\n" + code)
        if phases:
            calls = ("synchronizeMotionStates();", "(*m_internalPreTickCallback)(this, timeStep);",
                     "(*m_internalTickCallback)(this, timeStep);", "updateActivationState( timeStep );",
                     "createPredictiveContacts(timeStep);", "updateActions(timeStep);")
            for index, call in enumerate(calls):
                if code.count(call) != (2 if index == 0 else 1):
                    raise RuntimeError(f"unexpected outer phase sites: {call}")
                code = code.replace(call, "{ auto start = multi::clock_ns(); " + call +
                                    f" multi::account(this, {index}, start); }}")
            code = ("namespace multi { unsigned long long clock_ns(); "
                    "void account(void *, unsigned, unsigned long long); }\n" + code)
        overlay.write_text("namespace multi { void attach(void *); void detach(void *); }\n" + code)
        # Older Android builders compile the returned paths directly. Resolve
        # sibling headers against Bullet's src include root in the generated TUs.
        generated = []
        for original_path in paths:
            unit = overlay.parent / original_path.name
            if not unit.is_file():
                generated.append(original_path)
                continue
            folder = original_path.parent.relative_to(source / "src")
            def qualify(match):
                name = match[1]
                if (original_path.parent / name).is_file():
                    return f'#include "{(folder / name).as_posix()}"'
                return match[0]
            unit.write_text(re.sub(r'(?m)^#include\s+"([^"/]+)"', qualify, unit.read_text()))
            generated.append(unit)
        return generated

    return sources


def configure(builder, output, wrapper, events, library, bench=False, sparse=False, ablation=False, blocks=False,
              audit=False, phases=False, skip_equal=False, queries=False, freeze=False, detailed=False,
              continuous=False, motion=False, motion_abba=False, optimized=False, runtime=False):
    adapter = ADAPTER
    stage_live(adapter, output, runtime)
    stage_solver(adapter, output, runtime)
    for path in (adapter / "multi.hpp", adapter / "world_registry.hpp",
                 adapter / ("runtime_step.hpp" if runtime else "multi_diagnostics.hpp"), adapter / "terrain.hpp"):
        (output / path.name).write_bytes(path.read_bytes())

    builder.core_sources = overlay_sources(builder.core_sources, output, queries, freeze, detailed,
                                           runtime, optimized, motion_abba, motion, phases)
    if runtime:
        if optimized:
            for header in ("motion_batch.hpp", "dbvt_freeze.hpp", "runtime_queries.hpp"):
                (output / header).write_bytes((adapter / header).read_bytes())
            wrapper = "#define DJ_RUNTIME_OPTIMIZED\n" + wrapper
        return runtime_wrapper(wrapper, library), []
    includes = ('#define DJ_MULTI\n#define DJ_BOATS\n#define DJ_TERRAIN_MODE\n#define DJ_SCHEDULE 0\n'
                f'#define DJ_BACKEND_PATH {json.dumps(str(library))}\n'
                '#include "capture.hpp"\n#include "live.hpp"\n')
    if bench:
        includes = '#define DJ_BENCH\n' + includes
    if motion:
        includes = '#define DJ_MOTION\n' + includes
    if motion_abba:
        for header in ("motion_batch.hpp", "motion_abba.hpp"):
            (output / header).write_bytes((adapter / header).read_bytes())
        includes = '#define DJ_MOTION_ABBA\n' + includes
        if optimized:
            includes = '#define DJ_ALWAYS_MERGE\n' + includes
    if queries:
        if freeze:
            (output / "dbvt_freeze.hpp").write_bytes((adapter / "dbvt_freeze.hpp").read_bytes())
            includes += '#define DJ_FREEZE\n'
        if continuous:
            includes += f'#define DJ_FREEZE_WINDOWS {8 if motion_abba and not optimized else 6}\n'
        (output / "queries.hpp").write_bytes((adapter / "queries.hpp").read_bytes())
        includes += '#define DJ_QUERIES\n#include "queries.hpp"\n'
        wrapper = replace(wrapper, "        measuring = true;", "        query::start();\n        measuring = true;")
    if phases:
        includes = '#define DJ_PHASES\n' + includes
        includes = f'#define DJ_SKIP_EQUAL {int(skip_equal)}\n' + includes
    if audit:
        includes = '#define DJ_CONTACT_AUDIT\n' + includes
        # Use the fixture's function-identity probe around deferred dispatch instead of Bullet narrowphase.
        wrapper = '#define BT_FIXTURE_LUA_CONTACTS\n' + wrapper
        anchor = 'static bool pcall_seen;'
        wrapper = replace(wrapper, anchor, anchor + '''
extern "C" unsigned long pthread_self();
static unsigned long audit_thread;
static bool audit_entered;''')
        wrapper = replace(wrapper, 'collision_diag::isSampling() && collision_diag::context.in_processed',
                          '__atomic_load_n(&audit_thread, __ATOMIC_ACQUIRE) == pthread_self()')
        for line in ('if (!collision_diag::context.entered_lua) ++g_metrics.matched_callbacks;',
                     'collision_diag::context.entered_lua = true;'):
            wrapper = replace(wrapper, line, line.replace('collision_diag::context.entered_lua', 'audit_entered'))
    if sparse:
        includes = '#define DJ_SPARSE\n' + includes
    if ablation:
        includes = '#define DJ_ABLATION\n' + replace(includes, "DJ_SCHEDULE 0", "DJ_SCHEDULE 4")
    if blocks:
        includes = '#define DJ_BLOCKS\n' + replace(includes, "DJ_SCHEDULE 4", "DJ_SCHEDULE fixed_budget")
        anchor = "        g_metrics.step_ns_total += elapsed;"
        wrapper = replace(wrapper, anchor, anchor + "\n        ctx->rotate();")
    if events:
        includes += '#define DJ_EVENTS\n#include "replace_live.hpp"\n'
    includes += '#include "multi.hpp"\n'
    edits = [
        ("static int measurement_boundary(lua_State *L)", includes),
        ("static bool track_world(const World *world)", 'extern "C" unsigned long pthread_self();\n'
         'static unsigned long metric_thread;\n'),
        ("    if (!measuring || world_body_count(world) <= 0) return false;",
         "    if (__atomic_load_n(&metric_thread, __ATOMIC_ACQUIRE) != pthread_self()) return false;\n"),
        ("        measuring = true;", "        __atomic_store_n(&metric_thread, pthread_self(), __ATOMIC_RELEASE);\n"),
        ("        measuring = false;", "        multi::snapshot(const_cast<World *>(g_metrics.world));\n"
         "        __atomic_store_n(&metric_thread, 0ul, __ATOMIC_RELEASE);\n"),
        ("    u64 started = track ? now_ns(kClockMonotonic) : 0;",
         "    auto *ctx = multi::find(world);\n"
         '    if (!ctx) { emit_model("JWORLD_ERROR missing constructor %p\\n", world); __builtin_trap(); }\n'
         "    ctx->open(world, track);\n"),
        ("    return result;", "    ctx->complete(world);\n"),
    ]
    if bench:
        # Time the entire adapter including deferred notifications.
        end = "    int result = g_orig_step(world, time_step, max_sub_steps, fixed_time_step);"
        wrapper = replace(wrapper, end, end + "\n    ctx->complete(world);")
        anchor, opening = edits[-2]
        wrapper = replace(wrapper, anchor, anchor + "\n" + opening)
        del edits[-2:]
    for name, args, call in [
        ("predict", ", dt", "begin(world, dt)"),
        ("collision", "", "clear_warmup(world)"),
        ("islands", "", "validate(world)"),
        ("solve", ", info", "solve()"),
        ("integrate", ", dt", "commit(world)"),
    ]:
        if not events and name != "predict":
            continue
        orig = f"g_orig_{name}(world{args});"
        guard = f"    if (!track_world(world)) return {orig}"
        prefix = "    auto *ctx = multi::find(world);\n" \
                 f"    if (!ctx || !ctx->busy) return {orig}\n"
        if name == "predict":
            prefix += '    ++ctx->steps;\n    if (dt != 1.f / 60) ctx->fail("dt");\n'
        if events:
            wrapper = replace(wrapper, "\n    " + orig, f"\n    ctx->{call};")
            guard_new = f"    if (!track_world(world)) return ctx->{call};"
        else:
            guard_new = guard
        wrapper = replace(wrapper, guard, prefix + guard_new)
    return wrapper, edits
