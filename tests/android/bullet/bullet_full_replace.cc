/*
 * DST Android 2.3.1 full Bullet replacement preload.
 *
 * Redirects libDontStarve's Bullet PLT/GOT entries, data relocations and
 * vtable function words to the matching symbols of this module. Generated
 * bullet_symbols.inc maps exported symbol names to this module's ELF offsets.
 * The world vtable layout and slot names come from the bro-defined SDK.
 */
#include "DstSdk.hpp"
#include "NativeModule.hpp"
#include "AndroidHook.hpp"
NATIVE_SDK_MODULE("example.android.bullet-full-replace", "1.0.0");
#ifdef BT_FIXTURE_COLLISION_DIAG
#include "bullet_collision_diag.h"
#endif
#ifdef BT_FIXTURE_DST_BATCH
#include "bullet_dst_batch.h"
#endif
struct Timespec {
    long tv_sec;
    long tv_nsec;
};

extern "C" {
extern long write(int, const char *, unsigned long);
extern char __ehdr_start[];
extern int clock_gettime(int, Timespec *);
#ifdef BT_FIXTURE_MOTION
extern unsigned long pthread_self();
#endif
struct lua_State;
extern void lua_pushcclosure(lua_State *, int (*)(lua_State *), int);
extern void lua_setfield(lua_State *, int, const char *);
extern int lua_toboolean(lua_State *, int);
#ifdef BT_FIXTURE_LUA_CONTACTS
extern const void *lua_topointer(lua_State *, int);
extern int lua_type(lua_State *, int);
#endif
}

#ifdef BULLET282_TEST_SINGLE_CHILD
extern int bt282SingleChildCalls();
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
extern unsigned long long bt282CompoundLeafHits();
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
extern unsigned long long bt282PairCacheHits();
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
extern unsigned long long bt282GetNeonCapsuleTestHits();
#endif

using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned int;
using u64 = unsigned long long;
using i64 = long long;
using World = dst::btDiscreteDynamicsWorld;
using RigidBody = dst::btRigidBody;
using ContactSolverInfo = dst::btContactSolverInfo;

struct BulletSymbolEntry {
    const char *name;
    u64 offset;
};

#include "bullet_symbols.inc"
#include "bullet_own_symbols.inc"

static bool same_str(const char *a, const char *b)
{
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

static u64 own_base();

static bool lookup_our(const char *name, u64 *address)
{
    u32 lo = 0, hi = kBulletSymbolCount;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2;
        int cmp = 0;
        const char *a = kBulletSymbols[mid].name;
        const char *b = name;
        while (*a && *a == *b) {
            ++a;
            ++b;
        }
        cmp = static_cast<int>(*a) - static_cast<int>(*b);
        if (cmp == 0) {
            *address = own_base() + kBulletSymbols[mid].offset;
            return true;
        }
        if (cmp < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return false;
}

static u64 own_base()
{
    return reinterpret_cast<u64>(__ehdr_start);
}

static char *append_text(char *p, const char *text)
{
    while (*text)
        *p++ = *text++;
    return p;
}

static char *append_u64(char *p, u64 value)
{
    char digits[24];
    int n = 0;
    do {
        digits[n++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    while (n)
        *p++ = digits[--n];
    return p;
}

static char *append_field(char *p, const char *name, u64 value)
{
    p = append_text(p, " ");
    p = append_text(p, name);
    *p++ = '=';
    return append_u64(p, value);
}

static constexpr int kClockRealtime = 0;
static constexpr int kClockMonotonic = 1;

static u64 now_ns(int clock_id)
{
    Timespec ts = {0, 0};
    clock_gettime(clock_id, &ts);
    return static_cast<u64>(ts.tv_sec) * 1000000000ull +
           static_cast<u64>(ts.tv_nsec);
}

static int world_body_count(const World *world)
{
    return world ? world->m_nonStaticRigidBodies.m_size : 0;
}

struct MetricState {
#ifdef BT_FIXTURE_MOTION
    unsigned long owner;
    const World *stepping;
    u64 motion_sync_calls, motion_sync_ns;
    u64 motion_queued, motion_flushed, motion_flushes;
#endif
#ifdef BULLET282_TEST_SINGLE_CHILD
    u64 single_child_hits;
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
    u64 compound_leaf_hits;
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
    u64 pair_cache_hits;
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
    u64 neon_capsule_hits;
#endif
#ifdef BT_FIXTURE_LUA_CONTACTS
    const void *contact_function;
    u64 contact_pcalls, matched_pcalls, matched_callbacks;
#endif
    u64 predict_calls;
    u64 bodies_total;
    u64 predict_ns_total;
    u64 predict_ns_max;
    u64 step_calls;
    u64 step_ns_total;
    u64 step_ns_max;
    u64 collision_ns_total;
    u64 island_ns_total;
    u64 solve_ns_total;
    u64 integrate_ns_total;
    unsigned dynamic_bodies;
    unsigned active_bodies;
    unsigned sleeping_bodies;
    unsigned wants_deactivation;
    unsigned disabled_bodies;
    unsigned ccd_bodies;
    unsigned manifolds;
    unsigned constraints;
    unsigned predictive_manifolds;
    unsigned solver_iterations;
    unsigned solver_mode;
    unsigned min_solver_batch;
    unsigned use_continuous;
    unsigned speculative;
    u64 manifolds_total;
    u64 active_total;
    u64 phase_calls[5];
    u64 submissions[5];
    u64 tasks[5];
    u64 max_bodies;
    u64 started_ns;
    const World *world;
    bool invalid;
};

static MetricState g_metrics;
#ifdef BT_FIXTURE_LUA_CONTACTS
static int (*original_pcall)(lua_State *, int, int, int);
static bool pcall_seen;

static int trace_pcall(lua_State *L, int nargs, int nresults, int errfunc)
{
    if (!__atomic_load_n(&pcall_seen, __ATOMIC_RELAXED))
        __atomic_store_n(&pcall_seen, true, __ATOMIC_RELAXED);
    // The game stores a registry reference. Do not replace the global function:
    // match its identity on the stack immediately before the protected call.
    if (nargs == 12 && collision_diag::isSampling() && collision_diag::context.in_processed) {
        ++g_metrics.contact_pcalls;
        if (g_metrics.contact_function && lua_topointer(L, -nargs - 1) == g_metrics.contact_function) {
            ++g_metrics.matched_pcalls;
            if (!collision_diag::context.entered_lua) ++g_metrics.matched_callbacks;
            collision_diag::context.entered_lua = true;
        }
    }
    return original_pcall(L, nargs, nresults, errfunc);
}
#endif
static bool measuring;
static int phase = -1;
enum Phase { Predict, Collision, Islands, Solve, Integrate };

extern "C" void btFixtureSubmitted(int count)
{
    if (!measuring) return;
    if (phase < 0) {
        g_metrics.invalid = true;
        return;
    }
    ++g_metrics.submissions[phase];
    g_metrics.tasks[phase] += count;
}

static bool track_world(const World *world)
{
    if (!measuring || world_body_count(world) <= 0) return false;
    if (!g_metrics.world) g_metrics.world = world;
    if (world != g_metrics.world) {
        g_metrics.invalid = true;
        return false;
    }
    return true;
}

#ifdef BT_FIXTURE_MOTION
static bool on_simulation_thread()
{
    return pthread_self() == g_metrics.owner && !dst::gUseThreadedPhysics;
}

__attribute__((visibility("hidden"))) u64 btFixtureMotionBegin(void *world_ptr)
{
    const World *world = static_cast<const World *>(world_ptr);
    if (!measuring || g_metrics.stepping != world) return 0;
    if (!on_simulation_thread()) {
        g_metrics.invalid = true;
        return 0;
    }
    return now_ns(kClockMonotonic);
}

__attribute__((visibility("hidden"))) void btFixtureMotionEnd(u64 started)
{
    g_metrics.motion_sync_ns += now_ns(kClockMonotonic) - started;
    ++g_metrics.motion_sync_calls;
    if (!on_simulation_thread()) g_metrics.invalid = true;
}
#endif

struct PhaseScope {
    int previous;
    explicit PhaseScope(int current) : previous(phase) {
        phase = current;
        ++g_metrics.phase_calls[current];
    }
    ~PhaseScope() { phase = previous; }
};

static RigidBody *const *world_bodies(const World *world)
{
    return world->m_nonStaticRigidBodies.m_data;
}

static void sample_world_state(const World *world)
{
    RigidBody *const *bodies = world_bodies(world);
    int count = world_body_count(world);
    unsigned dynamic = 0, active = 0, sleeping = 0, wants = 0;
    unsigned disabled = 0, ccd = 0;
    for (int i = 0; i < count; ++i) {
        const RigidBody *rigid_body = bodies[i];
        if ((rigid_body->m_collisionFlags & 3) != 0)
            continue;
        ++dynamic;
        int state = rigid_body->m_activationState1;
        if (state == 1 || state == 3 || state == 4)
            ++active;
        else if (state == 2)
            ++sleeping;
        else if (state == 5)
            ++disabled;
        if (state == 3)
            ++wants;
        if (rigid_body->m_ccdMotionThreshold != 0.0f)
            ++ccd;
    }
    const auto *dispatcher = world->m_dispatcher1;
    unsigned manifolds = dispatcher ? static_cast<unsigned>(dispatcher->m_manifoldsPtr.m_size) : 0;
    g_metrics.dynamic_bodies = dynamic;
    g_metrics.active_bodies = active;
    g_metrics.sleeping_bodies = sleeping;
    g_metrics.wants_deactivation = wants;
    g_metrics.disabled_bodies = disabled;
    g_metrics.ccd_bodies = ccd;
    g_metrics.manifolds = manifolds;
    g_metrics.constraints = static_cast<unsigned>(world->m_constraints.m_size);
    g_metrics.predictive_manifolds =
        static_cast<unsigned>(world->m_predictiveManifolds.m_size);
    g_metrics.solver_iterations = static_cast<unsigned>(world->m_solverInfo.m_numIterations);
    g_metrics.solver_mode = static_cast<unsigned>(world->m_solverInfo.m_solverMode);
    g_metrics.min_solver_batch =
        static_cast<unsigned>(world->m_solverInfo.m_minimumSolverBatchSize);
    g_metrics.use_continuous = world->m_dispatchInfo.m_useContinuous;
    g_metrics.speculative = world->m_applySpeculativeContactRestitution;
}

static void log_metrics(u64 elapsed)
{
    u64 epoch_ns = now_ns(kClockRealtime);
#ifdef BT_FIXTURE_COLLISION_DIAG
    char buf[4096];
#else
    char buf[2048];
#endif
    char *p = buf;
    p = append_text(p, "[bullet282-metrics]");
    p = append_text(p, " profile=" BT_FIXTURE_PROFILE);
    p = append_field(p, "window_ns", elapsed);
    p = append_field(p, "invalid", g_metrics.invalid);
    p = append_field(p, "manifolds_total", g_metrics.manifolds_total);
    p = append_field(p, "active_total", g_metrics.active_total);
    p = append_field(p, "max_bodies", g_metrics.max_bodies);
    const char *names[] = {"predict", "collision", "islands", "solve", "integrate"};
    for (int i = 0; i < 5; ++i) {
        p = append_text(p, " ");
        p = append_text(p, names[i]);
        p = append_text(p, "_calls=");
        p = append_u64(p, g_metrics.phase_calls[i]);
        p = append_text(p, " ");
        p = append_text(p, names[i]);
        p = append_text(p, "_submissions=");
        p = append_u64(p, g_metrics.submissions[i]);
        p = append_text(p, " ");
        p = append_text(p, names[i]);
        p = append_text(p, "_tasks=");
        p = append_u64(p, g_metrics.tasks[i]);
    }
    p = append_field(p, "t_sec", epoch_ns / 1000000000ull);
    p = append_field(p, "t_nsec", epoch_ns % 1000000000ull);
    p = append_field(p, "calls", g_metrics.predict_calls);
    p = append_field(p, "bodies_total", g_metrics.bodies_total);
    p = append_field(p, "predict_us_total", g_metrics.predict_ns_total / 1000);
    p = append_field(p, "predict_us_max", g_metrics.predict_ns_max / 1000);
    p = append_field(p, "step_calls", g_metrics.step_calls);
    p = append_field(p, "step_us_total", g_metrics.step_ns_total / 1000);
    p = append_field(p, "step_us_max", g_metrics.step_ns_max / 1000);
#ifdef BT_FIXTURE_MOTION
    p = append_field(p, "motion_sync_calls", g_metrics.motion_sync_calls);
    p = append_field(p, "motion_sync_ns", g_metrics.motion_sync_ns);
    p = append_field(p, "motion_queued", g_metrics.motion_queued);
    p = append_field(p, "motion_flushed", g_metrics.motion_flushed);
    p = append_field(p, "motion_flushes", g_metrics.motion_flushes);
#endif
    p = append_field(p, "collision_us_total", g_metrics.collision_ns_total / 1000);
    p = append_field(p, "island_us_total", g_metrics.island_ns_total / 1000);
    p = append_field(p, "solve_us_total", g_metrics.solve_ns_total / 1000);
    p = append_field(p, "integrate_us_total", g_metrics.integrate_ns_total / 1000);
    p = append_field(p, "dynamic", g_metrics.dynamic_bodies);
    p = append_field(p, "active", g_metrics.active_bodies);
    p = append_field(p, "sleeping", g_metrics.sleeping_bodies);
    p = append_field(p, "wants_deact", g_metrics.wants_deactivation);
    p = append_field(p, "disabled", g_metrics.disabled_bodies);
    p = append_field(p, "ccd", g_metrics.ccd_bodies);
    p = append_field(p, "manifolds", g_metrics.manifolds);
    p = append_field(p, "constraints", g_metrics.constraints);
    p = append_field(p, "predictive", g_metrics.predictive_manifolds);
    p = append_field(p, "iterations", g_metrics.solver_iterations);
    p = append_field(p, "solver_mode", g_metrics.solver_mode);
    p = append_field(p, "min_batch", g_metrics.min_solver_batch);
    p = append_field(p, "use_ccd", g_metrics.use_continuous);
    p = append_field(p, "speculative", g_metrics.speculative);
#ifdef BT_FIXTURE_COLLISION_DIAG
    p = append_field(p, "diag_schema", 1);
#define BT_EMIT(name) p = append_field(p, "diag_" #name, collision_diag::stats.name);
    BT_DIAG_FIELDS(BT_EMIT)
#undef BT_EMIT
#ifdef BULLET282_TEST_SINGLE_CHILD
    p = append_field(p, "single_child_hits", g_metrics.single_child_hits);
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
    p = append_field(p, "compound_leaf_hits", g_metrics.compound_leaf_hits);
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
    p = append_field(p, "pair_cache_hits", g_metrics.pair_cache_hits);
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
    p = append_field(p, "neon_capsule_hits", g_metrics.neon_capsule_hits);
#endif
#ifdef BT_FIXTURE_LUA_CONTACTS
    p = append_field(p, "lua_probe_seen", __atomic_load_n(&pcall_seen, __ATOMIC_RELAXED));
    p = append_field(p, "lua_contact_known", g_metrics.contact_function != nullptr);
    p = append_field(p, "lua_contact_pcalls", g_metrics.contact_pcalls);
    p = append_field(p, "lua_contact_matches", g_metrics.matched_pcalls);
    p = append_field(p, "lua_contact_callbacks", g_metrics.matched_callbacks);
#endif
#endif
    *p++ = '\n';
    write(2, buf, static_cast<unsigned long>(p - buf));
}

// Invoked by the hosted world's console scripts, outside stepSimulation.
static int measurement_boundary(lua_State *L)
{
    if (lua_toboolean(L, 1)) {
        g_metrics = {};
#ifdef BT_FIXTURE_MOTION
        g_metrics.owner = pthread_self();
#endif
#ifdef BT_FIXTURE_DST_BATCH
        dst_motion_batch::reset_stats();
#endif
#ifdef BT_FIXTURE_LUA_CONTACTS
        if (lua_type(L, 2) == 6) // LUA_TFUNCTION
            g_metrics.contact_function = lua_topointer(L, 2);
#endif
#ifdef BT_FIXTURE_COLLISION_DIAG
        collision_diag::stats = {};
#endif
        g_metrics.started_ns = now_ns(kClockMonotonic);
        measuring = true;
    } else if (measuring) {
        measuring = false;
#ifdef BT_FIXTURE_MOTION
        if (g_metrics.stepping || !on_simulation_thread()) g_metrics.invalid = true;
#endif
#ifdef BT_FIXTURE_DST_BATCH
        const auto stats = dst_motion_batch::stats();
        g_metrics.motion_queued = stats.queued;
        g_metrics.motion_flushed = stats.flushed;
        g_metrics.motion_flushes = stats.flushes;
        if (stats.faults || stats.scopes_active != g_metrics.motion_sync_calls)
            g_metrics.invalid = true;
#endif
        log_metrics(now_ns(kClockMonotonic) - g_metrics.started_ns);
    }
    return 0;
}

static void (*original_openlibs)(lua_State *);
static void fixture_openlibs(lua_State *L)
{
    original_openlibs(L);
    lua_pushcclosure(L, measurement_boundary, 0);
    lua_setfield(L, -10002, "DST_BULLET_MEASURE"); // LUA_GLOBALSINDEX, Lua 5.1
}

using StepSimulationFn = decltype(dst::btDiscreteDynamicsWorldVTable::stepSimulation);
using PredictFn = decltype(dst::btDiscreteDynamicsWorldVTable::predictUnconstraintMotion);
using NoArgFn = decltype(dst::btDiscreteDynamicsWorldVTable::performDiscreteCollisionDetection);
using SolveFn = decltype(dst::btDiscreteDynamicsWorldVTable::solveConstraints);
static StepSimulationFn g_orig_step;
static PredictFn g_orig_predict;
static NoArgFn g_orig_collision;
static NoArgFn g_orig_islands;
static PredictFn g_orig_integrate;
static SolveFn g_orig_solve;
static int g_step_hit_logged;
static int g_predict_hit_logged;

static int replace_step_probe(World *world, float time_step, int max_sub_steps,
                              float fixed_time_step)
{
    if (!g_step_hit_logged) {
        g_step_hit_logged = 1;
        static const char msg[] =
            "[bullet-full-replace] stepSimulation hit (module code active)\n";
        write(2, msg, sizeof(msg) - 1);
    }
    bool track = track_world(world);
    u64 started = track ? now_ns(kClockMonotonic) : 0;
#ifdef BT_FIXTURE_MOTION
    const auto previous_calls = g_metrics.predict_calls;
    const auto previous_syncs = g_metrics.motion_sync_calls;
    if (track) {
        if (g_metrics.stepping || !on_simulation_thread()) g_metrics.invalid = true;
        g_metrics.stepping = world;
    }
#endif
    int result = g_orig_step(world, time_step, max_sub_steps, fixed_time_step);
    if (track) {
#ifdef BT_FIXTURE_MOTION
        g_metrics.stepping = nullptr;
        const auto substeps = g_metrics.predict_calls - previous_calls;
        if (g_metrics.motion_sync_calls - previous_syncs != (substeps ? substeps : 1))
            g_metrics.invalid = true;
#endif
        u64 elapsed = now_ns(kClockMonotonic) - started;
        ++g_metrics.step_calls;
        g_metrics.step_ns_total += elapsed;
        if (elapsed > g_metrics.step_ns_max)
            g_metrics.step_ns_max = elapsed;
    }
    return result;
}

static void replace_predict_probe(World *world, float dt)
{
    if (!g_predict_hit_logged) {
        g_predict_hit_logged = 1;
        static const char msg[] =
            "[bullet-full-replace] predictUnconstraintMotion hit (module code active)\n";
        write(2, msg, sizeof(msg) - 1);
    }
    if (!track_world(world)) return g_orig_predict(world, dt);
    PhaseScope scope(Predict);
    u64 started = now_ns(kClockMonotonic);
    g_orig_predict(world, dt);
    u64 elapsed = now_ns(kClockMonotonic) - started;
    ++g_metrics.predict_calls;
    u64 count = world_body_count(world);
    g_metrics.bodies_total += count;
    if (count > g_metrics.max_bodies) g_metrics.max_bodies = count;
    g_metrics.predict_ns_total += elapsed;
    if (elapsed > g_metrics.predict_ns_max) g_metrics.predict_ns_max = elapsed;
}

static void replace_collision_probe(World *world)
{
    if (!track_world(world)) return g_orig_collision(world);
    PhaseScope scope(Collision);
#ifdef BT_FIXTURE_COLLISION_DIAG
    const auto previous = collision_diag::context;
#ifdef BT_DIAG_THREAD_HITS
    if (previous.active) g_metrics.invalid = true;
#endif
    collision_diag::context = {world, false, false, false};
#endif
#ifdef BULLET282_TEST_SINGLE_CHILD
    const int single_before = bt282SingleChildCalls();
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
    const auto leaf_before = bt282CompoundLeafHits();
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
    const auto cache_before = bt282PairCacheHits();
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
    const auto neon_before = bt282GetNeonCapsuleTestHits();
#endif
    u64 started = now_ns(kClockMonotonic);
    g_orig_collision(world);
    g_metrics.collision_ns_total += now_ns(kClockMonotonic) - started;
#ifdef BULLET282_TEST_SINGLE_CHILD
    g_metrics.single_child_hits += bt282SingleChildCalls() - single_before;
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
    g_metrics.compound_leaf_hits += bt282CompoundLeafHits() - leaf_before;
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
    g_metrics.pair_cache_hits += bt282PairCacheHits() - cache_before;
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
    g_metrics.neon_capsule_hits += bt282GetNeonCapsuleTestHits() - neon_before;
#endif
#ifdef BT_FIXTURE_COLLISION_DIAG
    collision_diag::context = previous;
#ifdef BT_DIAG_THREAD_HITS
    if (collision_diag::stats.nested_world) g_metrics.invalid = true;
#endif
#endif
    sample_world_state(world);
    g_metrics.manifolds_total += g_metrics.manifolds;
    g_metrics.active_total += g_metrics.active_bodies;
}

static void replace_islands_probe(World *world)
{
    if (!track_world(world)) return g_orig_islands(world);
    PhaseScope scope(Islands);
    u64 started = now_ns(kClockMonotonic);
    g_orig_islands(world);
    g_metrics.island_ns_total += now_ns(kClockMonotonic) - started;
}

static void replace_integrate_probe(World *world, float dt)
{
    if (!track_world(world)) return g_orig_integrate(world, dt);
    PhaseScope scope(Integrate);
    u64 started = now_ns(kClockMonotonic);
    g_orig_integrate(world, dt);
    g_metrics.integrate_ns_total += now_ns(kClockMonotonic) - started;
}

static void replace_solve_probe(World *world, ContactSolverInfo &info)
{
    if (!track_world(world)) return g_orig_solve(world, info);
    PhaseScope scope(Solve);
    u64 started = now_ns(kClockMonotonic);
    g_orig_solve(world, info);
    g_metrics.solve_ns_total += now_ns(kClockMonotonic) - started;
}

static void *full_replace_symbol(void *, const char *name)
{
#ifdef BT_FIXTURE_LUA_CONTACTS
    if (same_str(name, "lua_pcall"))
        return reinterpret_cast<void *>(&trace_pcall);
#endif
    if (same_str(name, "luaL_openlibs"))
        return reinterpret_cast<void *>(&fixture_openlibs);
    u64 address = 0;
    return lookup_our(name, &address) ? reinterpret_cast<void *>(address) : nullptr;
}

static void bullet_full_replace_init(void)
{
    const void *anchor = &dst::cConsoleInput::vtable;
#ifdef BT_FIXTURE_LUA_CONTACTS
    original_pcall = reinterpret_cast<decltype(original_pcall)>(
        dst::sdk::hook::resolve_image_symbol(anchor, "lua_pcall"));
#endif
    original_openlibs = reinterpret_cast<decltype(original_openlibs)>(
        dst::sdk::hook::resolve_image_symbol(anchor, "luaL_openlibs"));
    dst::sdk::hook::ImagePatchStats stats{};
    if (!dst::sdk::hook::patch_image_symbols(
            anchor, full_replace_symbol, nullptr, stats)) {
        static const char err[] = "[bullet-full-replace] ELF symbol patch failed\n";
        write(2, err, sizeof(err) - 1);
        return;
    }

    auto *world_vtable = &dst::btDiscreteDynamicsWorld::vtable;
    u64 module_predict = own_world_predict_symbol();
    u64 own_vtable = own_world_vtable_symbol();
    auto *source_vtable =
        reinterpret_cast<dst::btDiscreteDynamicsWorldVTable *>(own_vtable);
    g_orig_collision = source_vtable->performDiscreteCollisionDetection;
    g_orig_step = source_vtable->stepSimulation;
    g_orig_predict = source_vtable->predictUnconstraintMotion;
    g_orig_integrate = source_vtable->integrateTransforms;
    g_orig_islands = source_vtable->calculateSimulationIslands;
    g_orig_solve = source_vtable->solveConstraints;
    if (module_predict &&
        reinterpret_cast<u64>(world_vtable->predictUnconstraintMotion) == module_predict) {
        static const char ok[] =
            "[bullet-full-replace] world vtable predict slot is module code\n";
        write(2, ok, sizeof(ok) - 1);
    }
    static dst::sdk::hook::Patch probe_patches[12];
    unsigned probe_index = 0;
    auto install_probe = [&](void *slot, void *replacement) {
        dst::sdk::hook::patch_slot(slot, replacement, probe_patches[probe_index++]);
    };
    install_probe(reinterpret_cast<void *>(&world_vtable->performDiscreteCollisionDetection),
                  reinterpret_cast<void *>(&replace_collision_probe));
    install_probe(reinterpret_cast<void *>(&world_vtable->stepSimulation),
                  reinterpret_cast<void *>(&replace_step_probe));
    install_probe(reinterpret_cast<void *>(&world_vtable->predictUnconstraintMotion),
                  reinterpret_cast<void *>(&replace_predict_probe));
    install_probe(reinterpret_cast<void *>(&world_vtable->integrateTransforms),
                  reinterpret_cast<void *>(&replace_integrate_probe));
    install_probe(reinterpret_cast<void *>(&world_vtable->calculateSimulationIslands),
                  reinterpret_cast<void *>(&replace_islands_probe));
    install_probe(reinterpret_cast<void *>(&world_vtable->solveConstraints),
                  reinterpret_cast<void *>(&replace_solve_probe));
    auto *own_table =
        reinterpret_cast<dst::btDiscreteDynamicsWorldVTable *>(own_vtable);
    install_probe(reinterpret_cast<void *>(&own_table->performDiscreteCollisionDetection),
                  reinterpret_cast<void *>(&replace_collision_probe));
    install_probe(reinterpret_cast<void *>(&own_table->stepSimulation),
                  reinterpret_cast<void *>(&replace_step_probe));
    install_probe(reinterpret_cast<void *>(&own_table->predictUnconstraintMotion),
                  reinterpret_cast<void *>(&replace_predict_probe));
    install_probe(reinterpret_cast<void *>(&own_table->integrateTransforms),
                  reinterpret_cast<void *>(&replace_integrate_probe));
    install_probe(reinterpret_cast<void *>(&own_table->calculateSimulationIslands),
                  reinterpret_cast<void *>(&replace_islands_probe));
    install_probe(reinterpret_cast<void *>(&own_table->solveConstraints),
                  reinterpret_cast<void *>(&replace_solve_probe));

    char buf[256];
    char *p = buf;
    p = append_text(p, "[bullet-full-replace] installed profile=" BT_FIXTURE_PROFILE);
    p = append_field(p, "symbols", kBulletSymbolCount);
    p = append_field(p, "vtable", stats.vtable);
    p = append_field(p, "plt", stats.plt);
    p = append_field(p, "dyn", stats.dyn);
    *p++ = '\n';
    write(2, buf, static_cast<unsigned long>(p - buf));
}

NATIVE_MODULE_INITIALIZE
{
    bullet_full_replace_init();
    return true;
}

NATIVE_MODULE_SHUTDOWN
{
}
