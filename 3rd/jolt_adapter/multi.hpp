// Bullet owns the lifetime. Only the registry is shared between simulations.
extern "C" unsigned long pthread_self();
#ifdef DJ_MOTION_ABBA
#include "motion_abba.hpp"
#endif
namespace multi {
#ifdef DJ_EVENTS
using Base = takeover::Solver;
#else
using Base = live::World;
#endif
struct Context : Base {
    unsigned steps;
#ifdef DJ_EXPERIMENTS
    unsigned calls, base;
#endif
#ifdef DJ_RUNTIME_OPTIMIZED
    MotionBatch<live::capacity> batch;
    unsigned sync_kind;
    btDiscreteDynamicsWorld *scene;
    btBroadphaseInterface *broadphase;
    btOverlappingPairCache *cache;
    bool confirmed, disabled;
#ifdef DJ_RUNTIME_TRANSITIONS
    bool merge_seen;
#endif
    void try_freeze();
    void thaw();
#endif
#ifdef DJ_MOTION_ABBA
    MotionTrial trial;
#endif
#ifdef DJ_MOTION
    struct Last {
        unsigned generation, call, sync;
        const void *state;
        float x, y, z;
    } history[live::capacity];
    struct Bucket {
        u64 syncs, setters, active, cold, equal, near, same_call, equal_in_call;
    } motion[3];
    unsigned bucket, sync_id;
    bool sampling;
#endif
#ifdef DJ_PHASES
    u64 outer_ns[6];
#endif
#if defined(DJ_EVENTS) && defined(DJ_EXPERIMENTS)
    u64 window_forces;
#endif
    unsigned long thread;
    bool busy;
#ifdef DJ_BLOCKS
    unsigned origin, block, prior_sent;
    u64 prior_ns, prior_calls;

    void end_block();
    void rotate();
#endif

#ifdef DJ_RUNTIME
    void open(void *world) {
#else
    void begin_window(void *world);
    void open(void *world, bool measured) {
#endif
#ifdef DJ_QUERIES
        __atomic_store_n(&query::records[serial].inside, true, __ATOMIC_RELAXED);
#endif
        if (__atomic_exchange_n(&busy, true, __ATOMIC_ACQUIRE)) fatal("reentry");
        if (thread && thread != pthread_self()) fatal("thread migration");
        thread = pthread_self();
#ifdef DJ_RUNTIME_OPTIMIZED
        try_freeze();
#endif
#ifdef DJ_MOTION
        sampling = measured;
        bucket = 3;
#endif
#ifdef DJ_EXPERIMENTS
        if (measured && !g_metrics.step_calls) begin_window(world);
        ++calls;
        base = steps;
#endif
#ifdef DJ_EVENTS
        owner = thread;
        enter();
#else
        prepare(world);
#endif
    }

    void complete(void *world) {
#ifdef DJ_RUNTIME_OPTIMIZED
        if (batch.pending || sync_kind) fatal("unfinished runtime sync");
#endif
#ifdef DJ_MOTION_ABBA
        if (trial.batch.pending || trial.kind) fatal("unfinished motion sync");
#endif
#ifdef DJ_MOTION
        sampling = false;
#endif
#ifdef DJ_EVENTS
#ifdef DJ_ABLATION
        const auto start = now_ns(kClockMonotonic);
        if (mode == 'B') queued = 0;
#endif
#ifdef DJ_PHASES
        const auto dispatch_start = now_ns(kClockMonotonic);
#endif
        dispatch(world);
#ifdef DJ_PHASES
        phases.dispatch_ns += now_ns(kClockMonotonic) - dispatch_start;
        ++phases.calls;
#endif
#ifdef DJ_ABLATION
        dispatch_ns += now_ns(kClockMonotonic) - start;
#endif
#else
        advance(world, base, steps);
#endif
#ifdef DJ_EXPERIMENTS
        if (calls == 1) emit_model("JFIRST %lu %u %u\n", thread, alive, epoch);
#endif
#ifdef DJ_QUERIES
        __atomic_store_n(&query::records[serial].inside, false, __ATOMIC_RELAXED);
#endif
        __atomic_store_n(&busy, false, __ATOMIC_RELEASE);
    }

    [[noreturn]] void fatal(const char *reason) {
        emit_model("JWORLD_ERROR %s\n", reason);
        __builtin_trap();
    }
};

} // namespace multi

#include "world_registry.hpp"
#ifdef DJ_EXPERIMENTS
#include "multi_diagnostics.hpp"
#endif

#ifdef DJ_MOTION_ABBA
void multi::stage(void *world, unsigned kind) {
    auto *ctx = find(world);
    if (ctx && ctx->trial.enabled) ctx->trial.kind = kind + 1;
}

bool dj_motion_sync(btDiscreteDynamicsWorld *world, btAlignedObjectArray<btRigidBody *> &bodies,
                    bool all, bool latency, float fixed, float local) {
    auto *ctx = multi::find(world);
    if (!ctx || !ctx->trial.enabled) return false;
    auto &t = ctx->trial;
    if (!ctx->busy || !ctx->frozen || all || !t.kind) ctx->fatal("motion sync scope");
    t.run(world, bodies, latency, fixed, local);
    return true;
}
#endif
