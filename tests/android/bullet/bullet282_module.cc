/*
 * DST Android 2.3.1 Bullet 2.82 module: parallel predictUnconstraintMotion.
 *
 * Mirrors the default BULLET282_PARALLEL build of 3rd/bullet282: bodies are
 * split into chunks of 50, and chunks run on up to four pthread workers with
 * the stock per-body kernels (applyDamping + predictIntegratedTransform).
 * The game world vtable slot 35 is redirected to the parallel entry point.
 */
#include <stddef.h>

extern "C" {
extern char _ZTV13cConsoleInput[];
extern int mprotect(void *, unsigned long, int);
extern long write(int, const void *, unsigned long);
extern int pthread_create(unsigned long *, const void *, void *(*)(void *), void *);
extern int pthread_join(unsigned long, void **);
extern int pthread_mutex_init(void *, const void *);
extern int pthread_mutex_lock(void *);
extern int pthread_mutex_unlock(void *);
extern int pthread_cond_init(void *, const void *);
extern int pthread_cond_wait(void *, void *);
extern int pthread_cond_broadcast(void *);
extern int clock_gettime(int, void *);
}

struct Timespec {
    long tv_sec;
    long tv_nsec;
};
static constexpr int kClockRealtime = 0;
static constexpr int kClockMonotonic = 1;

using u64 = unsigned long long;

static constexpr u64 kConsoleInputVTableVa = 0xec99d8;
static constexpr u64 kWorldVTableVa = 0xed9748;
static constexpr unsigned kPredictVTableWord = 2 + 35; // Itanium header + slot 35
static constexpr u64 kGamePredictVa = 0xa0439c;
static constexpr u64 kApplyDampingVa = 0xa106e0;
static constexpr u64 kPredictTransformVa = 0xa10544;
static constexpr int kGrain = 50;
static constexpr int kMaxWorkers = 4;
static constexpr u64 kPageSize = 0x4000;
static constexpr int kProtRead = 1;
static constexpr int kProtWrite = 2;

static u64 now_ns(int clock_id)
{
    Timespec ts = {0, 0};
    clock_gettime(clock_id, &ts);
    return static_cast<u64>(ts.tv_sec) * 1000000000ull +
           static_cast<u64>(ts.tv_nsec);
}

static u64 dst_image_base()
{
    return reinterpret_cast<u64>(_ZTV13cConsoleInput) - kConsoleInputVTableVa;
}

template <typename T>
static T *dst_global(u64 elf_va)
{
    return reinterpret_cast<T *>(dst_image_base() + elf_va);
}

using ApplyDampingFn = void (*)(void *, float);
using PredictTransformFn = void (*)(void *, float, void *);

static void chunk_update(void **bodies, int count, float dt, int begin, int end)
{
    ApplyDampingFn apply_damping =
        reinterpret_cast<ApplyDampingFn>(dst_global<char>(kApplyDampingVa));
    PredictTransformFn predict_transform =
        reinterpret_cast<PredictTransformFn>(dst_global<char>(kPredictTransformVa));
    for (int i = begin; i < end && i < count; ++i) {
        char *body = static_cast<char *>(bodies[i]);
        int flags = *reinterpret_cast<int *>(body + 0xe0);
        if ((flags & 3) != 0)
            continue;
        apply_damping(body, dt);
        predict_transform(body, dt, body + 0x48);
    }
}

struct WorkerArg {
    void **bodies;
    int count;
    int chunks;
    float dt;
};

static void run_worker_chunks(const WorkerArg &arg, int worker)
{
    for (int chunk = worker; chunk < arg.chunks; chunk += kMaxWorkers) {
        int begin = chunk * kGrain;
        chunk_update(arg.bodies, arg.count, arg.dt, begin, begin + kGrain);
    }
}

// Bionic pthread_mutex_t/pthread_cond_t are at most 48 bytes on arm64.
static unsigned long g_mutex_storage[8] __attribute__((aligned(16)));
static unsigned long g_cond_storage[8] __attribute__((aligned(16)));
static unsigned long g_threads[kMaxWorkers - 1];
static WorkerArg g_job;
static int g_epoch = 0;
static int g_done = 0;
static bool g_pool_ready = false;

static void *worker_main(void *opaque)
{
    int worker = static_cast<int>(reinterpret_cast<long>(opaque));
    int seen = 0;
    for (;;) {
        pthread_mutex_lock(g_mutex_storage);
        while (g_epoch == seen)
            pthread_cond_wait(g_cond_storage, g_mutex_storage);
        seen = g_epoch;
        WorkerArg job = g_job;
        pthread_mutex_unlock(g_mutex_storage);

        run_worker_chunks(job, worker);

        pthread_mutex_lock(g_mutex_storage);
        if (++g_done == kMaxWorkers - 1)
            pthread_cond_broadcast(g_cond_storage);
        pthread_mutex_unlock(g_mutex_storage);
    }
}

static void ensure_worker_pool()
{
    if (g_pool_ready)
        return;
    pthread_mutex_init(g_mutex_storage, nullptr);
    pthread_cond_init(g_cond_storage, nullptr);
    for (int w = 1; w < kMaxWorkers; ++w) {
        void *arg = reinterpret_cast<void *>(static_cast<long>(w));
        pthread_create(&g_threads[w - 1], nullptr, worker_main, arg);
    }
    g_pool_ready = true;
}

struct MetricCounters {
    u64 calls;
    u64 bodies_last;
    u64 bodies_total;
    u64 chunks_total;
    u64 predict_ns_total;
    u64 predict_ns_last;
    u64 predict_ns_max;
    u64 step_calls;
    u64 step_ns_total;
    u64 step_ns_max;
    u64 collision_calls;
    u64 collision_ns_total;
    u64 islands_calls;
    u64 islands_ns_total;
    u64 solve_calls;
    u64 solve_ns_total;
    u64 integrate_calls;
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
};

static MetricCounters g_metrics;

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

static char *append_u64_field(char *p, const char *name, u64 value)
{
    p = append_text(p, " ");
    p = append_text(p, name);
    *p++ = '=';
    return append_u64(p, value);
}

static int world_body_count(void *world)
{
    if (!world)
        return 0;
    return *reinterpret_cast<int *>(static_cast<char *>(world) + 0x144);
}

static void sample_world_state(void *world)
{
    char *w = static_cast<char *>(world);
    void **bodies = *reinterpret_cast<void ***>(w + 0x150);
    int count = *reinterpret_cast<int *>(w + 0x144);
    unsigned dynamic = 0, active = 0, sleeping = 0, wants = 0;
    unsigned disabled = 0, ccd = 0;
    for (int i = 0; i < count; ++i) {
        char *body = static_cast<char *>(bodies[i]);
        int flags = *reinterpret_cast<int *>(body + 0xe0);
        if ((flags & 3) != 0)
            continue;
        ++dynamic;
        int state = *reinterpret_cast<int *>(body + 0xec);
        if (state == 1 || state == 3 || state == 4)
            ++active;
        else if (state == 2)
            ++sleeping;
        else if (state == 5)
            ++disabled;
        if (state == 3)
            ++wants;
        float threshold = *reinterpret_cast<float *>(body + 0x118);
        if (threshold != 0.0f)
            ++ccd;
    }
    void *dispatcher = *reinterpret_cast<void **>(w + 0x28);
    unsigned manifolds = dispatcher
        ? static_cast<unsigned>(*reinterpret_cast<int *>(
              static_cast<char *>(dispatcher) + 0x14))
        : 0;
    g_metrics.dynamic_bodies = dynamic;
    g_metrics.active_bodies = active;
    g_metrics.sleeping_bodies = sleeping;
    g_metrics.wants_deactivation = wants;
    g_metrics.disabled_bodies = disabled;
    g_metrics.ccd_bodies = ccd;
    g_metrics.manifolds = manifolds;
    g_metrics.constraints = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0x124));
    g_metrics.predictive_manifolds = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0x1ac));
    g_metrics.solver_iterations = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0xa4));
    g_metrics.solver_mode = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0xd0));
    g_metrics.min_solver_batch = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0xd8));
    g_metrics.use_continuous = *reinterpret_cast<unsigned char *>(w + 0x40);
    g_metrics.speculative = *reinterpret_cast<unsigned char *>(w + 0x17b);
}

static void maybe_log_metrics(void *world)
{
    ++g_metrics.calls;
    if (g_metrics.calls != 1 && (g_metrics.calls % 15) != 0)
        return;
    sample_world_state(world);
    u64 epoch_ns = now_ns(kClockRealtime);
    u64 sec = epoch_ns / 1000000000ull;
    u64 nsec = epoch_ns % 1000000000ull;
    char buf[2048];
    char *p = buf;
    p = append_text(p, "[bullet282-metrics]");
    p = append_u64_field(p, "t_sec", sec);
    p = append_u64_field(p, "t_nsec", nsec);
    p = append_u64_field(p, "calls", g_metrics.calls);
    p = append_u64_field(p, "bodies_last", g_metrics.bodies_last);
    p = append_u64_field(p, "bodies_total", g_metrics.bodies_total);
    p = append_u64_field(p, "chunks_total", g_metrics.chunks_total);
    p = append_u64_field(p, "predict_us_total", g_metrics.predict_ns_total / 1000);
    p = append_u64_field(p, "predict_us_last", g_metrics.predict_ns_last / 1000);
    p = append_u64_field(p, "predict_us_max", g_metrics.predict_ns_max / 1000);
    p = append_u64_field(p, "step_calls", g_metrics.step_calls);
    p = append_u64_field(p, "step_us_total", g_metrics.step_ns_total / 1000);
    p = append_u64_field(p, "step_us_max", g_metrics.step_ns_max / 1000);
    p = append_u64_field(p, "collision_calls", g_metrics.collision_calls);
    p = append_u64_field(p, "collision_us_total", g_metrics.collision_ns_total / 1000);
    p = append_u64_field(p, "island_calls", g_metrics.islands_calls);
    p = append_u64_field(p, "island_us_total", g_metrics.islands_ns_total / 1000);
    p = append_u64_field(p, "solve_calls", g_metrics.solve_calls);
    p = append_u64_field(p, "solve_us_total", g_metrics.solve_ns_total / 1000);
    p = append_u64_field(p, "integrate_calls", g_metrics.integrate_calls);
    p = append_u64_field(p, "integrate_us_total", g_metrics.integrate_ns_total / 1000);
    p = append_u64_field(p, "dynamic", g_metrics.dynamic_bodies);
    p = append_u64_field(p, "active", g_metrics.active_bodies);
    p = append_u64_field(p, "sleeping", g_metrics.sleeping_bodies);
    p = append_u64_field(p, "wants_deact", g_metrics.wants_deactivation);
    p = append_u64_field(p, "disabled", g_metrics.disabled_bodies);
    p = append_u64_field(p, "ccd", g_metrics.ccd_bodies);
    p = append_u64_field(p, "manifolds", g_metrics.manifolds);
    p = append_u64_field(p, "constraints", g_metrics.constraints);
    p = append_u64_field(p, "predictive", g_metrics.predictive_manifolds);
    p = append_u64_field(p, "iterations", g_metrics.solver_iterations);
    p = append_u64_field(p, "solver_mode", g_metrics.solver_mode);
    p = append_u64_field(p, "min_batch", g_metrics.min_solver_batch);
    p = append_u64_field(p, "use_ccd", g_metrics.use_continuous);
    p = append_u64_field(p, "speculative", g_metrics.speculative);
    *p++ = '\n';
    write(2, buf, static_cast<unsigned long>(p - buf));
}

using StepFn = int (*)(void *, float, int, float);
using FloatMethodFn = void (*)(void *, float);
using NoArgMethodFn = void (*)(void *);
using SolveMethodFn = void (*)(void *, void *);

static StepFn g_orig_step_simulation;
static FloatMethodFn g_orig_integrate_transforms;
static NoArgMethodFn g_orig_calculate_islands;
static NoArgMethodFn g_orig_perform_collision;
static SolveMethodFn g_orig_solve_constraints;

static int wrap_step_simulation(void *world, float time_step, int max_sub_steps,
                                float fixed_time_step)
{
    bool track = world_body_count(world) > 0;
    u64 started = track ? now_ns(kClockMonotonic) : 0;
    int result = g_orig_step_simulation(world, time_step, max_sub_steps, fixed_time_step);
    if (track) {
        u64 elapsed = now_ns(kClockMonotonic) - started;
        g_metrics.step_calls++;
        g_metrics.step_ns_total += elapsed;
        if (elapsed > g_metrics.step_ns_max)
            g_metrics.step_ns_max = elapsed;
    }
    return result;
}

static void wrap_integrate_transforms(void *world, float time_step)
{
    bool track = world_body_count(world) > 0;
    u64 started = track ? now_ns(kClockMonotonic) : 0;
    g_orig_integrate_transforms(world, time_step);
    if (track) {
        g_metrics.integrate_calls++;
        g_metrics.integrate_ns_total += now_ns(kClockMonotonic) - started;
    }
}

static void wrap_calculate_islands(void *world)
{
    bool track = world_body_count(world) > 0;
    u64 started = track ? now_ns(kClockMonotonic) : 0;
    g_orig_calculate_islands(world);
    if (track) {
        g_metrics.islands_calls++;
        g_metrics.islands_ns_total += now_ns(kClockMonotonic) - started;
    }
}

static void wrap_perform_collision(void *world)
{
    bool track = world_body_count(world) > 0;
    u64 started = track ? now_ns(kClockMonotonic) : 0;
    g_orig_perform_collision(world);
    if (track) {
        g_metrics.collision_calls++;
        g_metrics.collision_ns_total += now_ns(kClockMonotonic) - started;
    }
}

static void wrap_solve_constraints(void *world, void *solver_info)
{
    bool track = world_body_count(world) > 0;
    u64 started = track ? now_ns(kClockMonotonic) : 0;
    g_orig_solve_constraints(world, solver_info);
    if (track) {
        g_metrics.solve_calls++;
        g_metrics.solve_ns_total += now_ns(kClockMonotonic) - started;
    }
}

extern "C" void bullet282_predict_unconstraint_motion(void *world, float dt)
{
    static int logged = 0;
    if (!logged) {
        logged = 1;
        static const char msg[] = "[bullet282-module] predict hook active\n";
        write(2, msg, sizeof(msg) - 1);
    }

    char *world_bytes = static_cast<char *>(world);
    int count = *reinterpret_cast<int *>(world_bytes + 0x144);
    if (count <= 0)
        return;
    void **bodies = *reinterpret_cast<void ***>(world_bytes + 0x150);
    if (!bodies)
        return;

    u64 started = now_ns(kClockMonotonic);
    int chunks = 1 + (count - 1) / kGrain;
    g_metrics.bodies_last = static_cast<u64>(count);
    g_metrics.bodies_total += static_cast<u64>(count);
    g_metrics.chunks_total += static_cast<u64>(chunks);
    if (count < 512) {
        chunk_update(bodies, count, dt, 0, count);
    } else {
        ensure_worker_pool();
        WorkerArg job = {bodies, count, chunks, dt};
        pthread_mutex_lock(g_mutex_storage);
        g_job = job;
        g_done = 0;
        ++g_epoch;
        pthread_cond_broadcast(g_cond_storage);
        pthread_mutex_unlock(g_mutex_storage);

        run_worker_chunks(job, 0);

        pthread_mutex_lock(g_mutex_storage);
        while (g_done < kMaxWorkers - 1)
            pthread_cond_wait(g_cond_storage, g_mutex_storage);
        pthread_mutex_unlock(g_mutex_storage);
    }
    u64 elapsed = now_ns(kClockMonotonic) - started;
    g_metrics.predict_ns_last = elapsed;
    g_metrics.predict_ns_total += elapsed;
    if (elapsed > g_metrics.predict_ns_max)
        g_metrics.predict_ns_max = elapsed;
    maybe_log_metrics(world);
}

__attribute__((constructor)) static void bullet282_init(void)
{
    u64 base = dst_image_base();
    u64 *vtable = reinterpret_cast<u64 *>(base + kWorldVTableVa);
    if (vtable[kPredictVTableWord] != base + kGamePredictVa) {
        static const char err[] =
            "[bullet282-module] world vtable slot 35 mismatch; not installed\n";
        write(2, err, sizeof(err) - 1);
        return;
    }
    g_orig_step_simulation = reinterpret_cast<StepFn>(vtable[2 + 13]);
    g_orig_perform_collision = reinterpret_cast<NoArgMethodFn>(vtable[2 + 11]);
    g_orig_integrate_transforms =
        reinterpret_cast<FloatMethodFn>(vtable[2 + 36]);
    g_orig_calculate_islands =
        reinterpret_cast<NoArgMethodFn>(vtable[2 + 37]);
    g_orig_solve_constraints =
        reinterpret_cast<SolveMethodFn>(vtable[2 + 38]);
    u64 slot_addr = reinterpret_cast<u64>(&vtable[kPredictVTableWord]);
    u64 page = slot_addr & ~(kPageSize - 1);
    if (mprotect(reinterpret_cast<void *>(page), kPageSize,
                 kProtRead | kProtWrite) != 0) {
        static const char err[] = "[bullet282-module] mprotect failed\n";
        write(2, err, sizeof(err) - 1);
        return;
    }
    vtable[kPredictVTableWord] =
        reinterpret_cast<u64>(&bullet282_predict_unconstraint_motion);
    vtable[2 + 13] = reinterpret_cast<u64>(&wrap_step_simulation);
    vtable[2 + 11] = reinterpret_cast<u64>(&wrap_perform_collision);
    vtable[2 + 36] = reinterpret_cast<u64>(&wrap_integrate_transforms);
    vtable[2 + 37] = reinterpret_cast<u64>(&wrap_calculate_islands);
    vtable[2 + 38] = reinterpret_cast<u64>(&wrap_solve_constraints);
    mprotect(reinterpret_cast<void *>(page), kPageSize, kProtRead);
    static const char ok[] =
        "[bullet282-module] predict + phase timing vtable hooks installed\n";
    write(2, ok, sizeof(ok) - 1);
}
