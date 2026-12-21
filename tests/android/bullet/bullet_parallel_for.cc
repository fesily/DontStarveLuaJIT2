/*
 * DST Android 2.3.1 port of btParallelFor282: persistent 4-lane pthread pool.
 * The caller is lane 0; three workers wait on a condition variable and join
 * before btParallelFor282 returns.
 */
#ifdef BT_FIXTURE_COLLISION_DIAG
#include "bullet_collision_diag.h"
#endif
struct PthreadAttr;
struct PthreadMutex {
    unsigned long words[8];
} __attribute__((aligned(16)));
struct PthreadCond {
    unsigned long words[8];
} __attribute__((aligned(16)));

extern "C" {
extern long write(int, const char *, unsigned long);
extern int pthread_create(unsigned long *, const PthreadAttr *, void *(*)(void *), void *);
extern int pthread_mutex_init(PthreadMutex *, const PthreadAttr *);
extern int pthread_mutex_lock(PthreadMutex *);
extern int pthread_mutex_unlock(PthreadMutex *);
extern int pthread_cond_init(PthreadCond *, const PthreadAttr *);
extern int pthread_cond_wait(PthreadCond *, PthreadMutex *);
extern int pthread_cond_broadcast(PthreadCond *);
extern void btFixtureSubmitted(int count);
}

namespace {
struct Job {
    int count;
    void (*function)(int, void *);
    void *context;
};

static PthreadMutex g_mutex_storage;
static PthreadCond g_cond_storage;
static unsigned long g_threads[3];
static Job g_job;
static unsigned g_epoch = 0;
static int g_done = 0;
static int g_pool_state = 0;
static int g_busy = 0;

static void run_lane(const Job &job, int lane)
{
    for (int i = lane; i < job.count; i += 4)
        job.function(i, job.context);
}

static void *worker_main(void *opaque)
{
    long lane = reinterpret_cast<long>(opaque);
    unsigned seen = 0;
    for (;;) {
        pthread_mutex_lock(&g_mutex_storage);
        while (g_epoch == seen)
            pthread_cond_wait(&g_cond_storage, &g_mutex_storage);
        seen = g_epoch;
        Job job = g_job;
        pthread_mutex_unlock(&g_mutex_storage);

        run_lane(job, static_cast<int>(lane));

        pthread_mutex_lock(&g_mutex_storage);
        if (++g_done == 3)
            pthread_cond_broadcast(&g_cond_storage);
        pthread_mutex_unlock(&g_mutex_storage);
    }
}

static bool ensure_pool()
{
    if (g_pool_state)
        return g_pool_state > 0;
    g_pool_state = -1;
    if (pthread_mutex_init(&g_mutex_storage, nullptr) ||
        pthread_cond_init(&g_cond_storage, nullptr))
        return false;
    for (int lane = 1; lane < 4; ++lane) {
        void *arg = reinterpret_cast<void *>(static_cast<long>(lane));
        if (pthread_create(&g_threads[lane - 1], nullptr, worker_main, arg))
            return false;
    }
    g_pool_state = 1;
    return true;
}
}

extern "C" void btAndroidParallelFor282(int count, void (*function)(int, void *),
                                         void *context)
{
    if (count <= 1) {
        if (count == 1)
            function(0, context);
        return;
    }
    // A nested/competing submission must not overwrite a live stack context.
    if (__atomic_exchange_n(&g_busy, 1, __ATOMIC_ACQUIRE)) {
#ifdef BT_FIXTURE_COLLISION_DIAG
        collision_diag::add(collision_diag::stats.busy);
#endif
        for (int i = 0; i < count; ++i)
            function(i, context);
        return;
    }
    if (!ensure_pool()) {
        static const char error[] = "[bullet-parallel] pool initialization failed\n";
        write(2, error, sizeof(error) - 1);
        __atomic_store_n(&g_busy, 0, __ATOMIC_RELEASE);
        for (int i = 0; i < count; ++i)
            function(i, context);
        return;
    }
    btFixtureSubmitted(count);
    Job job = {count, function, context};
    pthread_mutex_lock(&g_mutex_storage);
    g_job = job;
    g_done = 0;
    ++g_epoch;
    pthread_cond_broadcast(&g_cond_storage);
    pthread_mutex_unlock(&g_mutex_storage);

    run_lane(job, 0);

    pthread_mutex_lock(&g_mutex_storage);
    while (g_done < 3)
        pthread_cond_wait(&g_cond_storage, &g_mutex_storage);
    pthread_mutex_unlock(&g_mutex_storage);
    __atomic_store_n(&g_busy, 0, __ATOMIC_RELEASE);
}
