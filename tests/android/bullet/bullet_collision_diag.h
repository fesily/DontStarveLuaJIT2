#pragma once

#ifndef __ANDROID__
#include <time.h>
#endif

// Included only in diagnostic copies of the four Bullet translation units.
// Counters belong to the synchronous dispatcher, never to its parallel workers.
#define BT_DIAG_FIELDS(X) \
    X(steps) X(aabb_ns) X(overlap_ns) X(dispatch_ns) X(pairs) \
    X(stock) X(dispatcher) X(owner_type) X(cache_type) X(debug) X(mode) \
    X(near) X(added) X(destroyed) X(processed) X(few_pairs) X(few_manifolds) \
    X(small_nonbox) X(no_run) X(scheduled) X(runs) X(run_pairs) X(busy) \
    X(short_pairs) X(tail) X(callback_changed) X(longest) \
    X(uncached) X(filter) X(static_pair) X(mixed) X(shape) X(algorithm) \
    X(manifold_count) X(ownership) X(duplicate) \
    X(samples) X(sample_dispatch_ns) X(sample_pairs) X(new_pairs) \
    X(capsules) X(compounds) X(primitive) X(other) \
    X(capsules_ns) X(compounds_ns) X(primitive_ns) X(other_ns) \
    X(callbacks) X(callback_ns)

#if defined(BULLET282_TEST_SINGLE_CHILD) || defined(BULLET282_TEST_NEON_CAPSULE) || \
    defined(BULLET282_TEST_COMPOUND_LEAF) || defined(BULLET282_TEST_PAIR_CACHE)
#define BT_DIAG_THREAD_HITS
#endif

namespace collision_diag {
using Count = unsigned long long;
struct Counters {
#define BT_COUNTER(name) Count name;
    BT_DIAG_FIELDS(BT_COUNTER)
#undef BT_COUNTER
#ifdef BT_DIAG_THREAD_HITS
    bool nested_world;
#endif
};
inline __attribute__((visibility("hidden"))) Counters stats{};
struct Context {
    const void *world;
    bool active, sampled, sampling_pair;
#ifdef BT_FIXTURE_LUA_CONTACTS
    bool in_processed, entered_lua;
#endif
};
inline __attribute__((visibility("hidden"))) thread_local Context context{};
// Avoid a call to Android's emulated TLS for every unsampled pair.
inline __attribute__((visibility("hidden"))) bool sampling;
inline bool isSampling() { return __atomic_load_n(&sampling, __ATOMIC_RELAXED); }

#ifdef BT_FIXTURE_LUA_CONTACTS
struct ProcessedScope {
    bool sampled;
    bool previous, entered;
    explicit ProcessedScope(bool track) : sampled(track)
    {
        if (!sampled) return;
        previous = context.in_processed;
        entered = context.entered_lua;
        context.in_processed = true;
        context.entered_lua = false;
    }
    ~ProcessedScope()
    {
        if (!sampled) return;
        context.in_processed = previous;
        context.entered_lua = entered;
    }
};
#endif

// Other instances can run collision detection while the hosted world steps.
// Nested worlds on this thread must not inherit the outer dispatch either.
struct WorldScope {
    Context previous;
    explicit WorldScope(const void *world) : previous(context)
    {
#ifdef BT_DIAG_THREAD_HITS
        // Fork hit counters are per-thread, not per-world.
        if (previous.active) stats.nested_world = true;
#endif
        const bool track = context.world == world && !context.active;
        context = {nullptr, track, track && stats.steps % 17 == 0, false};
        if (context.sampled) __atomic_store_n(&sampling, true, __ATOMIC_RELAXED);
    }
    ~WorldScope()
    {
        if (context.sampled) __atomic_store_n(&sampling, false, __ATOMIC_RELAXED);
        context = previous;
    }
};
#ifdef __ANDROID__
extern "C" int clock_gettime(int, void *);
#endif
inline Count now()
{
#ifdef __ANDROID__
    struct { long sec, nsec; } t{};
    clock_gettime(1, &t);
    return static_cast<Count>(t.sec) * 1000000000ULL + t.nsec;
#else
    timespec t{};
    clock_gettime(CLOCK_MONOTONIC, &t);
    return static_cast<Count>(t.tv_sec) * 1000000000ULL + t.tv_nsec;
#endif
}
inline bool reject(Count &counter)
{
    if (context.active) ++counter;
    return false;
}
inline void add(Count &counter, Count n = 1)
{
    if (context.active) counter += n;
}
}
