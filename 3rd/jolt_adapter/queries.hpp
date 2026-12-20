#ifdef DJ_FREEZE
#include "dbvt_freeze.hpp"
#endif
namespace query {
constexpr const char *names[] = {
#include "query_names.inc"
};
constexpr unsigned size = sizeof(names) / sizeof(*names);
struct Record {
    const void *keys[3];
    bool inside;
    u64 hits[size][2], prior[size][2];
#ifdef DJ_FREEZE
    bool frozen;
    unsigned window;
    u64 remove_ns, prior_remove_ns;
#endif
};
// Keep counters alive even when another simulation destroys its world.
Record records[32];

void attach(unsigned id, btDiscreteDynamicsWorld *world) {
    if (id >= 32) __builtin_trap();
    auto &r = records[id];
    __atomic_store_n(&r.keys[2], world->getPairCache(), __ATOMIC_RELEASE);
    __atomic_store_n(&r.keys[1], world->getBroadphase(), __ATOMIC_RELEASE);
    __atomic_store_n(&r.keys[0], world, __ATOMIC_RELEASE);
}

void detach(unsigned id) {
#ifdef DJ_FREEZE
    if (records[id].frozen) __builtin_trap();
#endif
    for (auto &key : records[id].keys)
        __atomic_store_n(&key, static_cast<const void *>(nullptr), __ATOMIC_RELEASE);
}

void sample(unsigned id, const char *label, bool sparse = false) {
    auto &r = records[id];
    if (!__atomic_load_n(&r.keys[0], __ATOMIC_ACQUIRE)) return;
    for (unsigned i = 0; i < size; ++i) {
        u64 delta[2];
        for (unsigned j = 0; j < 2; ++j) {
            auto n = __atomic_load_n(&r.hits[i][j], __ATOMIC_RELAXED);
            delta[j] = n - r.prior[i][j];
            r.prior[i][j] = n;
        }
        if ((!sparse && label) || delta[0] || delta[1])
            emit_model("JQUERY %u %s %s %llu %llu\n", id, label ? label : "gap", names[i], delta[0], delta[1]);
    }
}

void start() {
    for (unsigned id = 1; id < 32; ++id) {
#ifdef DJ_FREEZE_WINDOWS
        // Charge activity between windows to the next frozen interval.
        if (__atomic_load_n(&records[id].frozen, __ATOMIC_ACQUIRE)) continue;
#endif
        sample(id, nullptr);
#ifdef DJ_FREEZE
        auto &r = records[id];
        r.prior_remove_ns = __atomic_load_n(&r.remove_ns, __ATOMIC_RELAXED);
#endif
    }
}

#ifdef DJ_FREEZE
constexpr bool forbidden[] = {
#include "query_guard.inc"
};
static_assert(sizeof(forbidden) / sizeof(bool) == size);
constexpr unsigned dbvt_step =
#include "query_dbvt.inc"
;

bool begin(unsigned id, btDiscreteDynamicsWorld *world) {
    auto &r = records[id];
#ifdef DJ_FREEZE_WINDOWS
    static unsigned target;
    if (!target) target = id;
    if (id != target || r.window >= DJ_FREEZE_WINDOWS) __builtin_trap();
    if (r.window) {
        if (!r.frozen || world->getBroadphase() != r.keys[1] ||
            !static_cast<btDbvtBroadphase *>(world->getBroadphase())->m_deferedcollide ||
            world->getDispatcher()->getNumManifolds()) __builtin_trap();
        ++r.window;
        return true;
    }
#endif
    // Lua can add/remove bodies before track_world identifies the first step.
    sample(id, "lead", true);
    r.prior_remove_ns = __atomic_load_n(&r.remove_ns, __ATOMIC_RELAXED);
    // Require a real DBVT invocation during warmup before the downcast.
    if (!r.prior[dbvt_step][1] || world->getBroadphase() != r.keys[1] || r.frozen)
        __builtin_trap();
    auto *bp = static_cast<btDbvtBroadphase *>(world->getBroadphase());
    if (bp->m_deferedcollide || world->getDispatcher()->getNumManifolds()) __builtin_trap();
#ifdef DJ_FREEZE_WINDOWS
    ++r.window;
    const bool freeze = true;
#else
    const unsigned block = r.window++ % 4;
    const bool freeze = block == 1 || block == 2;
#endif
    if (freeze) dj_dbvt::freeze(*bp, r.frozen);
    return freeze;
}

bool finish_window(unsigned id, btDiscreteDynamicsWorld *world) {
    auto &r = records[id];
    auto *bp = static_cast<btDbvtBroadphase *>(world->getBroadphase());
    const bool frozen = __atomic_load_n(&r.frozen, __ATOMIC_ACQUIRE);
    if (bp != r.keys[1] || bp->m_deferedcollide != frozen) __builtin_trap();
    const auto total = __atomic_load_n(&r.remove_ns, __ATOMIC_RELAXED);
    const auto remove_ns = total - r.prior_remove_ns;
    r.prior_remove_ns = total;
#ifdef DJ_FREEZE_WINDOWS
    if (!frozen || world->getDispatcher()->getNumManifolds()) __builtin_trap();
    const auto *cache = static_cast<const btOverlappingPairCache *>(r.keys[2]);
    emit_model("JPAIRS %u %u %d\n", id, r.window, cache->getNumOverlappingPairs());
    if (r.window < DJ_FREEZE_WINDOWS) {
        emit_model("JFREEZE %u %u 1 0 0 %llu\n", id, r.window, remove_ns);
        return false;
    }
#endif
    const auto start_ns = now_ns(kClockMonotonic);
    const unsigned refreshed = frozen ? dj_dbvt::restore(*world, *bp, r.frozen) : 0;
    const auto elapsed = frozen ? now_ns(kClockMonotonic) - start_ns : 0;
    if (frozen) sample(id, "restore");
    emit_model("JFREEZE %u %u %u %u %llu %llu\n", id, r.window, unsigned(frozen),
               refreshed, elapsed, remove_ns);
    return true;
}
#endif

void stop(unsigned target, btDiscreteDynamicsWorld *world) {
    for (unsigned id = 1; id < 32; ++id) sample(id, "window");
#ifdef DJ_FREEZE
    if (!finish_window(target, world)) return;
#endif
    // Positive controls after the sample, with no game callbacks.
    const btVector3 a(0, 5, 0), b(0, -1, 0);
    btCollisionWorld::ClosestRayResultCallback ray(a, b);
    world->rayTest(a, b, ray);
    struct Any : btBroadphaseAabbCallback {
        bool process(const btBroadphaseProxy *) override { return true; }
    } any;
    world->getBroadphase()->aabbTest(b, a, any);
    sample(target, "control");
}
} // namespace query

#ifdef DJ_FREEZE
unsigned long long dj_remove_clock() { return now_ns(kClockMonotonic); }
void dj_remove_done(const void *key, unsigned long long start) {
    const auto elapsed = dj_remove_clock() - start;
    for (auto &r : query::records)
        if (__atomic_load_n(&r.keys[0], __ATOMIC_ACQUIRE) == key) {
            __atomic_fetch_add(&r.remove_ns, elapsed, __ATOMIC_RELAXED);
            return;
        }
}
#endif

void dj_query(const void *key, unsigned kind, unsigned method) {
    for (auto &r : query::records) {
        if (__atomic_load_n(&r.keys[kind], __ATOMIC_ACQUIRE) != key) continue;
#ifdef DJ_FREEZE
        if (query::forbidden[method] && __atomic_load_n(&r.frozen, __ATOMIC_ACQUIRE)) {
            emit_model("JFREEZE_ERROR %s\n", query::names[method]);
            __builtin_trap();
        }
#endif
        auto inside = __atomic_load_n(&r.inside, __ATOMIC_RELAXED);
        __atomic_fetch_add(&r.hits[method][inside], 1, __ATOMIC_RELAXED);
        return;
    }
}
