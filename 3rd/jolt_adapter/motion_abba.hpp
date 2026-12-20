#include "motion_batch.hpp"

// Window selection and JMAB diagnostics belong to the hosted experiment.
struct MotionTrial {
    MotionBatch<live::capacity> batch;
    bool enabled, merge;
    unsigned kind;
    u64 syncs[3], mid, last, saved, rescued, ns;

    void begin(unsigned window) {
        enabled = true;
#ifdef DJ_ALWAYS_MERGE
        merge = true;
#else
        merge = window % 4 == 2 || window % 4 == 3;
#endif
        for (auto &v : syncs) v = 0;
        mid = last = saved = rescued = ns = 0;
    }

    void run(btDiscreteDynamicsWorld *world, btAlignedObjectArray<btRigidBody *> &bodies,
             bool latency, float fixed, float local) {
        const auto start = now_ns(kClockMonotonic);
        const bool middle = kind == 2;
        ++syncs[kind - 1];
        kind = 0;
        const auto counts = batch.sync(world, bodies, merge && middle, latency, fixed, local);
        (middle ? mid : last) += counts.published;
        saved += counts.saved;
        rescued += counts.rescued;
        ns += now_ns(kClockMonotonic) - start;
    }
};

namespace multi { void stage(void *, unsigned); }
