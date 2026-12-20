#pragma once

namespace takeover {
inline void Solver::reset_events() {
    if (stepping || queued) stop("reset during dispatch");
#ifdef DJ_CONTACT_AUDIT
    free(sample);
    sample = nullptr;
#endif
    free(pending);
    pending = nullptr;
    reserved = 0;
#ifdef DJ_EXPERIMENTS
    peak = skipped = 0;
    force_commands = 0;
    serial_steps = parallel_steps = delivered = 0;
#endif
    for (auto &v : seen) v = 0;
}

// The host releases each substep separately; dispatch owns a contiguous copy.
inline void Solver::enqueue() {
    const unsigned count = output.contact_count;
    if (!count) return;
    unsigned needed;
    if (__builtin_add_overflow(queued, count, &needed)) stop("queue size");
    if (needed > reserved) {
        unsigned next = reserved ? reserved : 256;
        while (next < needed && next <= ~0u / 2) next *= 2;
        if (next < needed) next = needed;
        size_t bytes;
        if (__builtin_mul_overflow(next, sizeof(*pending), &bytes)) stop("queue bytes");
        auto *buffer = static_cast<DJContact *>(realloc(pending, bytes));
        if (!buffer) stop("queue allocation");
        pending = buffer;
#ifdef DJ_CONTACT_AUDIT
        sample = static_cast<unsigned char *>(realloc(sample, next));
        if (!sample) stop("audit allocation");
#endif
        reserved = next;
    }
#ifdef DJ_ABLATION
    if (mode == 'E') {
        for (unsigned i = 0; i < count; ++i) {
            const auto &c = output.contacts[i];
            if (listeners[c.a.slot] == c.a.generation || listeners[c.b.slot] == c.b.generation)
                pending[queued++] = c;
        }
        if (queued > peak) peak = queued;
        return;
    }
#endif
#ifdef DJ_CONTACT_AUDIT
    if (auditing) {
        for (unsigned i = 0; i < count; ++i) {
            const auto &c = output.contacts[i];
            sample[queued + i] = (listeners[c.a.slot] == c.a.generation) |
                                 ((listeners[c.b.slot] == c.b.generation) << 1);
        }
    }
#endif
    __builtin_memcpy(pending + queued, output.contacts, count * sizeof(*pending));
    queued = needed;
#ifdef DJ_EXPERIMENTS
    if (queued > peak) peak = queued;
#endif
}

inline void Solver::enter() {
    if (stepping || queued || pthread_self() != owner || _ZN12cApplication19gUseThreadedPhysicsE)
        stop("thread/reentry");
    stepping = true;
}

inline btCollisionObject *Solver::resolve(btDiscreteDynamicsWorld &w, DJHandle h) {
    if (!valid(h)) stop("expired");
    auto &e = entries[h.slot];
    if (e.array_index < 0) return nullptr;
    auto &objects = w.getCollisionObjectArray();
    // Bullet fills a removed object's slot with the last object. Never
    // dereference a cached pointer until it is found in the live array.
    if (e.array_index >= objects.size() || objects[e.array_index] != e.identity) {
        e.array_index = objects.findLinearSearch(e.identity);
        if (e.array_index == objects.size()) {
            e.array_index = -1;
            return nullptr;
        }
    }
    auto *obj = objects[e.array_index];
    if (!obj->getBroadphaseHandle() || obj->getBroadphaseHandle()->m_uniqueId != e.previous.id) {
        e.array_index = -1;
        return nullptr;
    }
    return obj;
}

// The outer step has finished synchronizing motion and clearing forces.
inline void Solver::dispatch(void *ptr) {
    auto &w = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    if (!stepping || phase_id || (queued && !gContactProcessedCallback)) stop("dispatch");
    for (unsigned i = 0; i < queued; ++i) {
        const auto &c = pending[i];
        auto *a = resolve(w, c.a);
        auto *b = resolve(w, c.b);
        if (!a || !b) {
#ifdef DJ_EXPERIMENTS
            ++skipped;
#endif
            continue;
        }
        auto p = vec(c.point);
        btManifoldPoint point(a->getWorldTransform().invXform(p), b->getWorldTransform().invXform(p),
                              vec(c.normal), 0);
        point.m_positionWorldOnA = point.m_positionWorldOnB = p;
        point.m_partId0 = point.m_partId1 = point.m_index0 = point.m_index1 = -1;
#ifdef DJ_CONTACT_AUDIT
        unsigned flags = 0;
        if (auditing) {
            flags = ((a->getCollisionFlags() & btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK) != 0) |
                    (((b->getCollisionFlags() & btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK) != 0) << 1);
            audit_entered = false;
            __atomic_store_n(&audit_thread, owner, __ATOMIC_RELEASE);
        }
#endif
        gContactProcessedCallback(point, a, b);
#ifdef DJ_CONTACT_AUDIT
        if (auditing) {
            __atomic_store_n(&audit_thread, 0ul, __ATOMIC_RELEASE);
            ++totals[sample[i]][flags];
            if (audit_entered) ++entered[sample[i]][flags];
        }
#endif
#ifdef DJ_EXPERIMENTS
        ++delivered;
#endif
    }
    queued = 0;
    recycle();
    stepping = false;
}
} // namespace takeover
