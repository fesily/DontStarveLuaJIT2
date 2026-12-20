#pragma once

// Per world. The final sync must drain the batch before stepSimulation returns.
template <unsigned Capacity>
struct MotionBatch {
    struct Entry {
        btRigidBody *body;
        btMotionState *state;
        int uid;
        btTransform transform;
    } entries[Capacity];
    bool pending = false;
    int count = 0;

    struct Counts {
        unsigned published, saved, rescued;
    };

    Counts sync(btDiscreteDynamicsWorld *world, btAlignedObjectArray<btRigidBody *> &bodies,
                bool defer, bool latency, float fixed, float local) {
        Counts counts{};
        const int n = bodies.size();
        if (unsigned(n) > Capacity || (pending && n != count)) __builtin_trap();
        for (int i = 0; i < n; ++i) {
            // Read only from the current live array, never through a cached pointer.
            if (bodies.size() != n) __builtin_trap();
            auto *body = bodies[i];
            auto *state = body->getMotionState();
            const bool publish = body->isActive() && state && !body->isStaticOrKinematicObject();
            auto &e = entries[i];
            if (pending && e.state) {
                if (body != e.body || state != e.state || !body->getBroadphaseHandle() ||
                    body->getBroadphaseHandle()->m_uniqueId != e.uid) __builtin_trap();
                if (publish) {
                    ++counts.saved;
                } else {
                    state->setWorldTransform(e.transform);
                    ++counts.rescued;
                }
            }
            if (defer) {
                e.state = publish ? state : nullptr;
                if (!publish) continue;
                if (!body->getBroadphaseHandle()) __builtin_trap();
                e.body = body;
                e.uid = body->getBroadphaseHandle()->m_uniqueId;
                btTransformUtil::integrateTransform(body->getInterpolationWorldTransform(),
                    body->getInterpolationLinearVelocity(), body->getInterpolationAngularVelocity(),
                    latency && fixed ? local - fixed : local * body->getHitFraction(), e.transform);
            } else if (publish) {
                world->synchronizeSingleMotionState(body);
            }
            if (publish) ++counts.published;
        }
        pending = defer;
        count = n;
        return counts;
    }
};
