// Disposable, fixed-membership fixture only. Never retry an already advanced step.
namespace takeover {
btRigidBody *bodies[9];
btTransform previous[9];
btVector3 velocity[9];
bool isolated;
unsigned completed;

[[noreturn]] void fail(const char *reason) {
    emit_model("JREPLACE_ERROR %u %s\n", completed, reason);
    __builtin_trap();
}

void validate(btDiscreteDynamicsWorld &world) {
    unsigned found = 0;
    for (int i = 0; i < world.getNumCollisionObjects(); ++i) {
        auto *obj = world.getCollisionObjectArray()[i];
        auto *proxy = obj->getBroadphaseHandle();
        if (!proxy) fail("proxy");
        if ((proxy->m_collisionFilterGroup & 32) && (proxy->m_collisionFilterMask & 1024) &&
            (!obj->isStaticObject() || obj->isActive())) fail("active terrain");
        for (int k = 0; k < 9; ++k) {
            if (proxy->m_uniqueId != uid[k]) continue;
            auto *rb = btRigidBody::upcast(obj);
            if (!rb || (bodies[k] && bodies[k] != rb) || (found & (1u << k))) fail("identity");
            if (k && (proxy->m_collisionFilterGroup != 1024 || proxy->m_collisionFilterMask != 32 ||
                      rb->getCollisionFlags() != (isolated ? btCollisionObject::CF_STATIC_OBJECT : 0) ||
                      !rb->getMotionState())) fail("item");
            bodies[k] = rb;
            found |= 1u << k;
        }
    }
    if (found != 511) fail("membership");
    // Use the linked stock implementation, not an unverified guest vtable slot.
    const int count = world.btDiscreteDynamicsWorld::getNumConstraints();
    if (!completed && !isolated) emit_model("JFIXTURE_CONSTRAINTS %d\n", count);
    if (count < 0 || count > 1024) fail("constraint count");
    for (int i = 0; i < count; ++i) {
        auto *c = world.btDiscreteDynamicsWorld::getConstraint(i);
        for (int k = 1; k <= 8; ++k)
            if (!c || &c->getRigidBodyA() == bodies[k] || &c->getRigidBodyB() == bodies[k])
                fail("constrained item");
    }
}

void isolate(void *ptr) {
    if (!shadow_world || isolated || completed >= 240) fail("window");
    auto &world = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    validate(world);
    for (int k = 1; k <= 8; ++k) {
        auto &rb = *bodies[k];
        previous[k] = rb.getWorldTransform();
        velocity[k] = rb.getLinearVelocity();
        // Keep query proxies and pairs, but release warmup algorithms/manifolds.
        world.getPairCache()->cleanProxyFromPairs(rb.getBroadphaseHandle(), world.getDispatcher());
        rb.setCollisionFlags(btCollisionObject::CF_STATIC_OBJECT);
        rb.forceActivationState(DISABLE_SIMULATION);
    }
    isolated = true;
}

void check(void *ptr) {
    auto &world = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    if (!isolated) fail("sequence");
    validate(world);
    auto *d = world.getDispatcher();
    for (int i = 0; i < d->getNumManifolds(); ++i) {
        auto *m = d->getManifoldByIndexInternal(i);
        for (int k = 1; k <= 8; ++k)
            if (m->getBody0() == bodies[k] || m->getBody1() == bodies[k]) fail("manifold");
    }
    for (int k = 1; k <= 8; ++k) {
        auto &rb = *bodies[k];
        if (rb.isActive() || !(rb.getWorldTransform() == previous[k]) ||
            !(rb.getLinearVelocity() == velocity[k])) fail("bullet motion");
    }
}

btVector3 vec(DJVec3 v) {
    btVector3 result(v.x, v.y, v.z);
    if (!(result.length2() < 1024 * 1024)) fail("vector");
    return result;
}

void commit(void *ptr, unsigned step) {
    check(ptr);
    if (step != completed + 1) fail("step");
    auto &world = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    DJOutput out{};
    if (shadow_api->step(shadow_world, initial, completed ? 0 : 9, 1.f / 60, 1, &out) != DJ_OK ||
        out.motion_count != 9 || !out.motions || (out.contact_count && !out.contacts)) fail("output");
    const DJMotion *motions[9]{};
    btTransform next[9];
    for (unsigned i = 0; i < out.motion_count; ++i) {
        auto &m = out.motions[i];
        if (!shadow_valid(m.handle)) fail("handle");
        int k = m.handle.slot - 1;
        auto q = m.rotation;
        btQuaternion rotation(q.x, q.y, q.z, q.w);
        if (motions[k] || m.active > 1 || !(btFabs(rotation.length2() - 1) < .001f) ||
            vec(m.linear).length2() >= 40000 || !vec(m.angular).isZero() || m.position.y < -2)
            fail("motion");
        motions[k] = &m;
        next[k] = btTransform(rotation, vec(m.position));
        btVector3 lo, hi;
        if (k) {
            bodies[k]->getCollisionShape()->getAabb(next[k], lo, hi);
            if (!((hi - lo).length2() < 4)) fail("bounds");
        }
    }
    for (unsigned i = 0; i < out.contact_count; ++i) {
        auto &c = out.contacts[i];
        if (!shadow_valid(c.a) || !shadow_valid(c.b) || (c.a.slot == 1) == (c.b.slot == 1) ||
            !(btFabs(vec(c.normal).length2() - 1) < .001f)) fail("contact");
        vec(c.point);
    }
    for (int k = 1; k <= 8; ++k) {
        auto &rb = *bodies[k];
        auto &m = *motions[k];
        rb.setCollisionFlags(0);
        rb.setLinearVelocity(vec(m.linear));
        rb.setAngularVelocity(vec(m.angular));
        rb.setCenterOfMassTransform(next[k]);
        rb.forceActivationState(m.active ? ACTIVE_TAG : ISLAND_SLEEPING);
        rb.setDeactivationTime(0);
        world.updateSingleAabb(&rb);
        emit_model("JREPLACE_POS %u %d %.9g %.9g %.9g\n", step, uid[k], m.position.x, m.position.y, m.position.z);
    }
    isolated = false;
    for (unsigned i = 0; i < out.contact_count; ++i) {
        auto &c = out.contacts[i];
        emit_model("JREPLACE_HIT %u %d %d %.9g %.9g %.9g %.9g %.9g %.9g\n", step,
                   uid[c.a.slot - 1], uid[c.b.slot - 1], c.point.x, c.point.y, c.point.z,
                   c.normal.x, c.normal.y, c.normal.z);
    }
    shadow_api->release(shadow_world);
    completed = step;
}

void publish(void *ptr) {
    validate(*static_cast<btDiscreteDynamicsWorld *>(ptr));
    for (int k = 1; k <= 8; ++k)
        bodies[k]->getMotionState()->setWorldTransform(bodies[k]->getWorldTransform());
    emit_model("JREPLACE_PUBLISH %u\n", completed);
    if (completed == 240) shadow_stop("DONE");
}
} // namespace takeover
