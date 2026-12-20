#pragma once

namespace takeover {
#ifdef DJ_PHASES
inline bool Solver::same_bounds(btDiscreteDynamicsWorld &w, btRigidBody *r) {
    // setCenterOfMassTransform just assigned both transforms for dynamic bodies.
    if (r->isStaticOrKinematicObject()) return false;
    btVector3 lo, hi, old_lo, old_hi;
    r->getCollisionShape()->getAabb(r->getWorldTransform(), lo, hi);
    const btVector3 pad(gContactBreakingThreshold, gContactBreakingThreshold, gContactBreakingThreshold);
    lo -= pad;
    hi += pad;
    if (!((hi - lo).length2() < btScalar(1e12))) return false;
    w.getBroadphase()->getAabb(r->getBroadphaseHandle(), old_lo, old_hi);
    for (int i = 0; i < 3; ++i)
        if (lo[i] != old_lo[i] || hi[i] != old_hi[i]) return false;
    return true;
}
#endif

#ifdef DJ_EVENTS
inline void Solver::report() {
    if (stepping || queued || serial_steps + parallel_steps != epoch) stop("coverage");
    emit_model("JPEAK %u\n", peak);
    if (skipped) emit_model("JSKIPPED %u\n", skipped);
    emit_model("JEVENTS %u %u %u %u\n", unsigned(DJ_SCHEDULE), serial_steps, parallel_steps, delivered);
#ifdef DJ_CONTACT_AUDIT
    if (auditing) {
        auditing = false;
        for (unsigned i = 0; i < 4; ++i)
            for (unsigned j = 0; j < 4; ++j)
                if (totals[i][j]) emit_model("JAUDIT %u %u %u %u\n", i, j, totals[i][j], entered[i][j]);
        emit_model("JPROBE %u %llu %llu %llu\n", unsigned(g_metrics.contact_function != nullptr),
                   g_metrics.contact_pcalls, g_metrics.matched_pcalls, g_metrics.matched_callbacks);
    }
#endif
}
#endif

// Bullet has not received any of this substep's output when commit validates it.
// Read diagnostics only on the failing path, before the original trap.
inline void Solver::bounds_detail(const DJMotion &m, float speed2, btVector3 extent) {
    auto &e = entries[m.handle.slot];
    auto *r = btRigidBody::upcast(e.identity);
    const auto q = m.rotation;
    emit_model("JBOUNDS %u slot=%u generation=%u uid=%d body=%p "
               "active=%d angular=%d rotation=%d speed=%d x=%d y=%d z=%d floor=%d\n",
               epoch, m.handle.slot, m.handle.generation, e.previous.id, e.identity,
               m.active > 1, !vec(m.angular).isZero(), (q.x || q.y || q.z || q.w != 1),
               !(speed2 < 40000), !(extent.x() < 1024), !(extent.y() < 1024),
               !(extent.z() < 1024), !(m.position.y >= -2));
    emit_model("JBOUNDS_POST pos=(%.9g,%.9g,%.9g) rot=(%.9g,%.9g,%.9g,%.9g) "
               "vel=(%.9g,%.9g,%.9g) omega=(%.9g,%.9g,%.9g) active=%u speed2=%.9g\n",
               m.position.x, m.position.y, m.position.z, q.x, q.y, q.z, q.w,
               m.linear.x, m.linear.y, m.linear.z, m.angular.x, m.angular.y, m.angular.z,
               m.active, speed2);
    const auto &t = r->getWorldTransform();
    auto p = t.getOrigin(), v = r->getLinearVelocity(), a = r->getAngularVelocity();
    auto rot = t.getRotation();
    auto f = r->getTotalForce(), torque = r->getTotalTorque();
    emit_model("JBOUNDS_PRE pos=(%.9g,%.9g,%.9g) rot=(%.9g,%.9g,%.9g,%.9g) "
               "vel=(%.9g,%.9g,%.9g) omega=(%.9g,%.9g,%.9g) active=%d activation=%d "
               "force=(%.9g,%.9g,%.9g) torque=(%.9g,%.9g,%.9g)\n",
               p.x(), p.y(), p.z(), rot.x(), rot.y(), rot.z(), rot.w(),
               v.x(), v.y(), v.z(), a.x(), a.y(), a.z(), r->isActive(), r->getActivationState(),
               f.x(), f.y(), f.z(), torque.x(), torque.y(), torque.z());
    auto *proxy = r->getBroadphaseHandle();
    auto *outer = r->getCollisionShape();
    float offset = 0, radius = 0, half_height = 0;
    auto *shape = unwrap(*r, offset);
    if (shape && shape->getShapeType() == SPHERE_SHAPE_PROXYTYPE)
        radius = static_cast<btSphereShape *>(shape)->getRadius();
    if (shape && shape->getShapeType() == CAPSULE_SHAPE_PROXYTYPE) {
        auto *c = static_cast<btCapsuleShape *>(shape);
        radius = c->getRadius();
        half_height = c->getHalfHeight();
    }
    if (shape && shape->getShapeType() == CYLINDER_SHAPE_PROXYTYPE) {
        auto *c = static_cast<btCylinderShape *>(shape);
        radius = c->getRadius();
        half_height = c->getHalfExtentsWithMargin().y();
    }
    btVector3 lo, hi;
    outer->getAabb(btTransform::getIdentity(), lo, hi);
    emit_model("JBOUNDS_SHAPE outer=%d leaf=%d radius=%.9g half_height=%.9g offset_y=%.9g "
               "aabb_min=(%.9g,%.9g,%.9g) aabb_max=(%.9g,%.9g,%.9g) mass=%.9g inv_mass=%.9g "
               "group=%u mask=%u flags=%d proxy_uid=%d\n",
               outer->getShapeType(), shape ? shape->getShapeType() : -1, radius, half_height,
               offset, lo.x(), lo.y(), lo.z(), hi.x(), hi.y(), hi.z(),
               r->getInvMass() ? 1 / r->getInvMass() : 0, r->getInvMass(),
               unsigned(static_cast<unsigned short>(proxy->m_collisionFilterGroup)),
               unsigned(static_cast<unsigned short>(proxy->m_collisionFilterMask)),
               r->getCollisionFlags(), proxy->m_uniqueId);
    DJVec3 submitted{};
    unsigned forces = 0;
    for (unsigned i = 0; i < count; ++i) {
        const auto &cmd = commands[i];
        if (cmd.body.motion.handle.slot != m.handle.slot ||
            cmd.body.motion.handle.generation != m.handle.generation) continue;
        if (cmd.op == DJ_FORCE) {
            const auto force = cmd.body.motion.linear;
            submitted.x += force.x;
            submitted.y += force.y;
            submitted.z += force.z;
            ++forces;
        }
        emit_model("JBOUNDS_CMD op=%u axes=%u pos=(%.9g,%.9g,%.9g) linear=(%.9g,%.9g,%.9g)\n",
                   cmd.op, cmd.velocity_axes, cmd.body.motion.position.x, cmd.body.motion.position.y,
                   cmd.body.motion.position.z, cmd.body.motion.linear.x, cmd.body.motion.linear.y,
                   cmd.body.motion.linear.z);
    }
    emit_model("JBOUNDS_FORCE commands=%u submitted=(%.9g,%.9g,%.9g)\n",
               forces, submitted.x, submitted.y, submitted.z);
    emit_model("JBOUNDS_PREVIOUS pos=(%.9g,%.9g,%.9g) vel=(%.9g,%.9g,%.9g) active=%d\n",
               e.previous.x, e.previous.y, e.previous.z, e.previous.vx, e.previous.vy,
               e.previous.vz, e.active);
}
} // namespace takeover
