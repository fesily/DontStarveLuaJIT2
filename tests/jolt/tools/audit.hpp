void audit_inputs(void *ptr, unsigned step) {
    auto &w = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    int n = w.btDiscreteDynamicsWorld::getNumConstraints();
    int raw = *reinterpret_cast<int *>(static_cast<char *>(ptr) + 0x124);
    int enabled = 0, active = 0, force = 0, torque = 0, ccd = 0;
    if (n != raw || n < 0 || n > 1024) {
        emit_model("JAUDIT_ERROR %u %d %d\n", step, n, raw);
        return;
    }
    for (int i = 0; i < n; ++i) {
        auto *c = w.btDiscreteDynamicsWorld::getConstraint(i);
        auto &a = c->getRigidBodyA();
        auto &b = c->getRigidBodyB();
        enabled += c->isEnabled();
        active += a.isActive() || b.isActive();
        auto shape = [](const btRigidBody &r) {
            auto *s = r.getCollisionShape();
            if (s->isCompound()) {
                auto *group = static_cast<const btCompoundShape *>(s);
                if (group->getNumChildShapes() == 1) s = group->getChildShape(0);
            }
            return int(s->getShapeType());
        };
        auto *pa = a.getBroadphaseHandle();
        auto *pb = b.getBroadphaseHandle();
        auto &x = a.getWorldTransform().getOrigin();
        auto &y = b.getWorldTransform().getOrigin();
        emit_model("JJOINT %u %d %d %d %d %d %d %d %.9g %.9g %.9g %.9g\n",
                   step, int(c->getConstraintType()), pa ? pa->m_uniqueId : -1,
                   pb ? pb->m_uniqueId : -1, shape(a), shape(b),
                   pa ? pa->m_collisionFilterGroup : -1, pb ? pb->m_collisionFilterGroup : -1,
                   x.x(), x.z(), y.x(), y.z());
    }
    for (int i = 0; i < w.getNumCollisionObjects(); ++i) {
        auto *r = btRigidBody::upcast(w.getCollisionObjectArray()[i]);
#ifdef DJ_TERRAIN_AUDIT
        if (!step && r && r->isStaticObject() &&
            r->getCollisionShape()->getShapeType() == TRIANGLE_MESH_SHAPE_PROXYTYPE) {
            auto *shape = static_cast<btTriangleMeshShape *>(r->getCollisionShape());
            int total = 0, group = r->getBroadphaseHandle()->m_collisionFilterGroup;
            auto capture = [&](btVector3 *v) {
                ++total;
                if (total <= 2 || (btFabs(v[0].x()) < 64 && btFabs(v[0].z()) < 64))
                    emit_model("JFACE %d %d %g %g %g %g %g %g %g %g %g\n", i, group,
                               v[0].x(), v[0].y(), v[0].z(), v[1].x(), v[1].y(), v[1].z(),
                               v[2].x(), v[2].y(), v[2].z());
                return total <= 262144;
            };
            bool ok = visit_terrain(*shape, capture);
            emit_model("JMESH %d %d %d %d\n", i, group, total, int(ok));
        }
#endif
        if (!r || !r->getInvMass()) continue;
        auto f = r->getTotalForce();
        force += !f.isZero() && (f * r->getInvMass() - w.getGravity()).length2() > .0001f;
        torque += !r->getTotalTorque().isZero();
        ccd += r->getCcdMotionThreshold() != 0;
    }
    emit_model("JAUDIT %u %d %d %d %d %d %d %d\n", step, n, raw, enabled, active, force, torque, ccd);
}
