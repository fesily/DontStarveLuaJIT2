namespace {
void observe_drops(void *ptr, int step) {
    auto &world = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    auto *dispatcher = world.getDispatcher();
    for (int i = 0; i < dispatcher->getNumManifolds(); ++i) {
        const auto *m = dispatcher->getManifoldByIndexInternal(i);
        const auto *a = static_cast<const btCollisionObject *>(m->getBody0());
        const auto *b = static_cast<const btCollisionObject *>(m->getBody1());
        if (a->isStaticObject()) {
            const auto *tmp = a;
            a = b;
            b = tmp;
        }
        if (b->getCollisionShape()->getShapeType() != STATIC_PLANE_PROXYTYPE) continue;
        for (int j = 0; j < m->getNumContacts(); ++j) {
            if (m->getContactPoint(j).getAppliedImpulse() > 0) {
                emit_model("JDROP_HIT %d %d\n", step, a->getBroadphaseHandle()->m_uniqueId);
                break;
            }
        }
    }
    for (int i = 0; i < world.getNumCollisionObjects(); ++i) {
        const auto body = trace_read(world.getCollisionObjectArray()[i]);
        if (body.group == 1024 && body.mask == 32)
            emit_model("JDROP_POS %d %d %.9g %.9g %.9g\n", step, body.id, body.x, body.y, body.z);
    }
}
} // namespace
