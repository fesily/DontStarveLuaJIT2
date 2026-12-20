#pragma once

namespace live {
    struct BodySnapshot {
        int id;
        float x, y, z, vx, vy, vz, damping;
        int group, mask;
    };

    inline BodySnapshot read_body(btCollisionObject *object) {
        auto *proxy = object->getBroadphaseHandle();
        auto *body = btRigidBody::upcast(object);
        if (!proxy || !body || proxy->m_uniqueId <= 0) return {};
        const auto &p = object->getWorldTransform().getOrigin();
        const auto &v = body->getLinearVelocity();
        return {proxy->m_uniqueId, p.x(), p.y(), p.z(), v.x(), v.y(), v.z(), body->getLinearDamping(),
                static_cast<unsigned short>(proxy->m_collisionFilterGroup),
                static_cast<unsigned short>(proxy->m_collisionFilterMask)};
    }
}// namespace live
