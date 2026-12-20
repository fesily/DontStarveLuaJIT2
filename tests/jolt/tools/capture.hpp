// Diagnostic overlay for the stock Android measurement window. No addresses or entity IDs.
#include "btBulletDynamicsCommon.h"
extern "C" int snprintf(char *, unsigned long, const char *, ...);

namespace {
template<class... Args>
void emit_model(const char *fmt, Args... args) {
    char line[1024];
    int length = snprintf(line, sizeof(line), fmt, args...);
    if (length > 0 && length < int(sizeof(line))) write(2, line, length);
}

void capture_input(void *ptr, float dt, int frame, int only = -1) {
    if (only < 0 && frame % 60) return;
    auto &world = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    const auto g = world.getGravity();
    if (only < 0) emit_model("JMODEL_BEGIN %d %.9g %d %.9g %.9g %.9g\n", frame, dt, world.getNumCollisionObjects(),
               g.x(), g.y(), g.z());
    for (int i = only < 0 ? 0 : only; i < (only < 0 ? world.getNumCollisionObjects() : only + 1); ++i) {
        auto *obj = world.getCollisionObjectArray()[i];
        auto *body = btRigidBody::upcast(obj);
        auto *proxy = obj->getBroadphaseHandle();
        auto *shape = obj->getCollisionShape();
        btTransform local = btTransform::getIdentity();
        int children = 0;
        if (shape->isCompound()) {
            auto *group = static_cast<btCompoundShape *>(shape);
            children = group->getNumChildShapes();
            if (children == 1) {
                local = group->getChildTransform(0);
                shape = group->getChildShape(0);
            }
        }
        const auto &p = obj->getWorldTransform().getOrigin();
        const auto q = obj->getWorldTransform().getRotation();
        const auto &offset = local.getOrigin();
        const auto rot = local.getRotation();
        btVector3 size(0, 0, 0);
        float plane = 0;
        const char *kind = "other";
        switch (shape->getShapeType()) {
        case CAPSULE_SHAPE_PROXYTYPE: {
            auto *s = static_cast<btCapsuleShape *>(shape);
            kind = "capsule";
            size.setValue(s->getRadius(), s->getHalfHeight(), s->getUpAxis());
            break;
        }
        case SPHERE_SHAPE_PROXYTYPE:
            kind = "sphere";
            size.setX(static_cast<btSphereShape *>(shape)->getRadius());
            break;
        case BOX_SHAPE_PROXYTYPE:
            kind = "box";
            size = static_cast<btBoxShape *>(shape)->getHalfExtentsWithMargin();
            break;
        case CYLINDER_SHAPE_PROXYTYPE: {
            auto *s = static_cast<btCylinderShape *>(shape);
            kind = "cylinder";
            size.setValue(s->getRadius(), s->getHalfExtentsWithMargin()[s->getUpAxis()], s->getUpAxis());
            break;
        }
        case STATIC_PLANE_PROXYTYPE: {
            auto *s = static_cast<btStaticPlaneShape *>(shape);
            kind = "plane";
            size = s->getPlaneNormal();
            plane = s->getPlaneConstant();
            break;
        }
        }
        const btVector3 zero(0, 0, 0);
        const auto v = body ? body->getLinearVelocity() : zero;
        const auto w = body ? body->getAngularVelocity() : zero;
        const auto af = body ? body->getAngularFactor() : zero;
        const auto gravity = body ? body->getGravity() : zero;
        emit_model("JMODEL_BODY %d %d %s %d %d %d %d %d %d %d "
                   "%.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g "
                   "%.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g "
                   "%.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g\n",
                   frame, i, kind, shape->getShapeType(), children, obj->getCollisionFlags(),
                   obj->getActivationState(), proxy ? int((unsigned short)proxy->m_collisionFilterGroup) : -1,
                   proxy ? int((unsigned short)proxy->m_collisionFilterMask) : -1, body != nullptr,
                   size.x(), size.y(), size.z(), plane, offset.x(), offset.y(), offset.z(),
                   rot.x(), rot.y(), rot.z(), rot.w(), p.x(), p.y(), p.z(), q.x(), q.y(), q.z(), q.w(),
                   v.x(), v.y(), v.z(), w.x(), w.y(), w.z(), af.x(), af.y(), af.z(),
                   gravity.x(), gravity.y(), gravity.z(), body ? body->getInvMass() : 0.f,
                   obj->getFriction(), obj->getRestitution(), body ? body->getLinearDamping() : 0.f,
                   body ? body->getAngularDamping() : 0.f);
    }
}

void capture_contacts(void *ptr, int frame) {
    auto &world = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    auto *dispatcher = world.getDispatcher();
    int nonempty = 0, points = 0, active = 0, awakePoints = 0, meshPoints = 0;
    for (int i = 0; i < dispatcher->getNumManifolds(); ++i) {
        const auto *m = dispatcher->getManifoldByIndexInternal(i);
        nonempty += m->getNumContacts() != 0;
        points += m->getNumContacts();
        const auto *a = static_cast<const btCollisionObject *>(m->getBody0());
        const auto *b = static_cast<const btCollisionObject *>(m->getBody1());
        if (a->getCollisionShape()->getShapeType() == TRIANGLE_MESH_SHAPE_PROXYTYPE ||
            b->getCollisionShape()->getShapeType() == TRIANGLE_MESH_SHAPE_PROXYTYPE) {
            meshPoints += m->getNumContacts();
        } else if ((!a->isStaticOrKinematicObject() && a->isActive()) ||
                   (!b->isStaticOrKinematicObject() && b->isActive())) {
            awakePoints += m->getNumContacts();
        }
    }
    for (int i = 0; i < world.getNumCollisionObjects(); ++i) {
        auto *obj = world.getCollisionObjectArray()[i];
        active += !obj->isStaticOrKinematicObject() && obj->isActive();
    }
    emit_model("JMODEL_CONTACT %d %d %d %d %d %d %d %d\n", frame, world.getNumCollisionObjects(), active,
               dispatcher->getNumManifolds(), nonempty, points, awakePoints, meshPoints);
}
} // namespace
