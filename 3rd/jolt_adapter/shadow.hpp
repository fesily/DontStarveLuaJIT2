// Single 240-substep drop fixture. The guest never lends Bullet pointers to the host.
#include "backend_api.h"
extern "C" void *dlopen(const char *, int);
extern "C" void *dlsym(void *, const char *);

namespace {
const DJApi *shadow_api;
void *shadow_world;
DJCommand initial[9];
int uid[9];
bool attempted;

void shadow_stop(const char *reason) {
    if (shadow_world) shadow_api->destroy(shadow_world);
    shadow_world = nullptr;
    emit_model("JSHADOW_%s\n", reason);
}

DJVec3 pack_vec(const btVector3 &v) { return {v.x(), v.y(), v.z()}; }

void shadow_begin(void *ptr) {
    if (attempted) return;
    attempted = true;
    auto &world = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    int items = 0;
    for (int i = 0; i < world.getNumCollisionObjects(); ++i) {
        auto *obj = world.getCollisionObjectArray()[i];
        auto *shape = obj->getCollisionShape();
        auto t = trace_read(obj);
        bool plane = shape->getShapeType() == STATIC_PLANE_PROXYTYPE;
        if (!plane && (t.group != 1024 || t.mask != 32)) continue;
        auto *rb = btRigidBody::upcast(obj);
        int slot = plane ? 0 : ++items;
        if (!rb || !t.id || slot > 8 || uid[slot]) return shadow_stop("BAD_SELECTION");
        uid[slot] = t.id;
        auto &cmd = initial[slot];
        cmd.op = DJ_CREATE;
        auto &b = cmd.body;
        if (plane) {
            auto *s = static_cast<btStaticPlaneShape *>(shape);
            if (s->getPlaneNormal().y() != 1 || s->getPlaneConstant() != 0 || !rb->isStaticObject())
                return shadow_stop("BAD_PLANE");
            b.shape = DJ_PLANE;
        } else {
            if (!shape->isCompound() || rb->getInvMass() != 1 || !rb->getAngularFactor().isZero())
                return shadow_stop("BAD_ITEM");
            auto *group = static_cast<btCompoundShape *>(shape);
            if (group->getNumChildShapes() != 1 ||
                group->getChildShape(0)->getShapeType() != CAPSULE_SHAPE_PROXYTYPE)
                return shadow_stop("BAD_SHAPE");
            auto *s = static_cast<btCapsuleShape *>(group->getChildShape(0));
            if (s->getUpAxis() != 1 || group->getChildTransform(0).getRotation().w() != 1)
                return shadow_stop("BAD_AXIS");
            b.shape = DJ_CAPSULE;
            b.offset = pack_vec(group->getChildTransform(0).getOrigin());
            b.radius = s->getRadius();
            b.half_height = s->getHalfHeight();
            b.lock_rotation = 1;
            b.mass = 1;
        }
        auto q = obj->getWorldTransform().getRotation();
        b.motion = {{uint32_t(slot + 1), 1}, {t.x, t.y, t.z}, {q.x(), q.y(), q.z(), q.w()},
                    {t.vx, t.vy, t.vz}, pack_vec(rb->getAngularVelocity()), uint32_t(rb->isActive())};
        b.group = t.group;
        b.mask = t.mask;
        b.friction = rb->getFriction();
        b.restitution = rb->getRestitution();
        b.linear_damping = t.damping;
        b.angular_damping = rb->getAngularDamping();
    }
    if (!uid[0] || items != 8) return shadow_stop("MISSING");
    void *lib = dlopen(DJ_BACKEND_PATH, 2);
    if (!lib) return shadow_stop("LOAD_FAILED");
    auto get = reinterpret_cast<decltype(&dj_get_api)>(dlsym(lib, "dj_get_api"));
    shadow_api = get ? get(DJ_ABI_VERSION) : nullptr;
    if (!shadow_api || shadow_api->version != DJ_ABI_VERSION ||
        shadow_api->size < __builtin_offsetof(DJApi, supports_boats) ||
        !shadow_api->create || !shadow_api->step || !shadow_api->release || !shadow_api->destroy)
        return shadow_stop("BAD_ABI");
    DJConfig cfg{64, 4, pack_vec(world.getGravity())};
    shadow_world = shadow_api->create(&cfg);
    if (!shadow_world) return shadow_stop("CREATE_FAILED");
    emit_model("JSHADOW_BEGIN %d %d %u\n", 9, world.getNumCollisionObjects() - 9, cfg.threads);
}

void shadow_dt(float dt) {
    if (shadow_world && dt != 1.f / 60) shadow_stop("BAD_DT");
}

bool shadow_valid(DJHandle h) { return h.generation == 1 && h.slot >= 1 && h.slot <= 9; }

void shadow_end(unsigned before, unsigned after) {
    while (shadow_world && before < after) {
        DJOutput out{};
        int rc = shadow_api->step(shadow_world, initial, before ? 0 : 9, 1.f / 60, 1, &out);
        if (rc != DJ_OK) return shadow_stop("STEP_FAILED");
        ++before;
        for (unsigned i = 0; i < out.motion_count; ++i) {
            auto &m = out.motions[i];
            if (!shadow_valid(m.handle)) return shadow_stop("BAD_HANDLE");
            if (m.handle.slot == 1) continue;
            emit_model("JSHADOW_OBS %u %d %.9g %.9g %.9g\n", before, uid[m.handle.slot - 1],
                       m.position.x, m.position.y, m.position.z);
        }
        for (unsigned i = 0; i < out.contact_count; ++i) {
            auto &c = out.contacts[i];
            if (!shadow_valid(c.a) || !shadow_valid(c.b) || (c.a.slot == 1) == (c.b.slot == 1))
                return shadow_stop("BAD_CONTACT");
            emit_model("JSHADOW_HIT %u %d\n", before, uid[(c.a.slot == 1 ? c.b : c.a).slot - 1]);
        }
        shadow_api->release(shadow_world);
        if (before == 240) shadow_stop("DONE");
    }
}
} // namespace
