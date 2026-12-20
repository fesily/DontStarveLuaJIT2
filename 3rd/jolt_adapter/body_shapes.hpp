#pragma once

namespace live {
    inline btCollisionShape *World::unwrap(btRigidBody &rb, float &offset) {
        auto *s = rb.getCollisionShape();
        if (s->isCompound()) {
            auto *group = static_cast<btCompoundShape *>(s);
            if (group->getNumChildShapes() != 1) return nullptr;
            auto &x = group->getChildTransform(0);
            if (x.getRotation().w() != 1 || x.getOrigin().x() || x.getOrigin().z()) return nullptr;
            offset = x.getOrigin().y();
            s = group->getChildShape(0);
        }
        return s;
    }

    inline World::Primitive World::describe(btRigidBody &rb, btCollisionShape *s, float offset) {
        Primitive p{0, 0, 0, offset, rb.getInvMass(), rb.getFriction(), rb.getRestitution()};
        if (s && s->getShapeType() == SPHERE_SHAPE_PROXYTYPE) {
            p.shape = DJ_SPHERE;
            p.radius = static_cast<btSphereShape *>(s)->getRadius();
        } else if (s && s->getShapeType() == CAPSULE_SHAPE_PROXYTYPE &&
                   static_cast<btCapsuleShape *>(s)->getUpAxis() == 1) {
            p.shape = DJ_CAPSULE;
            p.radius = static_cast<btCapsuleShape *>(s)->getRadius();
            p.half_height = static_cast<btCapsuleShape *>(s)->getHalfHeight();
        } else
            fail("primitive");
        return p;
    }

    inline void World::create(unsigned slot, btRigidBody &rb, BodySnapshot t) {
        auto &b = push(slot, DJ_CREATE, t);
        auto *s = unwrap(rb, b.offset.y);
        if (!s) return fail("compound");
#ifdef DJ_TERRAIN_MODE
        if (s->getShapeType() == TRIANGLE_MESH_SHAPE_PROXYTYPE && rb.isStaticObject()) {
            if (rb.getInvMass() || s != rb.getCollisionShape() || (t.group != 128 && t.group != 32) ||
                t.mask != 65535) return fail("terrain profile");
            auto collect = [this](btVector3 *v) {
                if (triangles >= 262144) return false;
                for (unsigned i = 0; i < 3; ++i) vertices[3 * triangles + i] = {v[i].x(), v[i].y(), v[i].z()};
                ++triangles;
                return true;
            };
            unsigned start = triangles;
            if (!visit_terrain(*static_cast<btTriangleMeshShape *>(s), collect) || triangles == start)
                return fail("terrain vertices");
            uploads[upload_count++] = {count - 1, triangles - start, vertices + 3 * start};
            terrain[slot] = s;
            b.shape = DJ_TERRAIN;
            // The original concave boat rim has no mesh/mesh response in Bullet.
            b.mask &= ~64u;
        } else
#endif
                if (s->getShapeType() == STATIC_PLANE_PROXYTYPE) {
            auto *p = static_cast<btStaticPlaneShape *>(s);
            if (!rb.isStaticObject() || p->getPlaneNormal().y() != 1 || p->getPlaneConstant()) return fail("plane");
            b.shape = DJ_PLANE;
        } else if (s->getShapeType() == CAPSULE_SHAPE_PROXYTYPE || s->getShapeType() == SPHERE_SHAPE_PROXYTYPE) {
            auto &e = entries[slot];
            e.primitive = true;
            e.config = describe(rb, s, b.offset.y);
            b.shape = e.config.shape;
            b.radius = e.config.radius;
            b.half_height = e.config.half_height;
#ifdef DJ_BOATS
        } else if (s->getShapeType() == CYLINDER_SHAPE_PROXYTYPE) {
            auto *p = static_cast<btCylinderShape *>(s);
            b.shape = DJ_CYLINDER;
            b.radius = p->getRadius();
            b.half_height = p->getHalfExtentsWithMargin().y();
            if (t.group != 512 || t.mask != 736 || p->getUpAxis() != 1 ||
                (b.radius != 4 && b.radius != 3.75f) || b.half_height != 1.5f || b.offset.y != 1.5f ||
                !(btFabs(rb.getInvMass() - .002f) < 1e-7f)) return fail("hull");
            boats[slot].radius = b.radius;
        } else if (s->getShapeType() == TRIANGLE_MESH_SHAPE_PROXYTYPE) {
            auto *p = static_cast<btTriangleMeshShape *>(s);
            auto lo = p->getLocalAabbMin(), hi = p->getLocalAabbMax();
            // Adjacent vertices straddle each axis by pi/20. Remove symmetric margin.
            float half = (hi.y() - lo.y()) * .5f;
            float radius = (hi.x() - (half - 1.5f)) / .98768834f;
            b.radius = radius < 4.075f ? 3.95f : 4.2f;
            if (t.group != 64 || t.mask != 2528 || b.offset.y ||
                !(btFabs(rb.getInvMass() - .001f) < 1e-7f && btFabs(radius - b.radius) < .01f &&
                  btFabs(half - 1.5f) < .1f && btFabs(hi.y() + lo.y() - 3) < .01f &&
                  btFabs(hi.z() - hi.x()) < .01f && btFabs(lo.z() + hi.z()) < .01f &&
                  btFabs(lo.x() + hi.x()) < .01f)) {
                emit_model("JRIM %g %g %g %g %g %g\n", lo.x(), lo.y(), lo.z(), hi.x(), hi.y(), hi.z());
                return fail("rim");
            }
            b.shape = DJ_BOAT_RIM;
            b.half_height = b.offset.y = 1.5f;
            boats[slot].radius = b.radius - .2f;
            boats[slot].rim = true;
#endif
        } else
            return fail("shape");
        entries[slot].dynamic = rb.getInvMass() != 0;
        if (rb.getInvMass()) {
            if (!rb.getAngularFactor().isZero()) return fail("rotation");
            b.mass = 1 / rb.getInvMass();
            b.lock_rotation = 1;
        }
        b.motion.active = rb.isActive();
        b.friction = rb.getFriction();
        b.restitution = rb.getRestitution();
        b.angular_damping = rb.getAngularDamping();
    }

    inline bool World::mesh(btCollisionObject *obj) {
#ifdef DJ_TERRAIN_MODE
        return false;
#else
        return obj->isStaticObject() && obj->getCollisionShape()->getShapeType() == TRIANGLE_MESH_SHAPE_PROXYTYPE;
#endif
    }

}// namespace live
