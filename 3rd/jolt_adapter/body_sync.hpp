#pragma once

namespace live {
    inline DJBody &World::push(unsigned slot, unsigned op, BodySnapshot t) {
        if (count >= sizeof(commands) / sizeof(commands[0])) __builtin_trap();
        auto &cmd = commands[count++];
        cmd = {};
        cmd.op = op;
#ifdef DJ_EXPERIMENTS
        ++ops[op];
#endif
        auto &b = cmd.body;
        b.motion.handle = {slot, entries[slot].generation};
        b.motion.position = {t.x, t.y, t.z};
        b.motion.rotation.w = 1;
        b.motion.linear = {t.vx, t.vy, t.vz};
        b.linear_damping = t.damping;
        b.group = t.group;
        b.mask = t.mask;
        return b;
    }

    inline void World::update(unsigned slot, btRigidBody &rb, BodySnapshot t) {
        auto &e = entries[slot];
        if (e.primitive) {
            float offset = 0;
            auto *shape = unwrap(rb, offset);
            auto config = describe(rb, shape, offset);
            if (failed) return;
            if (e.config.differs(config)) {
                // Replace only the host body. Earlier substeps still refer to
                // the same game object, so its handle and generation stay valid.
                push(slot, DJ_DESTROY, {});
                create(slot, rb, t);
                return;
            }
        }
        auto &old = e.previous;
        if (t.x != old.x || t.y != old.y || t.z != old.z) push(slot, DJ_TELEPORT, t);
        unsigned axes = (t.vx != old.vx) | ((t.vy != old.vy) << 1) | ((t.vz != old.vz) << 2);
        // SetVelocity also activates the host body, even at zero velocity.
        if (!axes && e.dynamic && !e.active && rb.isActive()) axes = 7;
        if (axes) {
            push(slot, DJ_VELOCITY, t);
            commands[count - 1].velocity_axes = axes;
        }
        if (t.damping != old.damping || rb.getAngularDamping() != e.angular_damping)
            push(slot, DJ_DAMPING, t).angular_damping = rb.getAngularDamping();
        if (t.group != old.group || t.mask != old.mask) push(slot, DJ_FILTER, t);
    }

    inline void World::prepare(void *ptr) {
        if (failed) return;
        if (!host) start();
        if (failed) return;
#ifdef DJ_EXPERIMENTS
        auto begin = now_ns(kClockMonotonic);
        for (auto &n: ops) n = 0;
#endif
        auto &w = *static_cast<btDiscreteDynamicsWorld *>(ptr);
        if (w.getGravity() != btVector3(0, -40, 0)) return fail("gravity");
        if (!++epoch) return fail("epoch overflow");
        count = meshes = alive = 0;
#ifdef DJ_TERRAIN_MODE
        upload_count = triangles = 0;
#endif
        for (int i = 0; i < w.getNumCollisionObjects(); ++i) {
            auto *obj = w.getCollisionObjectArray()[i];
            if (mesh(obj)) {
                ++meshes;
                continue;
            }
            auto *rb = btRigidBody::upcast(obj);
            auto t = read_body(obj);
            if (!t.id || !rb) return fail("identity");
            int allowed = btCollisionObject::CF_STATIC_OBJECT;
#if defined(DJ_EVENTS) || defined(DJ_BOATS)
            allowed |= btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK;
#endif
            if ((rb->getCollisionFlags() & ~allowed) || rb->getWorldTransform().getRotation().w() != 1 ||
                !rb->getAngularVelocity().isZero()) {
                emit_model("JLIVE_BODY %d %d %d %.9g %.9g\n", t.id, rb->getCollisionFlags(),
                           rb->getCollisionShape()->getShapeType(), rb->getWorldTransform().getRotation().w(),
                           rb->getAngularVelocity().length2());
                return fail("body");
            }
            unsigned &slot = lookup(t.id);
            if (!slot || entries[slot].identity != obj) {
                allocate_slot(slot, obj, t);
                if (failed) return;
                create(slot, *rb, t);
                if (failed) return;
            } else {
                auto &e = entries[slot];
                if (e.seen == epoch) return fail("duplicate");
                update(slot, *rb, t);
                if (failed) return;
            }
#ifdef DJ_TERRAIN_MODE
            if (terrain[slot]) {
                if (terrain[slot] != obj->getCollisionShape() || t.mask != 65535 ||
                    t.group != entries[slot].previous.group) return fail("terrain changed");
                ++meshes;
            }
#endif
            entries[slot].seen = epoch;
#if defined(DJ_SPARSE) || defined(DJ_ABLATION) || defined(DJ_CONTACT_AUDIT)
#ifdef DJ_ABLATION
            if (mode == 'D' || mode == 'E')
#endif
                listeners[slot] = (rb->getCollisionFlags() & btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK)
                                          ? entries[slot].generation
                                          : 0;
#endif
            entries[slot].array_index = i;
            ++alive;
        }
#ifdef DJ_BOATS
        sync_boats(w);
        if (failed) return;
#endif
        retire_missing();
#ifdef DJ_EXPERIMENTS
        scan_ns = now_ns(kClockMonotonic) - begin;
#endif
    }

    inline void World::save_baseline(void *ptr) {
        if (failed) return;
#ifdef DJ_EXPERIMENTS
        auto begin = now_ns(kClockMonotonic);
#endif
        auto &w = *static_cast<btDiscreteDynamicsWorld *>(ptr);
        unsigned committed = 0;
        for (int i = 0; i < w.getNumCollisionObjects(); ++i) {
            auto *obj = w.getCollisionObjectArray()[i];
            if (mesh(obj)) continue;
            auto t = read_body(obj);
            auto &e = entries[lookup(t.id)];
            if (!t.id || e.identity != obj || e.seen != epoch) return fail("membership");
            e.previous = t;
            e.active = obj->isActive();
            e.angular_damping = btRigidBody::upcast(obj)->getAngularDamping();
            ++committed;
        }
        if (committed != alive) return fail("coverage");
        rebuild_index();
#ifdef DJ_EXPERIMENTS
        scan_ns += now_ns(kClockMonotonic) - begin;
#endif
    }

}// namespace live
