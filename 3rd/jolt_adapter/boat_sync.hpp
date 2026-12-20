#pragma once

namespace live {
    inline void World::sync_boats(btDiscreteDynamicsWorld &w) {
        int n = w.btDiscreteDynamicsWorld::getNumConstraints();
        if (n < 0 || n > 1024) return fail("joint count");
        joints = unsigned(n);
        for (unsigned i = 1; i <= last; ++i) boats[i].next = 0;
        auto slot_of = [this](btRigidBody &r) -> unsigned {
            auto *p = r.getBroadphaseHandle();
            if (!p) return 0;
            unsigned slot = lookup(p->m_uniqueId);
            return entries[slot].seen == epoch && entries[slot].identity == &r ? slot : 0;
        };
        for (int i = 0; i < n; ++i) {
            auto *c = w.btDiscreteDynamicsWorld::getConstraint(i);
            if (!c || !c->isEnabled() || c->getConstraintType() != FIXED_CONSTRAINT_TYPE)
                return fail("joint type");
            unsigned a = slot_of(c->getRigidBodyA()), b = slot_of(c->getRigidBodyB());
            if (!a || !b || !boats[a].rim || boats[b].rim || boats[a].next || boats[b].next ||
                btFabs(boats[a].radius - boats[b].radius) > .001f) return fail("joint pair");
            boats[a].next = b;
            boats[b].next = a;
        }
        // Disconnect every old pair before any rebind or body destruction.
        const unsigned order[] = {DJ_UNBIND_FIXED, DJ_BIND_FIXED};
        for (unsigned op: order) {
            for (unsigned i = 1; i <= last; ++i) {
                auto &v = boats[i];
                if (!v.rim || v.partner == v.next) continue;
                unsigned target = op == DJ_UNBIND_FIXED ? v.partner : v.next;
                if (target) {
                    auto &b = push(i, op, {});
                    b.group = target;
                    b.mask = entries[target].generation;
                }
                if (op == DJ_BIND_FIXED) v.partner = v.next;
            }
        }
    }

    inline void World::observe_boats(const DJOutput &out) {
        unsigned hulls = 0, rims = 0, hits = 0;
        float gap = 0;
        for (unsigned i = 0; i < out.motion_count; ++i) {
            const auto &m = out.motions[i];
            if (m.handle.slot > last) return fail("boat slot");
            auto &v = boats[m.handle.slot];
            v.position = m.position;
            if (v.radius) v.rim ? ++rims : ++hulls;
        }
        for (unsigned i = 1; i <= last; ++i) {
            auto &v = boats[i];
            if (!v.partner) continue;
            auto p = v.position, q = boats[v.partner].position;
            float d = btVector3(p.x - q.x, p.y - q.y, p.z - q.z).length();
            if (!(d < .1f)) {
                emit_model("JDRIFT %u %u %g %g %g %g %g %g\n", i, v.partner, p.x, p.y, p.z, q.x, q.y, q.z);
                return fail("joint drift");
            }
            if (d > gap) gap = d;
        }
#if defined(DJ_EXPERIMENTS) && !defined(DJ_BENCH)
        for (unsigned i = 0; i < out.contact_count; ++i) {
            auto &c = out.contacts[i];
            if (c.a.slot > last || c.b.slot > last) return fail("boat contact");
            hits += (boats[c.a.slot].rim && entries[c.b.slot].previous.group == 256) ||
                    (boats[c.b.slot].rim && entries[c.a.slot].previous.group == 256);
        }
        emit_model("JFLEET %u %u %u %u %u %u %g %u\n", epoch, hulls, rims, joints,
                   ops[DJ_BIND_FIXED], ops[DJ_UNBIND_FIXED], gap, hits);
#ifdef DJ_TERRAIN_MODE
        unsigned left = 0, right = 0;
        for (unsigned i = 0; i < out.contact_count; ++i) {
            const auto &c = out.contacts[i];
            unsigned a = c.a.slot, b = c.b.slot;
            if (!terrain[a] && !terrain[b]) continue;
            auto &other = entries[terrain[a] ? b : a].previous;
            if (other.group == 64) return fail("rim terrain");
            if (other.group == 512 && epoch <= 8)
                emit_model("JHULL %u %u %g %g %g %g %g %g\n", epoch, terrain[a] ? b : a,
                           c.point.x, c.point.y, c.point.z, c.normal.x, c.normal.y, c.normal.z);
            if (other.group != 256 || btFabs(c.point.x - 29) > .1f || btFabs(c.point.z) > 7) continue;
            float nx = terrain[a] ? -c.normal.x : c.normal.x;
            if (nx < -.9f && btFabs(c.point.z) < .2f) ++left;
            else if (nx > .9f && btFabs(c.point.z - 3) < .2f)
                ++right;
            else
                return fail("shore normal/filter");
        }
        emit_model("JTERRAIN %u %u %u %u %u %u\n", epoch, meshes, upload_count, triangles, left, right);
#endif
#endif
    }

}// namespace live
