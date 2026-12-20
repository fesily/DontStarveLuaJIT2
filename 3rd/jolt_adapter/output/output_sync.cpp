#include "output_sync.hpp"

#include <btBulletDynamicsCommon.h>

#include <cmath>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dj {
    namespace {

        bool finite(DJVec3 v) {
            return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z);
        }

        btVector3 vectorOf(DJVec3 v) {
            return btVector3(v.x, v.y, v.z);
        }

        bool unit(btScalar length2) {
            return std::abs(length2 - btScalar(1)) <= btScalar(1e-3);
        }

        bool validContact(const DJContact &c) {
            return c.a.slot != c.b.slot && finite(c.point) && finite(c.normal) && unit(vectorOf(c.normal).length2());
        }

        bool validBounds(const btRigidBody &body, const btTransform &transform) {
            btVector3 lo, hi;
            body.getCollisionShape()->getAabb(transform, lo, hi);
            // Mirror updateSingleAabb's expansion and moving-body overflow guard.
            for (int i = 0; i < 3; ++i) {
                lo[i] -= gContactBreakingThreshold;
                hi[i] += gContactBreakingThreshold;
                if (!std::isfinite(lo[i]) || !std::isfinite(hi[i]) || lo[i] > hi[i])
                    return false;
            }
            return body.isStaticObject() || (hi - lo).length2() < btScalar(1e12);
        }

        struct Pending {
            btRigidBody *body;
            btTransform transform;
        };

    }// namespace

    bool applyOutput(btDiscreteDynamicsWorld &world, const DJOutput &output, Resolve resolve, void *context) {
        if (!resolve || output.motion_count != static_cast<uint32_t>(world.getNumCollisionObjects()) ||
            (output.motion_count && !output.motions) || (output.contact_count && !output.contacts))
            return false;

        std::unordered_set<btRigidBody *> remaining;
        remaining.reserve(output.motion_count);
        for (int i = 0; i < world.getNumCollisionObjects(); ++i) {
            auto *body = btRigidBody::upcast(world.getCollisionObjectArray()[i]);
            if (!body || body->isKinematicObject() || !body->getCollisionShape() || !body->getBroadphaseHandle())
                return false;
            remaining.insert(body);
        }

        std::unordered_map<uint32_t, uint32_t> generations;
        generations.reserve(output.motion_count);
        std::vector<Pending> pending;
        pending.reserve(output.motion_count);
        for (uint32_t i = 0; i < output.motion_count; ++i) {
            const auto &m = output.motions[i];
            const auto &q = m.rotation;
            btQuaternion rotation(q.x, q.y, q.z, q.w);
            if (m.active > 1 || !finite(m.position) || !finite(m.linear) || !finite(m.angular) ||
                !unit(rotation.length2()) || !generations.emplace(m.handle.slot, m.handle.generation).second)
                return false;
            auto *body = resolve(context, m.handle);
            if (!remaining.erase(body))
                return false;
            btTransform transform(rotation.normalized(), vectorOf(m.position));
            if (!validBounds(*body, transform))
                return false;
            pending.push_back({body, transform});
        }
        const auto present = [&](DJHandle handle) {
            auto it = generations.find(handle.slot);
            return it != generations.end() && it->second == handle.generation;
        };
        for (uint32_t i = 0; i < output.contact_count; ++i) {
            const auto &c = output.contacts[i];
            if (!validContact(c) || !present(c.a) || !present(c.b))
                return false;
        }

        for (uint32_t i = 0; i < output.motion_count; ++i) {
            const auto &m = output.motions[i];
            auto &body = *pending[i].body;
            // Bullet 2.82 snapshots both velocities into interpolation state here.
            body.setLinearVelocity(vectorOf(m.linear));
            body.setAngularVelocity(vectorOf(m.angular));
            body.setCenterOfMassTransform(pending[i].transform);
            body.setActivationState(m.active ? ACTIVE_TAG : ISLAND_SLEEPING);
            if (m.active)
                body.setDeactivationTime(0);
            world.updateSingleAabb(&body);
        }
        for (const auto &p: pending) {
            if (auto *state = p.body->getMotionState())
                state->setWorldTransform(p.transform);
        }
        return true;
    }

    ContactStatus resolveContact(const DJContact &contact, Resolve resolve, void *context,
                                 btRigidBody *&a, btRigidBody *&b) {
        a = b = nullptr;
        if (!resolve || !validContact(contact))
            return ContactStatus::invalid;
        auto *first = resolve(context, contact.a);
        auto *second = resolve(context, contact.b);
        if (!first || !second)
            return ContactStatus::stale;
        if (first == second)
            return ContactStatus::invalid;
        a = first;
        b = second;
        return ContactStatus::ready;
    }

    ContactResult consumeContacts(const DJOutput &output, Resolve resolve, void *context,
                                  VisitContact visit, void *visitor_context) {
        ContactResult result;
        for (uint32_t i = 0; i < output.contact_count; ++i) {
            btRigidBody *a, *b;
            if (!output.contacts || !visit) {
                result.failed_index = i;
                break;
            }
            const auto &c = output.contacts[i];
            const auto status = resolveContact(c, resolve, context, a, b);
            if (status == ContactStatus::stale) {
                ++result.skipped;
            } else if (status == ContactStatus::invalid || !visit(visitor_context, c, a, b)) {
                result.failed_index = i;
                break;
            } else {
                ++result.delivered;
            }
        }
        return result;
    }

}// namespace dj
