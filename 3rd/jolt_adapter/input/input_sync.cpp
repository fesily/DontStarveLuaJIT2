#include "input_sync.hpp"
#include "btBulletDynamicsCommon.h"
#include <algorithm>
#include <cmath>

namespace dj {
    namespace {
        static_assert(sizeof(btScalar) == sizeof(float), "DJ ABI requires single-precision Bullet");
        const btVector3 unit(1, 1, 1);
        const btVector3 zero(0, 0, 0);

        DJVec3 vec(const btVector3 &v) { return {v.x(), v.y(), v.z()}; }

        bool finite(DJVec3 v) { return std::isfinite(v.x) && std::isfinite(v.y) && std::isfinite(v.z); }

        uint32_t axes(DJVec3 a, DJVec3 b) {
            return (a.x != b.x ? 1u : 0u) | (a.y != b.y ? 2u : 0u) | (a.z != b.z ? 4u : 0u);
        }

        bool shapeOf(const btCollisionShape *shape, DJBody &out) {
            if (!shape) return false;
            if (shape->isCompound()) {
                const auto &compound = static_cast<const btCompoundShape &>(*shape);
                if (compound.getLocalScaling() != unit || compound.getNumChildShapes() != 1) return false;
                const auto &local = compound.getChildTransform(0);
                out.offset = vec(local.getOrigin());
                if (!(local.getBasis() == btMatrix3x3::getIdentity()) || !finite(out.offset) || out.offset.x != 0 ||
                    out.offset.z != 0)
                    return false;
                shape = compound.getChildShape(0);
                if (!shape) return false;
            }
            // btStaticPlaneShape in 2.82 initializes its unused scaling to zero.
            if (shape->getLocalScaling() != unit &&
                !(shape->getShapeType() == STATIC_PLANE_PROXYTYPE && shape->getLocalScaling() == zero))
                return false;
            switch (shape->getShapeType()) {
                case STATIC_PLANE_PROXYTYPE: {
                    const auto &plane = static_cast<const btStaticPlaneShape &>(*shape);
                    out.shape = DJ_PLANE;
                    return out.mass == 0 && plane.getPlaneNormal() == btVector3(0, 1, 0) && plane.getPlaneConstant() == 0 &&
                           out.offset.y == 0;
                }
                case CAPSULE_SHAPE_PROXYTYPE: {
                    const auto &capsule = static_cast<const btCapsuleShape &>(*shape);
                    out.shape = DJ_CAPSULE;
                    out.radius = capsule.getRadius();
                    out.half_height = capsule.getHalfHeight();
                    return capsule.getUpAxis() == 1 && std::isfinite(out.radius) && out.radius > 0 &&
                           std::isfinite(out.half_height) && out.half_height > 0;
                }
                case SPHERE_SHAPE_PROXYTYPE:
                    out.shape = DJ_SPHERE;
                    out.radius = static_cast<const btSphereShape &>(*shape).getRadius();
                    return std::isfinite(out.radius) && out.radius > 0;
                default:
                    return false;
            }
        }

        bool readBody(const btRigidBody &body, const btVector3 &gravity, DJBody &out) {
            const auto *proxy = body.getBroadphaseProxy();
            const float inv = body.getInvMass();
            if (!proxy || !std::isfinite(inv) || inv < 0 || body.isStaticObject() != (inv == 0) ||
                (body.getCollisionFlags() & ~btCollisionObject::CF_STATIC_OBJECT) || body.getFlags() ||
                body.getActivationState() == DISABLE_SIMULATION || body.getCcdMotionThreshold() != 0 ||
                body.hasAnisotropicFriction() || body.getRollingFriction() != 0 || body.getLinearFactor() != unit ||
                body.getTotalForce() != zero || body.getTotalTorque() != zero || (inv && body.getGravity() != gravity))
                return false;

            out.mass = inv ? 1.f / inv : 0;
            if (!std::isfinite(out.mass) || !shapeOf(body.getCollisionShape(), out)) return false;
            out.lock_rotation = body.getAngularFactor() == zero;
            if (!out.lock_rotation && (body.getAngularFactor() != unit || (inv && out.offset.y != 0))) return false;
            if ((!inv && body.getLinearVelocity() != zero) || ((!inv || out.lock_rotation) && body.getAngularVelocity() != zero))
                return false;

            out.group = static_cast<uint16_t>(proxy->m_collisionFilterGroup);
            out.mask = static_cast<uint16_t>(proxy->m_collisionFilterMask);
            out.friction = body.getFriction();
            out.restitution = body.getRestitution();
            out.linear_damping = body.getLinearDamping();
            out.angular_damping = body.getAngularDamping();
            const auto &transform = body.getWorldTransform();
            const auto q = transform.getRotation();
            auto &motion = out.motion;
            motion.position = vec(transform.getOrigin());
            motion.rotation = {q.x(), q.y(), q.z(), q.w()};
            motion.linear = vec(body.getLinearVelocity());
            motion.angular = vec(body.getAngularVelocity());
            motion.active = inv && body.isActive();
            return finite(motion.position) && finite(motion.linear) && finite(motion.angular) &&
                   std::abs(q.length2() - 1.f) < 1e-5f && std::isfinite(out.friction) && out.friction >= 0 &&
                   out.restitution >= 0 && out.restitution <= 1 && std::isfinite(out.linear_damping) &&
                   std::isfinite(out.angular_damping);
        }

        bool sameDefinition(const DJBody &a, const DJBody &b) {
            return a.shape == b.shape && a.radius == b.radius && a.half_height == b.half_height && !axes(a.offset, b.offset) &&
                   a.mass == b.mass && a.lock_rotation == b.lock_rotation && a.friction == b.friction &&
                   a.restitution == b.restitution;
        }

        bool dampingChanged(const DJBody &a, const DJBody &b) {
            return a.linear_damping != b.linear_damping || a.angular_damping != b.angular_damping;
        }

        bool filterChanged(const DJBody &a, const DJBody &b) { return a.group != b.group || a.mask != b.mask; }

        bool moved(const DJMotion &a, const DJMotion &b) {
            const auto &p = a.rotation;
            const auto &q = b.rotation;
            return axes(a.position, b.position) || p.x != q.x || p.y != q.y || p.z != q.z || p.w != q.w;
        }

        void delta(const DJBody &old, const DJBody &now, std::vector<DJCommand> &commands) {
            if (moved(old.motion, now.motion)) commands.push_back({DJ_TELEPORT, 0, now});
            const auto changed = axes(old.motion.linear, now.motion.linear);
            if (changed || axes(old.motion.angular, now.motion.angular)) commands.push_back({DJ_VELOCITY, changed, now});
            if (dampingChanged(old, now)) commands.push_back({DJ_DAMPING, 0, now});
            if (filterChanged(old, now)) commands.push_back({DJ_FILTER, 0, now});
        }
    }// namespace

    InputSync::InputSync(uint32_t capacity) : slots_(capacity), seen_(capacity) {
        for (uint32_t i = capacity; i; --i) free_.push_back(i - 1);
    }

    bool InputSync::scan(btDiscreteDynamicsWorld &world, bool committing) {
        const auto gravity = world.getGravity();
        const auto count = world.getNumCollisionObjects();
        if ((world_ && world_ != &world) || !finite(vec(gravity)) || (world_ && axes(gravity_, vec(gravity))) ||
            world.getNumConstraints() || size_t(count) > slots_.size() || (committing && size_t(count) != index_.size()))
            return false;

        std::fill(seen_.begin(), seen_.end(), 0);
        additions_.clear();
        scanned_.clear();
        for (int i = 0; i < count; ++i) {
            auto *object = world.getCollisionObjectArray()[i];
            if (!object) return false;
            auto *body = btRigidBody::upcast(object);
            auto &entry = scanned_.emplace_back();
            auto &now = entry.state;
            if (!body || !readBody(*body, gravity, now)) return false;
            entry.body = body;
            entry.worldIndex = i;
            entry.uid = body->getBroadphaseProxy()->getUid();
            auto it = index_.find(body);
            if (it == index_.end() || slots_[it->second].uid != entry.uid) {
                if (committing || !additions_.insert(body).second) return false;
                continue;
            }
            const auto slot = it->second;
            if (seen_[slot]) return false;
            seen_[slot] = 1;
            const auto &old = slots_[slot].state;
            now.motion.handle = old.motion.handle;
            if (!sameDefinition(old, now) || (!now.mass && dampingChanged(old, now))) return false;
            if (committing) {
                if (filterChanged(old, now) || dampingChanged(old, now)) return false;
            } else if (now.mass) {
                // Teleport and velocity both activate; there is no standalone sleep/wake.
                const bool activates = moved(old.motion, now.motion) || axes(old.motion.linear, now.motion.linear) ||
                                       axes(old.motion.angular, now.motion.angular);
                if (now.motion.active != (old.motion.active || activates)) return false;
            }
        }
        return true;
    }

    bool InputSync::prepare(btDiscreteDynamicsWorld &world, std::vector<DJCommand> &commands) {
        commands.clear();
        valid_ = false;
        if (pending_ || !scan(world, false)) return false;
        // Release all missing registrations first, even when already at capacity.
        for (uint32_t i = 0; i < slots_.size(); ++i) {
            auto &old = slots_[i];
            if (!old.body || seen_[i]) continue;
            commands.push_back({DJ_DESTROY, 0, old.state});
            index_.erase(old.body);
            old.body = nullptr;
            free_.push_back(i);
        }
        for (auto &entry: scanned_) {
            auto &handle = entry.state.motion.handle;
            if (!handle.generation) {
                const auto slot = free_.back();
                free_.pop_back();
                handle = {slot, slots_[slot].state.motion.handle.generation + 1};
                if (!handle.generation) ++handle.generation;
                index_.emplace(entry.body, slot);
                commands.push_back({DJ_CREATE, 7, entry.state});
            } else {
                delta(slots_[handle.slot].state, entry.state, commands);
            }
            slots_[handle.slot] = entry;
        }
        world_ = &world;
        gravity_ = vec(world.getGravity());
        pending_ = valid_ = true;
        return true;
    }

    bool InputSync::commit(btDiscreteDynamicsWorld &world) {
        valid_ = false;
        if (!pending_ || !scan(world, true)) return false;
        for (const auto &entry: scanned_) slots_[entry.state.motion.handle.slot] = entry;
        pending_ = false;
        valid_ = true;
        return true;
    }

    btRigidBody *InputSync::resolve(DJHandle handle) const {
        if (!valid_ || handle.slot >= slots_.size()) return nullptr;
        const auto &entry = slots_[handle.slot];
        if (!entry.body || entry.state.motion.handle.generation != handle.generation) return nullptr;
        // Removal swaps the last object into the hole. Never dereference a cached
        // pointer before finding it in the live array, even during contact dispatch.
        const auto &objects = world_->getCollisionObjectArray();
        int i = entry.worldIndex;
        if (i >= objects.size() || objects[i] != entry.body) {
            i = objects.findLinearSearch(entry.body);
            if (i == objects.size()) return nullptr;
        }
        auto *body = btRigidBody::upcast(objects[i]);
        auto *proxy = body ? body->getBroadphaseProxy() : nullptr;
        return proxy && proxy->getUid() == entry.uid ? body : nullptr;
    }
}// namespace dj
