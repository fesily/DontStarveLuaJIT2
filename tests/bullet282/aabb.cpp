#include "btBulletCollisionCommon.h"
#include "BulletDynamics/Dynamics/btRigidBody.h"
#include "BulletCollision/CollisionShapes/btCapsuleShape.h"
#include "BulletCollision/CollisionShapes/btCompoundShape.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <random>
#include <string>
#include <vector>

extern void bt282EnableParallelAabb(bool enabled);
extern int bt282ParallelAabbBatches();
#ifdef BULLET282_DBVT_BULK
extern void bt282EnableDbvtBulk(bool);
extern int bt282BulkWakes();
#endif

namespace {
    void require(bool condition, const char *message) {
        if (!condition) {
            std::fprintf(stderr, "aabb: %s\n", message);
            std::abort();
        }
    }

    bool sameBits(btScalar a, btScalar b) {
        return std::memcmp(&a, &b, sizeof(btScalar)) == 0;
    }

    void requireVectorBits(const btVector3 &a, const btVector3 &b, const char *message) {
        for (int i = 0; i != 3; ++i)
            require(sameBits(a[i], b[i]), message);
    }

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btCollisionWorld world{&dispatcher, &broadphase, &configuration};
        std::vector<std::unique_ptr<btCollisionShape>> shapes;
        std::vector<std::unique_ptr<btCollisionObject>> objects;

        ~Scene() {
            for (auto object = objects.rbegin(); object != objects.rend(); ++object)
                world.removeCollisionObject(object->get());
        }

        btCollisionShape *shapeFor(int kind) {
            if (kind == 0)
                shapes.emplace_back(new btSphereShape(btScalar(0.35)));
            else if (kind == 1)
                shapes.emplace_back(new btBoxShape(btVector3(0.3, 0.4, 0.25)));
            else if (kind == 2)
                shapes.emplace_back(new btCapsuleShape(btScalar(0.2), btScalar(0.45)));
            else {
                std::unique_ptr<btCompoundShape> compound(new btCompoundShape());
                std::unique_ptr<btCollisionShape> child(new btSphereShape(btScalar(0.25)));
                btCollisionShape *childPtr = child.get();
                shapes.emplace_back(std::move(child));
                btTransform childTransform;
                childTransform.setIdentity();
                childTransform.setOrigin(btVector3(btScalar(0.1), btScalar(0), btScalar(0)));
                compound->addChildShape(childTransform, childPtr);
                shapes.emplace_back(std::move(compound));
            }
            return shapes.back().get();
        }

        btCollisionObject *add(int id, int kind, const btVector3 &position, bool ccd = false) {
            btCollisionObject *object;
            if (ccd) {
                btRigidBody::btRigidBodyConstructionInfo info(btScalar(1), nullptr,
                                                              shapeFor(kind), btVector3(0, 0, 0));
                std::unique_ptr<btRigidBody> body(new btRigidBody(info));
                body->setCcdMotionThreshold(btScalar(0.01));
                body->setCcdSweptSphereRadius(btScalar(0.2));
                object = body.get();
                objects.emplace_back(std::move(body));
            } else {
                std::unique_ptr<btCollisionObject> item(new btCollisionObject());
                item->setCollisionShape(shapeFor(kind));
                object = item.get();
                objects.emplace_back(std::move(item));
            }
            object->setUserIndex(id);
            object->setCollisionFlags(0);
            object->setActivationState(ACTIVE_TAG);
            object->setWorldTransform(btTransform(btQuaternion::getIdentity(), position));
            world.addCollisionObject(object);
            return object;
        }
    };

    void compare(Scene &parallel, Scene &serial) {
        require(parallel.objects.size() == serial.objects.size(), "object count differs");
        const auto &leftObjects = parallel.world.getCollisionObjectArray();
        const auto &rightObjects = serial.world.getCollisionObjectArray();
        require(leftObjects.size() == rightObjects.size(), "world array count differs");
        for (int i = 0; i < leftObjects.size(); ++i) {
            btCollisionObject *a = leftObjects[i];
            btCollisionObject *b = rightObjects[i];
            require(a->getUserIndex() == b->getUserIndex(), "collision object array order differs");
            require(a->getActivationState() == b->getActivationState(), "activation state differs");
            btVector3 amin, amax, bmin, bmax;
            a->getCollisionShape()->getAabb(a->getWorldTransform(), amin, amax);
            b->getCollisionShape()->getAabb(b->getWorldTransform(), bmin, bmax);
            requireVectorBits(amin, bmin, "shape AABB minimum differs");
            requireVectorBits(amax, bmax, "shape AABB maximum differs");
            auto *ap = static_cast<btDbvtProxy *>(a->getBroadphaseHandle());
            auto *bp = static_cast<btDbvtProxy *>(b->getBroadphaseHandle());
            require(ap != nullptr && bp != nullptr, "unexpected absent proxy");
            require(ap->stage == bp->stage, "proxy stage differs");
            btVector3 al, ah, bl, bh;
            parallel.broadphase.getAabb(ap, al, ah);
            serial.broadphase.getAabb(bp, bl, bh);
            requireVectorBits(al, bl, "proxy AABB minimum differs");
            requireVectorBits(ah, bh, "proxy AABB maximum differs");
        }
        const btBroadphasePairArray &a = parallel.broadphase.getOverlappingPairCache()->getOverlappingPairArray();
        const btBroadphasePairArray &b = serial.broadphase.getOverlappingPairCache()->getOverlappingPairArray();
        require(a.size() == b.size(), "overlap pair count differs");
        for (int i = 0; i < a.size(); ++i) {
            require(a[i].m_pProxy0->m_clientObject && b[i].m_pProxy0->m_clientObject &&
                            a[i].m_pProxy1->m_clientObject && b[i].m_pProxy1->m_clientObject,
                    "pair has missing client object");
            const auto *a0 = static_cast<const btCollisionObject *>(a[i].m_pProxy0->m_clientObject);
            const auto *a1 = static_cast<const btCollisionObject *>(a[i].m_pProxy1->m_clientObject);
            const auto *b0 = static_cast<const btCollisionObject *>(b[i].m_pProxy0->m_clientObject);
            const auto *b1 = static_cast<const btCollisionObject *>(b[i].m_pProxy1->m_clientObject);
            require(a0->getUserIndex() == b0->getUserIndex() && a1->getUserIndex() == b1->getUserIndex(),
                    "overlap pair array order differs");
        }
    }

    int updatePair(Scene &parallel, Scene &serial, bool expectWork) {
        bt282EnableParallelAabb(true);
        parallel.world.updateAabbs();
        const int batches = bt282ParallelAabbBatches();
        bt282EnableParallelAabb(false);
        serial.world.updateAabbs();
        parallel.world.computeOverlappingPairs();
        serial.world.computeOverlappingPairs();
        require(bt282ParallelAabbBatches() == 0, "disabled parallel AABB counter was not reset");
        require(expectWork ? batches > 0 : batches == 0,
                expectWork ? "large scene did not submit AABB batches" : "small scene submitted AABB batches");
        compare(parallel, serial);
        return batches;
    }

    class MovingFilter final : public btOverlapFilterCallback {
        btCollisionObject *target_;
        mutable bool changed_ = false;

    public:
        explicit MovingFilter(btCollisionObject *target) : target_(target) {}

        bool needBroadphaseCollision(btBroadphaseProxy *a, btBroadphaseProxy *b) const override {
            if (!changed_) {
                btTransform transform = target_->getWorldTransform();
                transform.setOrigin(btVector3(btScalar(19), btScalar(7), btScalar(-3)));
                target_->setWorldTransform(transform);
                changed_ = true;
            }
            return (a->m_collisionFilterGroup & b->m_collisionFilterMask) != 0 &&
                   (b->m_collisionFilterGroup & a->m_collisionFilterMask) != 0;
        }

        bool changed() const { return changed_; }
    };

    void runCallbackMutation() {
        Scene scene;
        scene.add(0, 0, btVector3(0, 0, 0));
        btCollisionObject *target = scene.add(1, 0, btVector3(8, 0, 0));
        for (int i = 2; i < 8192; ++i)
            scene.add(i, 0, btVector3(i % 128 * 3, i / 128 * 3, 32));
        MovingFilter filter(target);
        scene.broadphase.getOverlappingPairCache()->setOverlapFilterCallback(&filter);
        btTransform sourceTransform = scene.objects[0]->getWorldTransform();
        sourceTransform.setOrigin(btVector3(8, 0, 0));
        scene.objects[0]->setWorldTransform(sourceTransform);
        bt282EnableParallelAabb(true);
        scene.world.updateAabbs();
        require(bt282ParallelAabbBatches() == 0, "filter must prevent speculative bounds");
        scene.broadphase.getOverlappingPairCache()->setOverlapFilterCallback(nullptr);
        require(filter.changed(), "serial overlap filter did not modify later object");
        requireVectorBits(target->getWorldTransform().getOrigin(), btVector3(19, 7, -3),
                          "overlap filter coordinate mutation was lost");
        btVector3 lo, hi;
        scene.broadphase.getAabb(target->getBroadphaseHandle(), lo, hi);
        btVector3 expectedLo, expectedHi;
        target->getCollisionShape()->getAabb(target->getWorldTransform(), expectedLo, expectedHi);
        const btVector3 margin(gContactBreakingThreshold, gContactBreakingThreshold, gContactBreakingThreshold);
        expectedLo -= margin;
        expectedHi += margin;
        requireVectorBits(lo, expectedLo, "callback-modified target proxy minimum differs");
        requireVectorBits(hi, expectedHi, "callback-modified target proxy maximum differs");
        bt282EnableParallelAabb(false);
    }

    void populate(Scene &a, Scene &b, int count) {
        for (int i = 0; i < count; ++i) {
            const int kind = i % 4;
            const btVector3 p(btScalar((i % 128) * 2.0), btScalar((i / 128) * 2.0),
                              btScalar((i % 7) * 0.125));
            const bool ccd = i == 4;
            auto *x = a.add(i, kind, p, ccd);
            auto *y = b.add(i, kind, p, ccd);
            if (i == 5) {
                x->forceActivationState(ISLAND_SLEEPING);
                y->forceActivationState(ISLAND_SLEEPING);
            }
        }
        a.broadphase.optimize();
        b.broadphase.optimize();
    }

    void setPosition(Scene &scene, int index, const btVector3 &position) {
        btCollisionObject *object = scene.objects[index].get();
        btTransform transform = object->getWorldTransform();
        transform.setOrigin(position);
        object->setWorldTransform(transform);
    }

    void makeOversized(Scene &scene, int index) {
        scene.shapes.emplace_back(new btBoxShape(btVector3(btScalar(1e6), btScalar(1e6), btScalar(1e6))));
        scene.objects[index]->setCollisionShape(scene.shapes.back().get());
    }

    void runOversized() {
        Scene a, b;
        populate(a, b, 8192);
        makeOversized(a, 0);
        makeOversized(b, 0);
        updatePair(a, b, false);
        require(a.objects[0]->getActivationState() == DISABLE_SIMULATION &&
                        b.objects[0]->getActivationState() == DISABLE_SIMULATION,
                "oversized AABB did not disable simulation");
    }

    void runFrames(Scene &a, Scene &b, int frames) {
        std::mt19937 random(28210);
        std::uniform_real_distribution<btScalar> jitter(btScalar(-0.015), btScalar(0.015));
        for (int frame = 0; frame < frames; ++frame) {
            for (int i = 0; i < static_cast<int>(a.objects.size()); ++i) {
                if (i == 5 || a.objects[i]->getActivationState() == DISABLE_SIMULATION)
                    continue;
                btVector3 p = a.objects[i]->getWorldTransform().getOrigin();
                if (i == 4)
                    p.setX(p.x() + btScalar(1.5));// CCD-configured rigid body motion.
                else if (frame % 11 == 0 && i == 6)
                    p = btVector3(btScalar(-35), btScalar(23), btScalar(9));// teleport.
                else {
                    p.setX(p.x() + jitter(random));
                    p.setY(p.y() + jitter(random));
                }
                setPosition(a, i, p);
                setPosition(b, i, p);
            }
            a.world.setForceUpdateAllAabbs((frame & 1) == 0);
            b.world.setForceUpdateAllAabbs((frame & 1) == 0);
            const int batches = updatePair(a, b, a.objects.size() >= 8192);
            if (a.objects.size() >= 8192)
                require(batches > 0, "8192 or more objects did not submit batches");
        }
    }

    void runDefault() {
        Scene a, b;
        populate(a, b, 8192);
#ifdef BULLET282_DBVT_BULK
        for (int step = 0; step < 2; ++step) {
            a.world.computeOverlappingPairs();
            b.world.computeOverlappingPairs();
        }
        bt282EnableDbvtBulk(true);
        updatePair(a, b, true);
        require(bt282BulkWakes() == 1, "updateAabbs did not batch the fixed tree");
#endif
        runFrames(a, b, 8);
        Scene smallA, smallB;
        populate(smallA, smallB, 100);
        updatePair(smallA, smallB, false);
        runOversized();
        runCallbackMutation();
    }

    void runStress() {
        Scene a, b;
        populate(a, b, 32768);
        runFrames(a, b, 64);
        runOversized();
        runCallbackMutation();
    }

    void runBench() {
        constexpr int sizes[] = {1024, 4096, 8192, 32768};
        constexpr int iterations = 12;
        for (int count: sizes) {
            Scene a, b;
            populate(a, b, count);
            for (int i = 0; i < count; ++i) {
                const btVector3 p = a.objects[i]->getWorldTransform().getOrigin();
                const btVector3 moved(p.x() + btScalar(0.001), p.y() - btScalar(0.001), p.z());
                setPosition(a, i, moved);
                setPosition(b, i, moved);
            }
            bt282EnableParallelAabb(true);
            a.world.updateAabbs();
            const int warmParallel = bt282ParallelAabbBatches();
            bt282EnableParallelAabb(false);
            b.world.updateAabbs();
            require(bt282ParallelAabbBatches() == 0, "serial benchmark warmup submitted batches");
            if (count >= 8192)
                require(warmParallel > 0, "benchmark warmup missed parallel threshold");
            double elapsed[2] = {0, 0};
            for (int iteration = 0; iteration < iterations * 2; ++iteration) {
                Scene *target = (iteration & 1) ? &b : &a;
                bt282EnableParallelAabb(target == &a);
                const auto start = std::chrono::steady_clock::now();
                target->world.updateAabbs();
                const auto finish = std::chrono::steady_clock::now();
                const int batches = bt282ParallelAabbBatches();
                bt282EnableParallelAabb(false);
                require(target == &a ? (count < 8192 || batches > 0) : batches == 0,
                        "benchmark batch threshold changed during measurement");
                elapsed[iteration & 1] += std::chrono::duration<double, std::micro>(finish - start).count();
            }
            compare(a, b);
            std::printf("bench objects=%d parallel=%.2f us serial=%.2f us (%d updates each)\n", count,
                        elapsed[0] / iterations, elapsed[1] / iterations, iterations);
        }
    }
}// namespace

int main(int argc, char **argv) {
    if (argc == 1) {
        runDefault();
        return 0;
    }
    const std::string mode(argv[1]);
    if (argc != 2 || (mode != "--stress" && mode != "--bench")) {
        std::fprintf(stderr, "usage: aabb [--stress|--bench]\n");
        return 2;
    }
    if (mode == "--stress")
        runStress();
    else
        runBench();
    return 0;
}
