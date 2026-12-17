#include "btBulletDynamicsCommon.h"
#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletDynamics/ConstraintSolver/btSequentialImpulseConstraintSolver.h"
#include "LinearMath/btAlignedAllocator.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <limits>
#include <string>
#include <vector>

namespace {
    using Clock = std::chrono::steady_clock;
    constexpr int kBatch = 257;
    int customAllocations = 0;
    int customFrees = 0;

    void *probeAlloc(size_t size) {
        ++customAllocations;
        return std::malloc(size);
    }

    void probeFree(void *ptr) {
        ++customFrees;
        std::free(ptr);
    }

    void require(bool ok, const char *message) {
        if (!ok) {
            std::fprintf(stderr, "reserve_world: %s\n", message);
            std::abort();
        }
    }

    class ProbeWorld : public btDiscreteDynamicsWorld {
    public:
        ProbeWorld(btDispatcher *dispatcher, btBroadphaseInterface *broadphase,
                   btConstraintSolver *solver, btCollisionConfiguration *configuration)
            : btDiscreteDynamicsWorld(dispatcher, broadphase, solver, configuration) {}

        int rigidBodyCapacity() const { return m_nonStaticRigidBodies.capacity(); }
        int rigidBodyCount() const { return m_nonStaticRigidBodies.size(); }
    };

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver solver;
        ProbeWorld world{&dispatcher, &broadphase, &solver, &configuration};
        btSphereShape shape{btScalar(0.5)};
        std::vector<std::unique_ptr<btDefaultMotionState>> motions;
        std::vector<std::unique_ptr<btRigidBody>> bodies;

        ~Scene() {
            for (auto &body: bodies) world.removeRigidBody(body.get());
        }

        void add(int id) {
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(btVector3(btScalar(id * 3), btScalar(10 + id % 7), 0));
            motions.emplace_back(new btDefaultMotionState(transform));
            btVector3 inertia(0, 0, 0);
            shape.calculateLocalInertia(1, inertia);
            btRigidBody::btRigidBodyConstructionInfo info(1, motions.back().get(), &shape, inertia);
            bodies.emplace_back(new btRigidBody(info));
            bodies.back()->setUserIndex(id);
            world.addRigidBody(bodies.back().get());
        }

        bool orderIsSequential() const {
            const auto &objects = world.getCollisionObjectArray();
            if (objects.size() != static_cast<int>(bodies.size()) || world.rigidBodyCount() != objects.size())
                return false;
            for (int i = 0; i < objects.size(); ++i)
                if (objects[i] != bodies[static_cast<std::size_t>(i)].get() || objects[i]->getUserIndex() != i)
                    return false;
            return true;
        }

        void step() { world.stepSimulation(btScalar(1.0 / 60.0), 1, btScalar(1.0 / 60.0)); }
    };

    bool sameState(const Scene &a, const Scene &b) {
        if (a.bodies.size() != b.bodies.size()) return false;
        const auto &aObjects = a.world.getCollisionObjectArray();
        const auto &bObjects = b.world.getCollisionObjectArray();
        if (aObjects.size() != bObjects.size()) return false;
        for (int i = 0; i < aObjects.size(); ++i)
            if (aObjects[i]->getUserIndex() != bObjects[i]->getUserIndex()) return false;
        for (std::size_t i = 0; i < a.bodies.size(); ++i) {
            const btRigidBody &lhs = *a.bodies[i];
            const btRigidBody &rhs = *b.bodies[i];
            for (int axis = 0; axis != 3; ++axis) {
                if (lhs.getWorldTransform().getOrigin()[axis] != rhs.getWorldTransform().getOrigin()[axis] ||
                    lhs.getLinearVelocity()[axis] != rhs.getLinearVelocity()[axis] ||
                    lhs.getAngularVelocity()[axis] != rhs.getAngularVelocity()[axis])
                    return false;
            }
        }
        return true;
    }

    void reserveHitAndOrder() {
        Scene reserved;
        Scene ordinary;
        constexpr int count = kBatch;
        const int collisionBefore = reserved.world.getCollisionObjectArray().capacity();
        const int rigidBefore = reserved.world.rigidBodyCapacity();
        reserved.world.reserveRigidBodyBatch(count);
#ifdef BULLET282_RESERVE_WORLD
        require(reserved.world.getCollisionObjectArray().capacity() == 512,
                "collision-object reservation did not preserve geometric capacity growth");
        require(reserved.world.rigidBodyCapacity() == 512,
                "rigid-body reservation did not preserve geometric capacity growth");
        require(reserved.world.getCollisionObjectArray().size() == 0 && reserved.world.rigidBodyCount() == 0,
                "reservation changed a world array size");
#else
        require(reserved.world.getCollisionObjectArray().capacity() == collisionBefore &&
                        reserved.world.rigidBodyCapacity() == rigidBefore,
                "disabled reserve switch changed capacity");
#endif
        const int collisionCapacity = reserved.world.getCollisionObjectArray().capacity();
        const int rigidCapacity = reserved.world.rigidBodyCapacity();
        reserved.world.reserveRigidBodyBatch((std::numeric_limits<int>::max)());
        require(reserved.world.getCollisionObjectArray().capacity() == collisionCapacity &&
                        reserved.world.rigidBodyCapacity() == rigidCapacity,
                "oversized batch changed world capacity");
        for (int i = 0; i < count; ++i) {
            reserved.add(i);
            ordinary.add(i);
        }
#ifdef BULLET282_RESERVE_WORLD
        require(reserved.world.getCollisionObjectArray().capacity() == collisionCapacity &&
                        reserved.world.rigidBodyCapacity() == rigidCapacity,
                "reserved insertion batch grew an array again");
#endif
        require(reserved.orderIsSequential() && ordinary.orderIsSequential(), "body insertion order changed");
        require(sameState(reserved, ordinary), "reserved and ordinary insertion differ");
        const int collisionCapacityAfterAdd = reserved.world.getCollisionObjectArray().capacity();
        const int rigidCapacityAfterAdd = reserved.world.rigidBodyCapacity();
        reserved.world.reserveRigidBodyBatch(1);
        require(reserved.world.getCollisionObjectArray().capacity() >= collisionCapacityAfterAdd &&
                        reserved.world.rigidBodyCapacity() >= rigidCapacityAfterAdd,
                "reservation shrank capacity");
        for (int i = 0; i < 4; ++i) {
            reserved.step();
            ordinary.step();
            require(sameState(reserved, ordinary), "simulation diverged after reservation");
        }
    }

    void staticBodyBehavior() {
        Scene scene;
        btDefaultMotionState motion;
        btRigidBody::btRigidBodyConstructionInfo info(0, &motion, &scene.shape, btVector3(0, 0, 0));
        btRigidBody body(info);
        scene.world.reserveRigidBodyBatch(1);
        scene.world.addRigidBody(&body);
        require(scene.world.getCollisionObjectArray().size() == 1,
                "static body was not stored in collision-object array");
        require(scene.world.rigidBodyCount() == 0,
                "static body was incorrectly stored in non-static array");
        require(scene.world.getCollisionObjectArray().capacity() >= 1,
                "static body collision storage was not reserved");
        scene.world.removeRigidBody(&body);
    }

    void differentialAndStress(bool stress) {
        Scene reserved;
        Scene ordinary;
        const int batches = stress ? 24 : 8;
        for (int batch = 0; batch < batches; ++batch) {
            const int count = kBatch + (batch % 31);
            reserved.world.reserveRigidBodyBatch(count);
            for (int i = 0; i < count; ++i) {
                const int id = static_cast<int>(reserved.bodies.size());
                reserved.add(id);
                ordinary.add(id);
            }
            require(sameState(reserved, ordinary), "batch differential mismatch");
            if (batch % 2 == 1) {
                for (std::size_t i = reserved.bodies.size(); i > 0; --i) {
                    const std::size_t index = i - 1;
                    if (index % 17 == 0) {
                        reserved.world.removeRigidBody(reserved.bodies[index].get());
                        ordinary.world.removeRigidBody(ordinary.bodies[index].get());
                    }
                }
                // Remove matching entries from both vectors and re-add in the same order.
                std::vector<std::size_t> removed;
                for (std::size_t i = 0; i < reserved.bodies.size(); ++i)
                    if (i % 17 == 0) removed.push_back(i);
                for (auto it = removed.rbegin(); it != removed.rend(); ++it) {
                    reserved.world.addRigidBody(reserved.bodies[*it].get());
                    ordinary.world.addRigidBody(ordinary.bodies[*it].get());
                }
                const auto &a = reserved.world.getCollisionObjectArray();
                const auto &b = ordinary.world.getCollisionObjectArray();
                require(a.size() == b.size(), "remove/re-add changed world count");
                for (int i = 0; i < a.size(); ++i)
                    require(a[i]->getUserIndex() == b[i]->getUserIndex(), "remove/re-add order diverged");
            }
        }
        require(reserved.orderIsSequential() == ordinary.orderIsSequential(),
                "world order validation differs after stress churn");
    }

    void customAllocatorPath() {
        customAllocations = customFrees = 0;
        btAlignedAllocSetCustom(&probeAlloc, &probeFree);
        {
            Scene scene;
            const int allocationsBeforeReserve = customAllocations;
            const int collisionCapacity = scene.world.getCollisionObjectArray().capacity();
            const int rigidCapacity = scene.world.rigidBodyCapacity();
            scene.world.reserveRigidBodyBatch(kBatch);
#ifdef BULLET282_RESERVE_WORLD
            require(scene.world.getCollisionObjectArray().capacity() == collisionCapacity &&
                            scene.world.rigidBodyCapacity() == rigidCapacity,
                    "custom allocator did not fall back to ordinary array growth");
            require(customAllocations == allocationsBeforeReserve,
                    "custom allocator was called by batch reservation");
#endif
            for (int i = 0; i < kBatch; ++i) scene.add(i);
            require(scene.world.getCollisionObjectArray().capacity() >= kBatch,
                    "collision storage did not grow through the active allocator");
            require(scene.world.rigidBodyCapacity() >= kBatch,
                    "rigid-body storage did not grow through the active allocator");
            require(scene.orderIsSequential(), "custom allocator path changed insertion order");
            require(customAllocations > allocationsBeforeReserve, "custom allocator was not used for array growth");
        }
        btAlignedAllocSetCustom(nullptr, nullptr);
        require(customFrees > 0, "custom allocator was not used to free reserved arrays");
    }

    void bench() {
        constexpr int rounds = 8;
        constexpr int bodiesPerRound = 1024;
        const auto run = [](bool reserve) {
            const auto begin = Clock::now();
            for (int round = 0; round < rounds; ++round) {
                Scene scene;
                if (reserve) scene.world.reserveRigidBodyBatch(bodiesPerRound);
                for (int i = 0; i < bodiesPerRound; ++i) scene.add(i);
            }
            return std::chrono::duration<double, std::milli>(Clock::now() - begin).count();
        };
        const double baseline = run(false);
        const double batched = run(true);
        std::printf("reserve_world bench: ordinary %.3f ms, reserved %.3f ms (%d rounds x %d bodies)\n",
                    baseline, batched, rounds, bodiesPerRound);
    }
}// namespace

int main(int argc, char **argv) {
    bool stress = false;
    bool benchmark = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--stress") == 0) stress = true;
        else if (std::strcmp(argv[i], "--bench") == 0)
            benchmark = true;
        else {
            std::fprintf(stderr, "usage: %s [--stress] [--bench]\n", argv[0]);
            return 2;
        }
    }
    reserveHitAndOrder();
    staticBodyBehavior();
    differentialAndStress(stress);
    customAllocatorPath();
    if (benchmark) bench();
    return 0;
}
