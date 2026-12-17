#include "btBulletDynamicsCommon.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

#ifdef BULLET282_MIXED_ISLANDS
extern bool bt282LastSolveParallel();
extern int bt282LastSerialJointBatches();
#endif

namespace {
    struct Frame {
        unsigned long long hash = 14695981039346656037ULL;
        int callbacks = 0;
        int index = -1;

        // Hash individual components to exclude padding, pointer values and SIMD lanes.
        template<class T>
        void add(T value) {
            const auto *bytes = reinterpret_cast<const unsigned char *>(&value);
            for (size_t i = 0; i < sizeof(value); ++i)
                hash = (hash ^ bytes[i]) * 1099511628211ULL;
        }

        void add(const btVector3 &v) {
            for (int axis = 0; axis < 3; ++axis) add(v[axis]);
        }
    };

    thread_local Frame *current = nullptr;

    bool contact(btManifoldPoint &point, void *a, void *b) {
        if (!current) {
            std::fprintf(stderr, "callback outside the caller's step\n");
            std::abort();
        }
        ++current->callbacks;
        if (current->index < 0) return false;
        auto *left = static_cast<btCollisionObject *>(a);
        auto *right = static_cast<btCollisionObject *>(b);
        current->add(left->getUserIndex());
        current->add(right->getUserIndex());
        current->add(point.getLifeTime());
        current->add(point.getDistance());
        current->add(point.getPositionWorldOnA());
        current->add(point.getPositionWorldOnB());
        current->add(point.m_normalWorldOnB);
        // Exercise an immediate side effect in trace mode only.
        if (current->index == 4 && current->callbacks == 1) {
            auto *body = btRigidBody::upcast(left->isStaticObject() ? right : left);
            body->applyCentralImpulse(btVector3(0, btScalar(-0.25), 0));
        }
        return false;
    }

    struct Object {
        btCapsuleShape capsule{btScalar(0.5), 1};
        btCompoundShape shape;
        btDefaultMotionState motion;
        std::unique_ptr<btRigidBody> body;

        explicit Object(int id) {
            const int pair = id / 2;
            const int mass = id % 2;
            btTransform child = btTransform::getIdentity();
            child.setOrigin(btVector3(0, 1, 0));
            shape.addChildShape(child, &capsule);
            motion.m_graphicsWorldTrans.setOrigin(btVector3(4 * (pair % 64), 2 * mass, 4 * (pair / 64)));
            btVector3 inertia(0, 0, 0);
            if (mass) shape.calculateLocalInertia(mass, inertia);
            body = std::make_unique<btRigidBody>(mass, &motion, &shape, inertia);
            body->setUserIndex(id);
            if (mass) {
                body->setActivationState(DISABLE_DEACTIVATION);
                body->setCcdMotionThreshold(btScalar(0.001));
            }
        }
    };

    struct Scene {
        btDefaultCollisionConfiguration config;
        btCollisionDispatcher dispatcher{&config};
        btDbvtBroadphase broadphase;
        btSequentialImpulseConstraintSolver solver;
        btDiscreteDynamicsWorld world{&dispatcher, &broadphase, &solver, &config};
        std::vector<std::unique_ptr<Object>> objects;
        std::unique_ptr<btPoint2PointConstraint> joint;

        explicit Scene(int pairs) {
            world.getDispatchInfo().m_useContinuous = true;
            for (int i = 0; i < 2 * pairs; ++i) {
                objects.push_back(std::make_unique<Object>(i));
                world.addRigidBody(objects.back()->body.get());
            }
        }

        ~Scene() {
            if (joint) world.removeConstraint(joint.get());
            for (auto &object: objects) world.removeRigidBody(object->body.get());
        }

        void connect() {
            world.getSolverInfo().m_minimumSolverBatchSize = 128;
            joint = std::make_unique<btPoint2PointConstraint>(
                    *objects[1]->body, *objects[3]->body, btVector3(2, 0, 0), btVector3(-2, 0, 0));
            joint->enableFeedback(true);
            world.addConstraint(joint.get());
        }

        int step(int index = -1) {
            Frame frame;
            frame.index = index;
            if (joint && index == 8) {
                joint->setBreakingImpulseThreshold(btScalar(0.001));
                objects[1]->body->applyCentralImpulse(btVector3(0, 0, btScalar(0.25)));
            }
            if (joint && index == 12) {
                joint->setBreakingImpulseThreshold(SIMD_INFINITY);
                joint->setEnabled(true);
            }
            current = &frame;
            world.stepSimulation(btScalar(1.0 / 60.0), 0);
            current = nullptr;
            if (joint) {
                if (joint->isEnabled() != (index < 8 || index >= 12)) {
                    std::fprintf(stderr, "unexpected joint state at step %d\n", index);
                    return 0;
                }
#ifdef BULLET282_MIXED_ISLANDS
                const bool mixed = dispatcher.getNumManifolds() >= 1024 && (index <= 8 || index >= 12);
                if (bt282LastSolveParallel() != mixed || bt282LastSerialJointBatches() != int(mixed)) {
                    std::fprintf(stderr, "unexpected mixed scheduling at step %d\n", index);
                    return 0;
                }
#endif
                frame.add(joint->isEnabled());
                frame.add(joint->getAppliedImpulse());
            }
            if (index >= 0) {
                for (size_t i = 1; i < objects.size(); i += 2) {
                    const auto &body = *objects[i]->body;
                    const auto &transform = body.getWorldTransform();
                    frame.add(transform.getOrigin());
                    for (int row = 0; row < 3; ++row) frame.add(transform.getBasis()[row]);
                    frame.add(body.getLinearVelocity());
                    frame.add(body.getAngularVelocity());
                    frame.add(body.getHitFraction());
                    frame.add(body.getActivationState());
                }
                std::printf("%zu,%d,%d,%d,%016llx\n", objects.size() / 2, index,
                            dispatcher.getNumManifolds(), frame.callbacks, frame.hash);
            }
            return frame.callbacks;
        }
    };
}// namespace

int main(int argc, char **argv) {
    using Clock = std::chrono::steady_clock;
    const bool mixed = argc == 2 && std::strcmp(argv[1], "--trace-mixed") == 0;
    const bool trace = mixed || (argc == 2 && std::strcmp(argv[1], "--trace") == 0);
    if (!trace && argc != 1) return EXIT_FAILURE;
    gContactProcessedCallback = contact;
    if (!trace) std::puts("pairs,step_us,callbacks");
    for (int pairs: {256, 1024, 2048, 4096}) {
        Scene scene(pairs);
        if (trace) {
            if (mixed) scene.connect();
            for (int i = 0; i < 24; ++i)
                if (scene.step(i) == 0) return EXIT_FAILURE;
            continue;
        }
        for (int i = 0; i < 20; ++i) scene.step();
        const int expected = scene.step();
        if (expected != pairs * 2 || scene.dispatcher.getNumManifolds() != pairs) {
            std::fprintf(stderr, "%d pairs produced %d contacts and %d manifolds\n", pairs,
                         expected, scene.dispatcher.getNumManifolds());
            return EXIT_FAILURE;
        }
        std::vector<double> samples;
        for (int round = 0; round < 5; ++round) {
            const auto start = Clock::now();
            for (int i = 0; i < 30; ++i)
                if (scene.step() != expected) return EXIT_FAILURE;
            samples.push_back(std::chrono::duration<double, std::micro>(Clock::now() - start).count() / 30);
        }
        std::sort(samples.begin(), samples.end());
        std::printf("%d,%.2f,%d\n", pairs, samples[2], expected);
    }
    gContactProcessedCallback = nullptr;
}
