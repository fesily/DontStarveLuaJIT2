#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btCollisionObject.h"
#include "BulletCollision/CollisionDispatch/btCollisionWorld.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionShapes/btBoxShape.h"
#include "BulletCollision/CollisionShapes/btSphereShape.h"
#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"

#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <random>
#include <vector>

extern void bt282EnableNeonAabb(bool enabled);
extern unsigned long long bt282NeonAabbBatches();

namespace {

    using Clock = std::chrono::steady_clock;

    void require(bool condition, const char *message) {
        if (!condition) {
            std::fprintf(stderr, "neon_aabb: %s\n", message);
            std::exit(1);
        }
    }

    bool sameBits(btScalar a, btScalar b) {
        return std::memcmp(&a, &b, sizeof(btScalar)) == 0;
    }

    void requireBits(const btVector3 &a, const btVector3 &b, const char *message) {
        for (int axis = 0; axis != 3; ++axis)
            require(sameBits(a[axis], b[axis]), message);
    }

    unsigned int next(unsigned int &state) {
        state = state * 1664525u + 1013904223u;
        return state;
    }

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btCollisionWorld world{&dispatcher, &broadphase, &configuration};
        btSphereShape sphere{btScalar(0.375)};
        btBoxShape box{btVector3(btScalar(0.25), btScalar(0.5), btScalar(0.75))};
        std::vector<std::unique_ptr<btCollisionObject>> objects;

        ~Scene() {
            for (auto it = objects.rbegin(); it != objects.rend(); ++it)
                world.removeCollisionObject(it->get());
        }

        void populate(int count, unsigned int seed) {
            std::mt19937 random(seed);
            std::uniform_real_distribution<float> position(-400.0f, 400.0f);
            objects.reserve(static_cast<std::size_t>(count));
            for (int i = 0; i < count; ++i) {
                std::unique_ptr<btCollisionObject> object(new btCollisionObject);
                object->setCollisionShape((i & 1) ? static_cast<btCollisionShape *>(&box)
                                                  : static_cast<btCollisionShape *>(&sphere));
                object->setCollisionFlags(0);
                object->setUserIndex(i);
                btVector3 origin(btScalar(position(random)), btScalar(position(random)),
                                 btScalar(position(random)));
                if (i < 16) {
                    const btScalar denormal = std::numeric_limits<btScalar>::denorm_min();
                    const btScalar adversarial[] = {btScalar(0), -btScalar(0), denormal, -denormal,
                                                    btScalar(1), -btScalar(1), btScalar(1e-7),
                                                    btScalar(-1e-7), btScalar(1e5), btScalar(-1e5),
                                                    std::nextafter(btScalar(1), btScalar(2)),
                                                    std::nextafter(btScalar(-1), btScalar(-2)),
                                                    btScalar(0.5), btScalar(-0.5), btScalar(32), btScalar(-32)};
                    origin.setValue(adversarial[i], adversarial[(i * 5 + 3) % 16],
                                    adversarial[(i * 7 + 1) % 16]);
                }
                btTransform transform;
                transform.setIdentity();
                transform.setOrigin(origin);
                object->setWorldTransform(transform);
                world.addCollisionObject(object.get());
                objects.emplace_back(std::move(object));
            }
        }

        void move(unsigned int seed) {
            std::mt19937 random(seed);
            std::uniform_int_distribution<int> delta(-2, 2);
            for (std::size_t i = 0; i < objects.size(); ++i) {
                btTransform transform = objects[i]->getWorldTransform();
                btVector3 origin = transform.getOrigin();
                const btScalar step = (i < 16) ? std::numeric_limits<btScalar>::denorm_min()
                                               : btScalar(delta(random)) * btScalar(0.0009765625);
                origin[static_cast<int>(i % 3)] += step;
                transform.setOrigin(origin);
                objects[i]->setWorldTransform(transform);
            }
        }

        void update(bool neon) {
            bt282EnableNeonAabb(neon);
            world.updateAabbs();
            world.computeOverlappingPairs();
        }
    };

    void compare(Scene &a, Scene &b) {
        require(a.objects.size() == b.objects.size(), "object count differs");
        for (std::size_t i = 0; i < a.objects.size(); ++i) {
            auto *left = a.objects[i].get();
            auto *right = b.objects[i].get();
            btVector3 leftMin, leftMax, rightMin, rightMax;
            left->getCollisionShape()->getAabb(left->getWorldTransform(), leftMin, leftMax);
            right->getCollisionShape()->getAabb(right->getWorldTransform(), rightMin, rightMax);
            requireBits(leftMin, rightMin, "shape minimum differs bitwise");
            requireBits(leftMax, rightMax, "shape maximum differs bitwise");
            auto *lp = static_cast<btDbvtProxy *>(left->getBroadphaseHandle());
            auto *rp = static_cast<btDbvtProxy *>(right->getBroadphaseHandle());
            require(lp && rp, "missing broadphase proxy");
            require(lp->stage == rp->stage, "proxy stage differs");
            btVector3 lm, lx, rm, rx;
            a.broadphase.getAabb(lp, lm, lx);
            b.broadphase.getAabb(rp, rm, rx);
            requireBits(lm, rm, "proxy minimum differs bitwise");
            requireBits(lx, rx, "proxy maximum differs bitwise");
        }
        const auto &left = a.broadphase.getOverlappingPairCache()->getOverlappingPairArray();
        const auto &right = b.broadphase.getOverlappingPairCache()->getOverlappingPairArray();
        require(left.size() == right.size(), "overlap pair count differs");
        for (int i = 0; i < left.size(); ++i) {
            const auto *l0 = static_cast<const btCollisionObject *>(left[i].m_pProxy0->m_clientObject);
            const auto *l1 = static_cast<const btCollisionObject *>(left[i].m_pProxy1->m_clientObject);
            const auto *r0 = static_cast<const btCollisionObject *>(right[i].m_pProxy0->m_clientObject);
            const auto *r1 = static_cast<const btCollisionObject *>(right[i].m_pProxy1->m_clientObject);
            require(l0->getUserIndex() == r0->getUserIndex() && l1->getUserIndex() == r1->getUserIndex(),
                    "overlap pair order differs");
        }
    }

    void runDifferential(bool stress) {
        const int count = stress ? 32768 : 8192 + 19;
        Scene neon, scalar;
        neon.populate(count, 0x68c282u);
        scalar.populate(count, 0x68c282u);
        neon.world.setForceUpdateAllAabbs(true);
        scalar.world.setForceUpdateAllAabbs(true);
        neon.update(false);
        scalar.update(false);
        const int frames = stress ? 32 : 6;
        unsigned long long observedBatches = 0;
        for (int frame = 0; frame < frames; ++frame) {
            neon.move(0x1000u + static_cast<unsigned int>(frame));
            scalar.move(0x1000u + static_cast<unsigned int>(frame));
            neon.update(true);
            observedBatches += bt282NeonAabbBatches();
            scalar.update(false);
            compare(neon, scalar);
        }
        require(observedBatches > 0, "NEON containment path was not hit");
        std::printf("objects=%d frames=%d NEON batches=%llu; bitwise bounds and pair order match\n",
                    count, frames, observedBatches);
    }

    void runBench() {
        constexpr int count = 32768;
        constexpr int iterations = 16;
        Scene neon, scalar;
        neon.populate(count, 0xbec7u);
        scalar.populate(count, 0xbec7u);
        neon.update(false);
        scalar.update(false);
        for (int iteration = 0; iteration < 4; ++iteration) {
            const unsigned int seed = 0x8000u + static_cast<unsigned int>(iteration);
            neon.move(seed);
            scalar.move(seed);
            Scene *first = (iteration & 1) ? &scalar : &neon;
            Scene *second = (iteration & 1) ? &neon : &scalar;
            for (Scene *target: {first, second})
                target->update(target == &neon);
            compare(neon, scalar);
        }
        double elapsed[2] = {0.0, 0.0};
        unsigned long long batches = 0;
        for (int iteration = 0; iteration < iterations; ++iteration) {
            const unsigned int seed = 0x9000u + static_cast<unsigned int>(iteration);
            neon.move(seed);
            scalar.move(seed);
            Scene *first = (iteration & 1) ? &scalar : &neon;
            Scene *second = (iteration & 1) ? &neon : &scalar;
            for (Scene *target: {first, second}) {
                const bool useNeon = target == &neon;
                bt282EnableNeonAabb(useNeon);
                const auto start = Clock::now();
                target->world.updateAabbs();
                const auto finish = Clock::now();
                target->world.computeOverlappingPairs();
                elapsed[useNeon ? 0 : 1] +=
                        std::chrono::duration<double, std::micro>(finish - start).count();
                if (useNeon) batches += bt282NeonAabbBatches();
            }
            compare(neon, scalar);
        }
        require(batches > 0, "benchmark did not hit NEON containment batches");
        std::printf("objects=%d rounds=%d neon=%.2f us scalar=%.2f us batches=%llu\n", count, iterations,
                    elapsed[0] / iterations, elapsed[1] / iterations, batches);
    }

}// namespace

int main(int argc, char **argv) {
    const bool stress = argc == 2 && std::strcmp(argv[1], "--stress") == 0;
    const bool bench = argc == 2 && std::strcmp(argv[1], "--bench") == 0;
    if (argc > 2 || (argc == 2 && !stress && !bench)) {
        std::fprintf(stderr, "usage: neon_aabb [--stress|--bench]\n");
        return 2;
    }
    if (bench) runBench();
    else
        runDifferential(stress);
    bt282EnableNeonAabb(false);
    return 0;
}
