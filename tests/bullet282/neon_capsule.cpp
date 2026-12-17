#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/BroadphaseCollision/btCollisionAlgorithm.h"
#include "BulletCollision/CollisionDispatch/btCollisionObjectWrapper.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionDispatch/btManifoldResult.h"
#include "BulletCollision/CollisionShapes/btCapsuleShape.h"
#include "BulletCollision/CollisionShapes/btCompoundShape.h"
#include "BulletCollision/CollisionDispatch/btNeonCapsule282.h"

#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>

extern void bt282SetNeonCapsuleTestEnabled(bool enabled);
extern unsigned long long bt282GetNeonCapsuleTestHits();

namespace {
    struct Event {
        int partA, indexA, partB, indexB;
        std::array<uint32_t, 10> bits;
    };

    std::vector<Event> *g_events;

    uint32_t bits(btScalar value) {
        uint32_t result;
        static_assert(sizeof(result) == sizeof(value), "single precision test expected");
        std::memcpy(&result, &value, sizeof(result));
        return result;
    }

    bool record(btManifoldPoint &point, const btCollisionObjectWrapper *, int partA, int indexA,
                const btCollisionObjectWrapper *, int partB, int indexB) {
        Event event{partA, indexA, partB, indexB, {}};
        const btVector3 values[] = {point.m_normalWorldOnB, point.getPositionWorldOnB(),
                                    point.getPositionWorldOnA()};
        std::size_t at = 0;
        for (const btVector3 &value: values) {
            event.bits[at++] = bits(value.x());
            event.bits[at++] = bits(value.y());
            event.bits[at++] = bits(value.z());
        }
        event.bits[at++] = bits(point.getDistance());
        g_events->push_back(event);
        return false;
    }

    struct Scene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btCapsuleShape child{btScalar(0.35), btScalar(1.2)};
        btCapsuleShape other{btScalar(0.47), btScalar(0.8)};
        btCompoundShape compound{false};
        btCollisionObject objectA, objectB;

        Scene() {
            btTransform childTransform;
            childTransform.setIdentity();
            childTransform.setOrigin(btVector3(btScalar(0.13), btScalar(-0.07), btScalar(0.11)));
            compound.addChildShape(childTransform, &child);
            objectA.setCollisionShape(&compound);
            objectB.setCollisionShape(&other);
            objectA.setCollisionFlags(btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK);
            objectB.setCollisionFlags(btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK);
        }

        std::vector<Event> collide(bool neon, const btTransform &worldA, const btTransform &worldB) {
            bt282SetNeonCapsuleTestEnabled(neon);
            objectA.setWorldTransform(worldA);
            objectB.setWorldTransform(worldB);
            const btTransform childWorld = worldA * compound.getChildTransform(0);
            btCollisionObjectWrapper parentA(nullptr, &compound, &objectA, worldA, -1, -1);
            btCollisionObjectWrapper childA(&parentA, &child, &objectA, childWorld, -1, 0);
            btCollisionObjectWrapper wrapB(nullptr, &other, &objectB, worldB, -1, -1);
            btCollisionAlgorithm *algorithm = dispatcher.findAlgorithm(&childA, &wrapB);
            btManifoldResult result(&childA, &wrapB);
            std::vector<Event> events;
            g_events = &events;
            const ContactAddedCallback previous = gContactAddedCallback;
            gContactAddedCallback = record;
            btDispatcherInfo dispatchInfo;
            algorithm->processCollision(&childA, &wrapB, dispatchInfo, &result);
            gContactAddedCallback = previous;
            g_events = nullptr;
            algorithm->~btCollisionAlgorithm();
            dispatcher.freeCollisionAlgorithm(algorithm);
            return events;
        }
    };

    btTransform transform(const btVector3 &origin, const btVector3 &axis, btScalar angle) {
        btTransform result;
        result.setIdentity();
        result.setOrigin(origin);
        btVector3 normalizedAxis = axis;
        if (normalizedAxis.length2() <= SIMD_EPSILON * SIMD_EPSILON)
            normalizedAxis.setValue(0, 1, 0);
        else
            normalizedAxis.normalize();
        result.setRotation(btQuaternion(normalizedAxis, angle));
        return result;
    }

    bool sameEvents(const std::vector<Event> &a, const std::vector<Event> &b) {
        if (a.size() != b.size()) return false;
        for (std::size_t i = 0; i < a.size(); ++i)
            if (a[i].partA != b[i].partA || a[i].indexA != b[i].indexA ||
                a[i].partB != b[i].partB || a[i].indexB != b[i].indexB || a[i].bits != b[i].bits)
                return false;
        return true;
    }

    bool helperDifferential(int count) {
        std::mt19937 rng(0x282ca9u);
        std::uniform_real_distribution<float> value(-1000.0f, 1000.0f);
        for (int i = 0; i != count; ++i) {
            const btVector3 a(value(rng), value(rng), value(rng));
            const btVector3 b(value(rng), value(rng), value(rng));
            const btVector3 c(value(rng), value(rng), value(rng));
            const btScalar scale = value(rng);
            const btVector3 mul = bt282NeonCapsule::multiply(a, scale);
            const btVector3 mulRef = a * scale;
            const btVector3 subAdd = bt282NeonCapsule::subtractThenAdd(a, b, c);
            const btVector3 subAddRef = a - b + c;
            const btVector3 addScaled = bt282NeonCapsule::addThenAddScaled(a, b, c, scale);
            const btVector3 addScaledRef = a + b + c * scale;
            for (int axis = 0; axis != 3; ++axis)
                if (bits(mul[axis]) != bits(mulRef[axis]) ||
                    bits(subAdd[axis]) != bits(subAddRef[axis]) ||
                    bits(addScaled[axis]) != bits(addScaledRef[axis]))
                    return false;
        }
        return true;
    }

    using CollisionCase = std::array<btTransform, 2>;

    std::vector<CollisionCase> makeCases(int count) {
        std::mt19937 rng(0xca95u);
        std::uniform_real_distribution<float> position(-1.5f, 1.5f);
        std::uniform_real_distribution<float> angle(-3.0f, 3.0f);
        std::vector<CollisionCase> cases;
        cases.reserve(static_cast<std::size_t>(count));
        for (int i = 0; i < count; ++i) {
            cases.push_back({transform(btVector3(position(rng), position(rng), position(rng)),
                                       btVector3(position(rng), position(rng), position(rng)), angle(rng)),
                             transform(btVector3(position(rng), position(rng), position(rng)),
                                       btVector3(position(rng), position(rng), position(rng)), angle(rng))});
        }
        return cases;
    }

    bool collisionDifferential(bool bench, bool stress) {
        Scene scene;
        const int count = bench ? 5000 : (stress ? 20000 : 1200);
        const std::vector<CollisionCase> cases = makeCases(count);
        std::uint64_t sink = 0;
        const auto run = [&](bool neon) {
            const auto begin = std::chrono::steady_clock::now();
            for (const CollisionCase &collisionCase: cases) {
                const std::vector<Event> events = scene.collide(neon, collisionCase[0], collisionCase[1]);
                for (const Event &event: events) sink += event.bits[0] + event.bits[9];
            }
            return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - begin).count();
        };

        if (bench) {
            const double scalarNs = run(false);
            const double neonNs = run(true);
            std::printf("capsule compound collision: scalar %.1f ns/op, NEON %.1f ns/op, sink=%llu\n",
                        scalarNs / count, neonNs / count, static_cast<unsigned long long>(sink));
            return true;
        }

        const btTransform identity = transform(btVector3(0, 0, 0), btVector3(0, 1, 0), 0);
        const std::array<btTransform, 9> adversarial = {
                transform(btVector3(0, 0, 0), btVector3(0, 1, 0), 0),
                transform(btVector3(btScalar(0.13), btScalar(-0.07), btScalar(0.11)), btVector3(0, 1, 0), 0),
                transform(btVector3(btScalar(0.35), btScalar(0.0), 0), btVector3(0, 1, 0), 0),
                transform(btVector3(btScalar(0.82000005), 0, 0), btVector3(0, 1, 0), 0),
                transform(btVector3(0, btScalar(1.0e-20), 0), btVector3(1, 0, 0), SIMD_HALF_PI),
                transform(btVector3(0, 0, 0), btVector3(0, 1, 0), SIMD_PI),
                transform(btVector3(0, 0, 0), btVector3(0, 1, 0), -SIMD_PI),
                transform(btVector3(btScalar(1.0e-6), btScalar(-1.0e-6), btScalar(1.0e-6)), btVector3(0, 0, 1), SIMD_HALF_PI),
                transform(btVector3(btScalar(1.0e5), btScalar(-1.0e5), btScalar(1.0e5)), btVector3(1, 1, 0), SIMD_HALF_PI)};
        int hitCases = 0;
        int missCases = 0;
        for (std::size_t i = 0; i < adversarial.size(); ++i) {
            const auto scalar = scene.collide(false, identity, adversarial[i]);
            const auto neon = scene.collide(true, identity, adversarial[i]);
            hitCases += !scalar.empty();
            missCases += scalar.empty();
            if (!sameEvents(scalar, neon)) {
                std::fprintf(stderr, "adversarial capsule contact mismatch at case %zu\n", i);
                return false;
            }
        }
        if (hitCases == 0 || missCases == 0) {
            std::fprintf(stderr, "adversarial capsule set did not cover both hit and miss cases\n");
            return false;
        }
        if (bt282GetNeonCapsuleTestHits() == 0) {
            std::fprintf(stderr, "NEON capsule path was never reached for a single-leaf compound\n");
            return false;
        }

        for (int i = 0; i < count; ++i) {
            if (!sameEvents(scene.collide(false, cases[static_cast<std::size_t>(i)][0],
                                          cases[static_cast<std::size_t>(i)][1]),
                            scene.collide(true, cases[static_cast<std::size_t>(i)][0],
                                          cases[static_cast<std::size_t>(i)][1]))) {
                std::fprintf(stderr, "random capsule contact mismatch at case %d\n", i);
                return false;
            }
        }
        return true;
    }
}// namespace

int main(int argc, char **argv) {
    const bool bench = argc == 2 && std::strcmp(argv[1], "--bench") == 0;
    const bool stress = argc == 2 && std::strcmp(argv[1], "--stress") == 0;
    if ((argc > 1 && !bench && !stress) || !helperDifferential(stress ? 200000 : 50000) ||
        !collisionDifferential(bench, stress)) {
        if (argc > 1 && !bench && !stress)
            std::fprintf(stderr, "usage: neon_capsule [--stress|--bench]\n");
        return EXIT_FAILURE;
    }
    if (stress)
        std::puts("stress passed: 200000 vector cases and 20000 capsule collision cases");
    else if (!bench)
        std::puts("single-leaf capsule contact output is bit-identical");
    return EXIT_SUCCESS;
}
