#include "btBulletCollisionCommon.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <string>
#include <vector>

extern void bt282EnableNewPairs(bool);
extern int bt282LastNewPairs();

namespace {
    constexpr int count = 8192;
    enum Shape { Box,
                 CompoundCapsule,
                 Sphere,
                 CompoundBox };

    void require(bool ok, const char *message) {
        if (!ok) {
            std::fprintf(stderr, "new_pairs: %s\n", message);
            std::abort();
        }
    }

    // Retain the same broadphase candidates even on misses. This isolates
    // dispatch and makes precisely chosen cold runs possible on every step.
    struct Scene {
        btDefaultCollisionConfiguration config;
        btCollisionDispatcher dispatcher{&config};
        btHashedOverlappingPairCache cache;
        btBoxShape box{btVector3(0.6, 0.6, 0.6)};
        btCapsuleShape capsule{0.45, 0.8};
        btSphereShape sphere{0.5};
        btCompoundShape compound;
        std::vector<btCollisionObject> objects;
        std::vector<btBroadphaseProxy> proxies;

        explicit Scene(Shape kind, bool dense = false) : objects(dense ? 129 : 2 * count), proxies(objects.size()) {
            btTransform local = btTransform::getIdentity();
            local.setOrigin(btVector3(0, 0.5, 0));
            compound.addChildShape(local, kind == CompoundBox ? static_cast<btCollisionShape *>(&box) : &capsule);
            btCollisionShape *shape = &compound;
            if (kind == Box) shape = &box;
            if (kind == Sphere) shape = &sphere;
            for (int i = 0; i < int(objects.size()); ++i) {
                auto &o = objects[i];
                o.setCollisionFlags(0);
                o.setCollisionShape(shape);
                o.setUserIndex(i);
                auto t = btTransform::getIdentity();
                if (!dense) t.setOrigin(btVector3((i / 2 % 64) * 8 + (i % 2) * btScalar(0.7), i / 128 * 8, 0));
                o.setWorldTransform(t);
                auto &proxy = proxies[i];
                proxy.m_clientObject = &o;
                proxy.m_uniqueId = i + 1;
                proxy.m_collisionFilterGroup = 1;
                proxy.m_collisionFilterMask = -1;
                if (dense) {
                    for (int j = 0; j < i && cache.getNumOverlappingPairs() < count; ++j)
                        cache.addOverlappingPair(&proxies[j], &proxy);
                } else if (i % 2)
                    cache.addOverlappingPair(&proxies[i - 1], &proxy);
            }
            require(cache.getNumOverlappingPairs() == count, "unexpected pair count");
        }

        ~Scene() { invalidate(0, count); }

        void invalidate(int first, int end) {
            auto &pairs = cache.getOverlappingPairArray();
            for (int i = first; i < end; ++i) cache.cleanOverlappingPair(pairs[i], &dispatcher);
        }

        void dispatch(bool enabled, int expected) {
            bt282EnableNewPairs(enabled);
            btDispatcherInfo info;
            dispatcher.dispatchAllCollisionPairs(&cache, info, &dispatcher);
            require(bt282LastNewPairs() == expected, "unexpected first-contact path count");
        }
    };

    int compare(Scene &a, Scene &b, int hits) {
        a.dispatch(false, 0);
        b.dispatch(true, hits);
        require(a.dispatcher.getNumManifolds() == b.dispatcher.getNumManifolds(), "manifold count");
        int contacts = 0;
        for (int i = 0; i < a.dispatcher.getNumManifolds(); ++i) {
            const auto &x = *a.dispatcher.getManifoldByIndexInternal(i);
            const auto &y = *b.dispatcher.getManifoldByIndexInternal(i);
            require(x.getBody0()->getUserIndex() == y.getBody0()->getUserIndex() &&
                            x.getBody1()->getUserIndex() == y.getBody1()->getUserIndex() &&
                            x.getNumContacts() == y.getNumContacts() && x.m_index1a == i && y.m_index1a == i,
                    "manifold order or size");
            contacts += x.getNumContacts();
            for (int j = 0; j < x.getNumContacts(); ++j) {
                const auto &p = x.getContactPoint(j);
                const auto &q = y.getContactPoint(j);
                require(p.m_partId0 == q.m_partId0 && p.m_index0 == q.m_index0 &&
                                p.m_partId1 == q.m_partId1 && p.m_index1 == q.m_index1,
                        "child identifiers");
                require(p.getLifeTime() == q.getLifeTime(), "contact lifetime");
                require(p.getDistance() == q.getDistance(), "contact distance");
                const auto check = [&](const btVector3 &u, const btVector3 &v, const char *field) {
                    for (int k = 0; k < 4; ++k) {
                        if (u[k] != v[k]) {
                            std::fprintf(stderr, "shape=%d manifold=%d point=%d %s[%d] %a != %a\n",
                                         x.getBody0()->getCollisionShape()->getShapeType(), i, j, field, k, u[k], v[k]);
                            std::abort();
                        }
                    }
                };
                check(p.m_localPointA, q.m_localPointA, "localA");
                check(p.m_localPointB, q.m_localPointB, "localB");
                check(p.getPositionWorldOnA(), q.getPositionWorldOnA(), "worldA");
                check(p.getPositionWorldOnB(), q.getPositionWorldOnB(), "worldB");
                check(p.m_normalWorldOnB, q.m_normalWorldOnB, "normal");
            }
        }
        return contacts;
    }

    void differential(Shape kind, bool stress) {
        Scene a(kind), b(kind);
        require(compare(a, b, count) >= count, "no first contact");
        require(compare(a, b, 0) >= count, "warm contacts disappeared");
        for (auto *scene: {&a, &b}) {
            for (int i = 1; i < 2 * count; i += 2) scene->objects[i].getWorldTransform().getOrigin().setZ(20);
        }
        require(compare(a, b, 0) == 0, "stale contacts after separation");
        for (auto *scene: {&a, &b}) {
            scene->invalidate(0, count);
            for (int i = 1; i < 2 * count; i += 2) scene->objects[i].getWorldTransform().getOrigin().setZ(0);
        }
        require(compare(a, b, count) >= count, "recontact failed");
        std::mt19937 rng(0x28213u);
        for (int round = 0; round < (stress ? 24 : 4); ++round) {
            const int first = round % 2 ? count / 2 : 0;
            for (auto *scene: {&a, &b}) scene->invalidate(first, first + count / 2);
            for (int i = 1; i < 2 * count; i += 2) {
                auto t = a.objects[i - 1].getWorldTransform();
                t.getOrigin() += btVector3(btScalar(rng() % 180) / 100, 0, btScalar(rng() % 20) / 100);
                t.setRotation(btQuaternion(btVector3(0, 0, 1), btScalar(rng() % 500) / 1000));
                a.objects[i].setWorldTransform(t);
                b.objects[i].setWorldTransform(t);
            }
            require(compare(a, b, count / 2) > 0, "randomized mixed scene lost contacts");
        }
        for (auto *scene: {&a, &b}) {
            scene->invalidate(0, count);
            for (auto &o: scene->objects) o.setCollisionShape(&scene->sphere);
        }
        compare(a, b, count);
    }

    void benchmark(Shape kind) {
        using Clock = std::chrono::steady_clock;
        std::vector<double> times[2];
        for (int round = 0; round < 8; ++round) {
            for (int pass = 0; pass < 2; ++pass) {
                const int enabled = (pass + round) % 2;
                Scene scene(kind);
                const auto begin = Clock::now();
                scene.dispatch(enabled, enabled * count);
                const auto elapsed = Clock::now() - begin;
                require(scene.dispatcher.getNumManifolds() == count, "benchmark lost manifolds");
                if (round) times[enabled].push_back(std::chrono::duration<double, std::micro>(elapsed).count());
            }
        }
        for (auto &sample: times) std::sort(sample.begin(), sample.end());
        std::printf("%s pairs=%d serial=%.2f parallel=%.2f us\n",
                    kind == Box ? "box" : "compound-capsule", count, times[0][3], times[1][3]);
    }
}// namespace

int main(int argc, char **argv) {
    const std::string mode = argc > 1 ? argv[1] : "";
    if (argc > 2 || (!mode.empty() && mode != "--stress" && mode != "--bench")) return 2;
    if (mode == "--bench") {
        benchmark(Box);
        benchmark(CompoundCapsule);
    } else {
        for (Shape kind: {Box, CompoundCapsule, Sphere, CompoundBox}) differential(kind, mode == "--stress");
        Scene a(CompoundCapsule, true), b(CompoundCapsule, true);
        require(compare(a, b, count) == count, "coincident capsules lost contacts");
        require(compare(a, b, 0) == count, "coincident capsules lost cached contacts");
    }
}
