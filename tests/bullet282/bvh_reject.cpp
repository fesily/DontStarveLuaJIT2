#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btCollisionWorld.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionDispatch/btManifoldResult.h"
#include "BulletCollision/CollisionShapes/btBoxShape.h"
#include "BulletCollision/CollisionShapes/btBvhTriangleMeshShape.h"
#include "BulletCollision/CollisionShapes/btTriangleMesh.h"
#include "BulletCollision/CollisionShapes/btTriangleMeshShape.h"
#include "BulletCollision/BroadphaseCollision/btDbvtBroadphase.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <random>
#include <string>
#include <vector>

extern void bt282EnableBvhReject(bool);
extern int bt282BvhRejects();

namespace {

    int g_materialCallbacks = 0;
    bool recordMaterialCallback(btManifoldPoint &, const btCollisionObjectWrapper *, int, int,
                                const btCollisionObjectWrapper *, int, int) {
        ++g_materialCallbacks;
        return false;
    }

    void require(bool condition, const char *message) {
        if (!condition) {
            std::fprintf(stderr, "bvh_reject: %s\n", message);
            std::exit(1);
        }
    }

    class BruteTriangleMeshShape final : public btTriangleMeshShape {
    public:
        explicit BruteTriangleMeshShape(btStridingMeshInterface *mesh) : btTriangleMeshShape(mesh) {
            m_shapeType = TRIANGLE_MESH_SHAPE_PROXYTYPE;
        }
    };

    // Inheriting the quantized shape keeps the stock traversal while exact-type
    // dispatch deliberately leaves this derived shape on the ordinary path.
    class StockQuantizedMeshShape final : public btBvhTriangleMeshShape {
        mutable int m_processCalls = 0;

    public:
        explicit StockQuantizedMeshShape(btStridingMeshInterface *mesh)
            : btBvhTriangleMeshShape(mesh, true) {}
        void processAllTriangles(btTriangleCallback *callback, const btVector3 &lo,
                                 const btVector3 &hi) const override {
            ++m_processCalls;
            btBvhTriangleMeshShape::processAllTriangles(callback, lo, hi);
        }
        int processCalls() const { return m_processCalls; }
    };

    struct Triangles final : btTriangleCallback {
        std::vector<int> ids;
        void processTriangle(btVector3 *, int, int triangleIndex) override { ids.push_back(triangleIndex); }
    };

    struct NodeCount final : btNodeOverlapCallback {
        int count = 0;
        void processNode(int, int) override { ++count; }
    };

    std::unique_ptr<btTriangleMesh> makeMesh(int side = 12) {
        std::unique_ptr<btTriangleMesh> mesh(new btTriangleMesh);
        for (int y = 0; y < side; ++y) {
            for (int x = 0; x < side; ++x) {
                const btScalar x0 = btScalar(x) - btScalar(side) / 2;
                const btScalar y0 = btScalar(y) - btScalar(side) / 2;
                if (x0 >= btScalar(-2) && x0 < btScalar(2) &&
                    y0 >= btScalar(-2) && y0 < btScalar(2))
                    continue;
                const btScalar x1 = x0 + btScalar(1);
                const btScalar y1 = y0 + btScalar(1);
                mesh->addTriangle(btVector3(x0, y0, 0), btVector3(x1, y0, 0), btVector3(x1, y1, 0));
                mesh->addTriangle(btVector3(x0, y0, 0), btVector3(x1, y1, 0), btVector3(x0, y1, 0));
            }
        }
        mesh->addTriangle(btVector3(5, 5, 0), btVector3(5, 5, 0), btVector3(5, 5, 0));
        return mesh;
    }

    void compareQuery(btBvhTriangleMeshShape &bvh, const btTriangleMeshShape &brute,
                      const btVector3 &lo, const btVector3 &hi, bool compareReject = true) {
        Triangles actual, expected;
        bvh.processAllTriangles(&actual, lo, hi);
        brute.processAllTriangles(&expected, lo, hi);
        std::sort(actual.ids.begin(), actual.ids.end());
        std::sort(expected.ids.begin(), expected.ids.end());
        require(std::includes(actual.ids.begin(), actual.ids.end(), expected.ids.begin(), expected.ids.end()),
                "quantized BVH omitted a triangle returned by brute force");
        if (compareReject) {
            NodeCount stockNodes;
            bvh.getOptimizedBvh()->reportAabbOverlappingNodex(&stockNodes, lo, hi);
            const bool stockHasNoLeaf = stockNodes.count == 0;
            require(bvh.isAabbDefinitelyOutsideBvh(lo, hi) == stockHasNoLeaf,
                    "reject predicate differs from stock quantized no-leaf traversal");
        }
    }

    void runQueries(bool stress) {
        auto mesh = makeMesh(stress ? 48 : 12);
        btBvhTriangleMeshShape quantized(mesh.get(), true);
        BruteTriangleMeshShape brute(mesh.get());
        const btVector3 rootMin = quantized.getLocalAabbMin();
        const btVector3 rootMax = quantized.getLocalAabbMax();
        require(quantized.isAabbDefinitelyOutsideBvh(btVector3(100, 0, 0), btVector3(101, 1, 1)),
                "quantized stackless query did not reject a disjoint root");
        require(quantized.isAabbDefinitelyOutsideBvh(btVector3(-1, -1, -0.01), btVector3(1, 1, 0.01)),
                "empty interior query was not rejected after root overlap");
        Triangles holeTriangles;
        quantized.processAllTriangles(&holeTriangles, btVector3(-1, -1, -0.01), btVector3(1, 1, 0.01));
        require(holeTriangles.ids.empty(), "interior hole query unexpectedly found a triangle");
        require(!quantized.isAabbDefinitelyOutsideBvh(btVector3(5, 5, 0), btVector3(5, 5, 0)),
                "degenerate boundary query was rejected");
        require(!quantized.isAabbDefinitelyOutsideBvh(rootMin, rootMax), "root boundary query was rejected");

        compareQuery(quantized, brute, btVector3(100, -1, -1), btVector3(101, 1, 1));
        compareQuery(quantized, brute, btVector3(6, 6, 0), btVector3(6, 6, 0));
        compareQuery(quantized, brute, btVector3(-1, -1, -0.01), btVector3(1, 1, 0.01));
        compareQuery(quantized, brute, btVector3(5, 5, 0), btVector3(5, 5, 0));
        compareQuery(quantized, brute, btVector3(-6, -6, 0), btVector3(6, 6, 0));

        btBoxShape box(btVector3(btScalar(0.6), btScalar(0.2), btScalar(0.3)));
        const int iterations = stress ? 20000 : 300;
        std::mt19937 random(0x59D2u);
        std::uniform_real_distribution<float> coordinate(-8.0f, 8.0f);
        std::uniform_real_distribution<float> extent(0.0f, 1.5f);
        auto position = [&] {
            const btScalar x = coordinate(random);
            const btScalar y = coordinate(random);
            return btVector3(x, y, coordinate(random));
        };
        for (int round = 0; round < (stress ? 32 : 2); ++round) {
            btTriangleMesh irregular;
            for (int i = 0; i < 256; ++i) {
                const auto a = position();
                const auto b = a + position() * 0.1f;
                irregular.addTriangle(a, b, i % 11 ? a + position() * 0.1f : b);
            }
            irregular.setScaling(btVector3(0.6f, 1.25f, 2));
            btBvhTriangleMeshShape tree(&irregular, true);
            BruteTriangleMeshShape reference(&irregular);
            for (int i = 0; i < 128; ++i) {
                const auto center = position();
                const btVector3 half(extent(random), 0.5f, 0.25f);
                compareQuery(tree, reference, center - half, center + half);
            }
        }
        for (int i = 0; i < iterations; ++i) {
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(btVector3(btScalar((i % 17) - 8) * btScalar(0.7),
                                          btScalar((i % 13) - 6) * btScalar(0.8), btScalar(0)));
            transform.setRotation(btQuaternion(btVector3(1, 2, 3).normalized(), btScalar(i % 19) * btScalar(0.13)));
            btVector3 lo, hi;
            box.getAabb(transform, lo, hi);
            compareQuery(quantized, brute, lo, hi);

            const btVector3 randomCenter(btScalar(coordinate(random)), btScalar(coordinate(random)), btScalar(0));
            const btScalar radius = btScalar(extent(random));
            const btVector3 randomExtent(radius, radius, btScalar(0));
            compareQuery(quantized, brute, randomCenter - randomExtent, randomCenter + randomExtent);
        }

        btBvhTriangleMeshShape unquantized(mesh.get(), false);
        require(!unquantized.isAabbDefinitelyOutsideBvh(btVector3(100, 0, 0), btVector3(101, 1, 1)),
                "unquantized fallback unexpectedly rejected a query");
        compareQuery(unquantized, brute, btVector3(-1, -1, -0.01), btVector3(1, 1, 0.01), false);
        quantized.getOptimizedBvh()->setTraversalMode(btQuantizedBvh::TRAVERSAL_RECURSIVE);
        require(!quantized.isAabbDefinitelyOutsideBvh(btVector3(100, 0, 0), btVector3(101, 1, 1)),
                "recursive traversal fallback unexpectedly rejected a query");
        compareQuery(quantized, brute, btVector3(-1, -1, -0.01), btVector3(1, 1, 0.01), false);
    }

    struct ContactScene {
        btDefaultCollisionConfiguration configuration;
        btCollisionDispatcher dispatcher{&configuration};
        btDbvtBroadphase broadphase;
        btCollisionWorld world{&dispatcher, &broadphase, &configuration};
        std::unique_ptr<btTriangleMesh> mesh{makeMesh()};
        btBvhTriangleMeshShape bvh{mesh.get(), true};
        StockQuantizedMeshShape stock{mesh.get()};
        btBoxShape box{btVector3(btScalar(0.35), btScalar(0.25), btScalar(0.4))};
        btCollisionObject terrain;
        btCollisionObject convex;

        ContactScene() {
            terrain.setCollisionShape(&bvh);
            terrain.setCollisionFlags(btCollisionObject::CF_STATIC_OBJECT |
                                      btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK);
            convex.setCollisionShape(&box);
            convex.setCollisionFlags(btCollisionObject::CF_CUSTOM_MATERIAL_CALLBACK);
            world.addCollisionObject(&terrain);
            world.addCollisionObject(&convex);
        }
        ~ContactScene() {
            world.removeCollisionObject(&convex);
            world.removeCollisionObject(&terrain);
        }
        void place(const btVector3 &p, btScalar angle) {
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(p);
            transform.setRotation(btQuaternion(btVector3(1, 1, 0).normalized(), angle));
            convex.setWorldTransform(transform);
            world.updateSingleAabb(&convex);
            world.performDiscreteCollisionDetection();
        }
        int contacts() const {
            int count = 0;
            for (int i = 0; i < dispatcher.getNumManifolds(); ++i)
                count += dispatcher.getManifoldByIndexInternal(i)->getNumContacts();
            return count;
        }
    };

    void runLifecycle() {
        const ContactAddedCallback previousCallback = gContactAddedCallback;
        gContactAddedCallback = recordMaterialCallback;
        ContactScene optimized, reference;
        // The reference uses the same quantized tree through stock virtual dispatch.
        reference.terrain.setCollisionShape(&reference.stock);
        const btVector3 positions[] = {btVector3(btScalar(4.5), 0, btScalar(0.35)),
                                       btVector3(100, 0, 0),
                                       btVector3(100, 0, 0),
                                       btVector3(btScalar(4.5), 0, btScalar(0.35)),
                                       btVector3(0, 0, btScalar(0.35)),
                                       btVector3(100, -5, 3),
                                       btVector3(btScalar(4.5), 0, btScalar(0.35))};
        for (std::size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); ++i) {
            const btScalar angle = btScalar(i) * btScalar(0.17);
            const int callbacksBefore = g_materialCallbacks;
            const int stockCallsBefore = reference.stock.processCalls();
            bt282EnableBvhReject(true);
            optimized.place(positions[i], angle);
            const int rejects = bt282BvhRejects();
            const int optimizedCallbacks = g_materialCallbacks - callbacksBefore;
            reference.place(positions[i], angle);
            require(bt282BvhRejects() == rejects, "derived mesh used the stock shortcut");
            require(optimized.dispatcher.getNumManifolds() == reference.dispatcher.getNumManifolds(), "manifold counts differ");
            const int referenceCallbacks = g_materialCallbacks - callbacksBefore - optimizedCallbacks;
            require(optimized.contacts() == reference.contacts(), "warmed separation/recontact contact count differs");
            require(optimizedCallbacks == referenceCallbacks, "material callback count differs");
            if (i == 0 || i == 3 || i == 6)
                require(optimized.contacts() > 0, "contact/recontact fixture did not produce a contact");
            if (i == 4)
                require(optimized.contacts() == 0, "interior mesh hole unexpectedly produced a contact");
            if (i == 4) {
                require(rejects == 1, "interior hole did not bypass triangle processing");
                btVector3 queryMin, queryMax;
                optimized.box.getAabb(optimized.convex.getWorldTransform(), queryMin, queryMax);
                const btScalar margin = optimized.bvh.getMargin();
                const btVector3 extra(margin, margin, margin);
                queryMin -= extra;
                queryMax += extra;
                require(optimized.bvh.isAabbDefinitelyOutsideBvh(queryMin, queryMax),
                        "lifecycle hole query did not activate the reject predicate");
                require(optimized.world.getPairCache()->getNumOverlappingPairs() > 0,
                        "interior hole fixture lost its broadphase overlap");
                require(reference.stock.processCalls() > stockCallsBefore,
                        "derived quantized shape override was skipped");
            }
            for (int m = 0; m < optimized.dispatcher.getNumManifolds(); ++m) {
                const btPersistentManifold *actual = optimized.dispatcher.getManifoldByIndexInternal(m);
                const btPersistentManifold *expected = reference.dispatcher.getManifoldByIndexInternal(m);
                require(actual->getNumContacts() == expected->getNumContacts(), "manifold size differs");
                for (int p = 0; p < actual->getNumContacts(); ++p) {
                    const btManifoldPoint &a = actual->getContactPoint(p);
                    const btManifoldPoint &b = expected->getContactPoint(p);
                    require(a.getDistance() == b.getDistance() && a.getLifeTime() == b.getLifeTime(),
                            "contact distance or lifetime differs");
                }
            }
        }
        require(g_materialCallbacks > 0, "contact callback fixture did not invoke callbacks");
        gContactAddedCallback = previousCallback;
    }

    void runBench() {
        constexpr int iterations = 10000;
        for (bool hole: {true, false}) {
            ContactScene scene;
            scene.place(btVector3(hole ? 0 : 4.5f, 0, 0.35f), 0);
            require((scene.contacts() == 0) == hole, "unexpected benchmark contacts");
            std::vector<double> samples[2];
            for (int round = 0; round < 8; ++round) {
                for (int trial = 0; trial < 2; ++trial) {
                    const int enabled = (trial + round) % 2;
                    bt282EnableBvhReject(enabled);
                    const auto begin = std::chrono::steady_clock::now();
                    for (int i = 0; i < iterations; ++i)
                        scene.dispatcher.dispatchAllCollisionPairs(scene.world.getPairCache(), scene.world.getDispatchInfo(), &scene.dispatcher);
                    const double ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - begin).count() / iterations;
                    require(bt282BvhRejects() == (hole && enabled ? iterations : 0), "benchmark activation mismatch");
                    if (round) samples[enabled].push_back(ns);
                }
            }
            for (auto &v: samples) std::sort(v.begin(), v.end());
            std::printf("%s stock=%.2f reject=%.2f ns/dispatch\n", hole ? "hole" : "contact", samples[0][3], samples[1][3]);
        }
    }

}// namespace

int main(int argc, char **argv) {
#ifndef BULLET282_TEST_BVH_REJECT
    std::fprintf(stderr, "bvh_reject requires BULLET282_TEST_BVH_REJECT\n");
    return 2;
#endif
    if (argc > 2) return 2;
    const std::string mode = argc == 2 ? argv[1] : "";
    if (!mode.empty() && mode != "--stress" && mode != "--bench") {
        std::fprintf(stderr, "usage: bvh_reject [--stress|--bench]\n");
        return 2;
    }
    if (mode == "--bench") {
        runBench();
        return 0;
    }
    runQueries(mode == "--stress");
    runLifecycle();
    return 0;
}
