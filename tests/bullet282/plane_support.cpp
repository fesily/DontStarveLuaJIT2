#include "BulletCollision/CollisionDispatch/btCollisionDispatcher.h"
#include "BulletCollision/CollisionDispatch/btCollisionObject.h"
#include "BulletCollision/CollisionDispatch/btCollisionObjectWrapper.h"
#include "BulletCollision/CollisionDispatch/btConvexPlaneCollisionAlgorithm.h"
#include "BulletCollision/CollisionDispatch/btDefaultCollisionConfiguration.h"
#include "BulletCollision/CollisionDispatch/btManifoldResult.h"
#include "BulletCollision/CollisionShapes/btCapsuleShape.h"
#include "BulletCollision/CollisionShapes/btSphereShape.h"
#include "BulletCollision/CollisionShapes/btStaticPlaneShape.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>

extern void bt282EnablePlaneContacts(bool enabled);
extern int bt282PlaneSupportCalls();

namespace {

    struct Contact {
        btVector3 normal;
        btVector3 point;
        btScalar depth;
    };

    class RecordingResult final : public btManifoldResult {
    public:
        using btManifoldResult::btManifoldResult;
        std::vector<Contact> contacts;

        void addContactPoint(const btVector3 &normal, const btVector3 &point,
                             btScalar depth) override {
            contacts.push_back({normal, point, depth});
        }
    };

    class CustomCapsule final : public btCapsuleShape {
    public:
        CustomCapsule(btScalar radius, btScalar height) : btCapsuleShape(radius, height) {}

        btVector3 localGetSupportingVertex(const btVector3 &direction) const override {
            return btCapsuleShape::localGetSupportingVertex(direction) + btVector3(0, btScalar(0.125), 0);
        }
    };

    struct Case {
        btScalar radius = btScalar(0.5);
        btScalar height = btScalar(1);
        btVector3 scaling{1, 1, 1};
        btScalar margin = btScalar(0.04);
        btVector3 planeNormal{0, 1, 0};
        btScalar planeConstant = btScalar(10);
        btTransform planeTransform;
        btTransform convexTransform;
        bool capsule = false;
        bool custom = false;
        bool swapped = false;

        Case() {
            planeTransform.setIdentity();
            convexTransform.setIdentity();
        }
    };

    bool same(const btVector3 &a, const btVector3 &b) {
        return a.x() == b.x() && a.y() == b.y() && a.z() == b.z();
    }

    bool same(const std::vector<Contact> &a, const std::vector<Contact> &b) {
        if (a.size() != b.size()) return false;
        for (std::size_t i = 0; i < a.size(); ++i) {
            if (!same(a[i].normal, b[i].normal) || !same(a[i].point, b[i].point) ||
                a[i].depth != b[i].depth)
                return false;
        }
        return true;
    }

    std::vector<Contact> collide(btCollisionDispatcher &dispatcher, Case &test,
                                 bool enabled, int &supportCalls) {
        bt282EnablePlaneContacts(enabled);
        btSphereShape sphere(test.radius);
        btCapsuleShape capsule(test.radius, test.height);
        CustomCapsule custom(test.radius, test.height);
        btConvexShape *convex = test.custom ? static_cast<btConvexShape *>(&custom)
                                            : (test.capsule ? static_cast<btConvexShape *>(&capsule)
                                                            : static_cast<btConvexShape *>(&sphere));
        convex->setLocalScaling(test.scaling);
        convex->setMargin(test.margin);
        btStaticPlaneShape plane(test.planeNormal, test.planeConstant);
        btCollisionObject convexObject, planeObject;
        convexObject.setCollisionShape(convex);
        planeObject.setCollisionShape(&plane);
        convexObject.setCollisionFlags(0);
        planeObject.setCollisionFlags(btCollisionObject::CF_STATIC_OBJECT);
        convexObject.setWorldTransform(test.convexTransform);
        planeObject.setWorldTransform(test.planeTransform);
        btCollisionObjectWrapper convexWrap(nullptr, convex, &convexObject, test.convexTransform, -1, -1);
        btCollisionObjectWrapper planeWrap(nullptr, &plane, &planeObject, test.planeTransform, -1, -1);
        const btCollisionObjectWrapper *body0 = test.swapped ? &planeWrap : &convexWrap;
        const btCollisionObjectWrapper *body1 = test.swapped ? &convexWrap : &planeWrap;
        btCollisionAlgorithmConstructionInfo ci;
        ci.m_dispatcher1 = &dispatcher;
        btConvexPlaneCollisionAlgorithm algorithm(nullptr, ci, body0, body1, test.swapped, 0, 0);
        RecordingResult result(body0, body1);
        btDispatcherInfo info;
        algorithm.processCollision(body0, body1, info, &result);
        supportCalls = bt282PlaneSupportCalls();
        return result.contacts;
    }

    bool runCase(btCollisionDispatcher &dispatcher, Case &test, const char *label) {
        int callsDisabled = -1;
        int callsEnabled = -1;
        const auto baseline = collide(dispatcher, test, false, callsDisabled);
        const auto optimized = collide(dispatcher, test, true, callsEnabled);
        if (!same(baseline, optimized)) {
            std::fprintf(stderr, "%s: raw addContactPoint arguments differ\n", label);
            return false;
        }
        const btVector3 supportDirection = (test.convexTransform.inverse() * test.planeTransform).getBasis() *
                                           -test.planeNormal.normalized();
        const bool exactAxis = supportDirection.x() == 0 && supportDirection.z() == 0 &&
                               btFabs(supportDirection.y()) == 1;
        btCapsuleShape capsule(test.radius, test.height);
        capsule.setLocalScaling(test.scaling);
        capsule.setMargin(test.margin);
        const bool eligible = !test.custom && exactAxis &&
                              (!test.capsule || (capsule.getHalfHeight() >= 0 && capsule.getRadius() >= 0));
        if (callsDisabled != 0 || callsEnabled != (eligible ? 1 : 0)) {
            std::fprintf(stderr, "%s: support calls disabled=%d enabled=%d expected=%d\n", label,
                         callsDisabled, callsEnabled, eligible ? 1 : 0);
            return false;
        }
        return true;
    }

    btQuaternion axisRotation(const btVector3 &axis, btScalar angle) {
        btVector3 normalized = axis;
        if (normalized.length2() == 0) return btQuaternion::getIdentity();
        normalized.normalize();
        return btQuaternion(normalized, angle);
    }

}// namespace

int main(int argc, char **argv) {
    const bool stress = argc > 1 && std::strcmp(argv[1], "--stress") == 0;
    btDefaultCollisionConfiguration configuration;
    btCollisionDispatcher dispatcher(&configuration);
    std::vector<Case> cases;

    // Exact local +/-Y support directions for the eligible built-in shapes.
    for (bool capsule: {false, true}) {
        for (bool swapped: {false, true}) {
            Case test;
            test.capsule = capsule;
            test.swapped = swapped;
            test.planeNormal.setValue(0, swapped ? -1 : 1, 0);
            cases.push_back(test);
        }
    }
    // Axis near misses, X/Z directions, rotations, custom support, scaling and margins.
    for (int axis = 0; axis < 3; ++axis) {
        Case test;
        test.capsule = axis != 0;
        test.planeNormal.setValue(axis == 0, axis == 1, axis == 2);
        cases.push_back(test);
    }
    {
        Case test;
        test.capsule = true;
        test.convexTransform.setRotation(axisRotation(btVector3(0, 0, 1), btScalar(0.37)));
        cases.push_back(test);
    }
    {
        Case test;
        test.planeNormal.setValue(btScalar(1e-6), btSqrt(btScalar(1) - btScalar(1e-12)), 0);
        cases.push_back(test);
    }
    for (btScalar margin: {btScalar(0), btScalar(1e-7), btScalar(0.04)}) {
        for (bool capsule: {false, true}) {
            Case test;
            test.capsule = capsule;
            test.margin = margin;
            test.planeConstant = capsule ? -test.height * btScalar(0.5) - test.radius - margin
                                         : -test.radius - margin;
            cases.push_back(test);
        }
    }
    {
        Case test;
        test.capsule = true;
        test.custom = true;
        cases.push_back(test);
    }
    for (btScalar scale: {btScalar(0.25), btScalar(1), btScalar(2)}) {
        Case test;
        test.capsule = true;
        test.scaling.setValue(scale, scale, scale);
        test.margin = scale * btScalar(0.03);
        cases.push_back(test);
    }
    {
        Case test;
        test.planeTransform.setRotation(axisRotation(btVector3(1, 0, 0), btScalar(0.5)));
        test.convexTransform.setRotation(test.planeTransform.getRotation());
        cases.push_back(test);
    }

    std::mt19937 rng(0x28251u);
    std::uniform_real_distribution<float> unit(-1.0f, 1.0f);
    std::uniform_real_distribution<float> positive(0.0f, 3.0f);
    const int randomCount = stress ? 100000 : 500;
    for (int i = 0; i < randomCount; ++i) {
        Case test;
        test.capsule = (rng() & 1u) != 0;
        test.swapped = (rng() & 1u) != 0;
        test.radius = btScalar(positive(rng));
        test.height = btScalar(positive(rng));
        test.scaling.setValue(btScalar(positive(rng) + 0.01f), btScalar(positive(rng) + 0.01f),
                              btScalar(positive(rng) + 0.01f));
        test.margin = btScalar(positive(rng) * 0.1f);
        test.planeNormal.setValue(btScalar(unit(rng)), btScalar(unit(rng)), btScalar(unit(rng)));
        if (test.planeNormal.length2() < btScalar(1e-6)) test.planeNormal.setValue(0, 1, 0);
        test.planeNormal.normalize();
        test.convexTransform.setOrigin(btVector3(btScalar(unit(rng)), btScalar(unit(rng)), btScalar(unit(rng))));
        test.convexTransform.setRotation(axisRotation(btVector3(btScalar(unit(rng)), btScalar(unit(rng)),
                                                                btScalar(unit(rng))),
                                                      btScalar(unit(rng) * SIMD_PI)));
        test.planeTransform.setOrigin(btVector3(btScalar(unit(rng)), btScalar(unit(rng)), btScalar(unit(rng))));
        test.planeTransform.setRotation(axisRotation(btVector3(btScalar(unit(rng)), btScalar(unit(rng)),
                                                               btScalar(unit(rng))),
                                                     btScalar(unit(rng) * SIMD_PI)));
        // Arbitrary rotations alone almost never exercise the specialization.
        if (i % 2 == 0) {
            test.convexTransform.setRotation(btQuaternion(btVector3(0, 1, 0), unit(rng)));
            test.planeTransform.setRotation(btQuaternion::getIdentity());
            test.planeNormal.setValue(0, i % 4 ? -1 : 1, 0);
            if (i % 8 == 0) test.planeConstant = unit(rng);
        }
        cases.push_back(test);
    }

    int hits = 0;
    for (std::size_t i = 0; i < cases.size(); ++i) {
        char label[64];
        std::snprintf(label, sizeof(label), "case-%zu", i);
        if (!runCase(dispatcher, cases[i], label)) return 1;
        hits += bt282PlaneSupportCalls();
    }
    if (hits < randomCount / 3 || hits > randomCount * 2 / 3) return 1;
    bt282EnablePlaneContacts(false);
    std::printf("plane support A/B matched for %zu cases, %d specialized (%s)\n", cases.size(), hits,
                stress ? "stress" : "standard");
    return 0;
}
