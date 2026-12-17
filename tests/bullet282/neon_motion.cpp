#include "btBulletDynamicsCommon.h"
#include "BulletDynamics/Dynamics/btRigidBody.h"
#include "LinearMath/btTransformUtil.h"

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

#if defined(BULLET282_TEST_NEON_MOTION) && defined(BULLET282_NEON_MOTION) && \
        !defined(BT_USE_DOUBLE_PRECISION) && (defined(__ARM_NEON) || defined(__ARM_NEON__))
extern unsigned bt282NeonDampingHits();
extern unsigned bt282NeonIntegrationHits();
extern unsigned bt282NeonPredictionHits();
#define TEST_HAS_NEON_MOTION 1
#endif

namespace {
    using Clock = std::chrono::steady_clock;

    void require(bool ok, const char *message) {
        if (!ok) {
            std::fprintf(stderr, "neon_motion: %s\n", message);
            std::abort();
        }
    }

    bool sameBits(btScalar a, btScalar b) {
        return std::memcmp(&a, &b, sizeof(btScalar)) == 0;
    }

    bool sameVector(const btVector3 &a, const btVector3 &b) {
        return sameBits(a.x(), b.x()) && sameBits(a.y(), b.y()) && sameBits(a.z(), b.z()) &&
               sameBits(a[3], b[3]);
    }

    bool sameTransform(const btTransform &a, const btTransform &b) {
        if (!sameVector(a.getOrigin(), b.getOrigin())) return false;
        for (int row = 0; row < 3; ++row)
            for (int col = 0; col < 3; ++col)
                if (!sameBits(a.getBasis()[row][col], b.getBasis()[row][col])) return false;
        return true;
    }

    struct BodyFixture {
        btSphereShape shape{btScalar(0.5)};
        btDefaultMotionState motion;
        btRigidBody body;

        BodyFixture()
            : body(btRigidBody::btRigidBodyConstructionInfo(btScalar(1), &motion, &shape,
                                                            btVector3(btScalar(1), btScalar(1), btScalar(1)))) {}
    };

    void dampingCase(const btVector3 &linear, const btVector3 &angular, btScalar linearDamping,
                     btScalar angularDamping, btScalar step) {
        BodyFixture fixture;
        fixture.body.setDamping(linearDamping, angularDamping);
        fixture.body.setLinearVelocity(linear);
        fixture.body.setAngularVelocity(angular);
        // Keep the original Bullet 2.82 operator sequence as the independent oracle.
        btVector3 expectedLinear = linear;
        btVector3 expectedAngular = angular;
        expectedLinear *= btPow(btScalar(1) - fixture.body.getLinearDamping(), step);
        expectedAngular *= btPow(btScalar(1) - fixture.body.getAngularDamping(), step);
        fixture.body.applyDamping(step);
        if (!sameVector(fixture.body.getLinearVelocity(), expectedLinear)) {
            const btVector3 &actual = fixture.body.getLinearVelocity();
            std::fprintf(stderr,
                         "linear damping mismatch: step=%a damping=%a input=(%a,%a,%a,%a) expected=(%a,%a,%a,%a) actual=(%a,%a,%a,%a)\n",
                         double(step), double(fixture.body.getLinearDamping()), double(linear.x()), double(linear.y()),
                         double(linear.z()), double(linear[3]), double(expectedLinear.x()), double(expectedLinear.y()),
                         double(expectedLinear.z()), double(expectedLinear[3]), double(actual.x()), double(actual.y()),
                         double(actual.z()), double(actual[3]));
            require(false, "linear damping differs bitwise from original operator sequence");
        }
        require(sameVector(fixture.body.getAngularVelocity(), expectedAngular), "angular damping differs bitwise");
    }

    void predictionCase(const btVector3 &origin, const btVector3 &linear, const btVector3 &angular,
                        btScalar step) {
        BodyFixture fixture;
        btTransform initial;
        initial.setIdentity();
        initial.setOrigin(origin);
        fixture.body.setCenterOfMassTransform(initial);
        fixture.body.setLinearVelocity(linear);
        fixture.body.setAngularVelocity(angular);
        btTransform expected, actual;
        btTransformUtil::integrateTransform(initial, linear, angular, step, expected);
        fixture.body.predictIntegratedTransform(step, actual);
        require(sameTransform(actual, expected), "predicted transform differs bitwise");
    }

    void velocityIntegrationCase(const btVector3 &linear, const btVector3 &force, btScalar inverseMass,
                                 btScalar step) {
        BodyFixture fixture;
        fixture.body.setMassProps(btScalar(1) / inverseMass, btVector3(1, 1, 1));
        fixture.body.setLinearVelocity(linear);
        fixture.body.applyCentralForce(force);
        const btVector3 expected = linear + force * (fixture.body.getInvMass() * step);
        fixture.body.integrateVelocities(step);
        require(sameVector(fixture.body.getLinearVelocity(), expected), "velocity integration differs bitwise");
    }

    void hitAndRandomDifferential(unsigned seed = 0x60b221u) {
        std::mt19937 generator(seed);
        std::uniform_real_distribution<float> values(-10000.0f, 10000.0f);
        std::uniform_real_distribution<float> unit(0.0f, 1.0f);
        for (int i = 0; i < 4096; ++i) {
            const btVector3 linear(values(generator), values(generator), values(generator));
            const btVector3 angular(values(generator), values(generator), values(generator));
            const btVector3 origin(values(generator), values(generator), values(generator));
            const btScalar ld = unit(generator), ad = unit(generator), step = unit(generator) * btScalar(0.25);
            dampingCase(linear, angular, ld, ad, step);
            predictionCase(origin, linear, angular, step);
            velocityIntegrationCase(linear, btVector3(values(generator), values(generator), values(generator)),
                                    btScalar(0.01) + unit(generator) * btScalar(20), step);
        }
#ifdef TEST_HAS_NEON_MOTION
        require(bt282NeonDampingHits() >= 8192, "NEON damping kernel did not execute");
        require(bt282NeonIntegrationHits() >= 4096, "NEON integration kernel did not execute");
        require(bt282NeonPredictionHits() >= 4096, "NEON prediction kernel did not execute");
#endif
    }

    void adversarialInputs() {
        const btScalar tiny = std::numeric_limits<btScalar>::denorm_min();
        const btScalar huge = std::numeric_limits<btScalar>::max() * btScalar(0.25);
        const btScalar inf = std::numeric_limits<btScalar>::infinity();
        const btScalar nan = std::numeric_limits<btScalar>::quiet_NaN();
        const btVector3 cases[] = {
                btVector3(btScalar(0), btScalar(-0.0), tiny),
                btVector3(huge, -huge, std::numeric_limits<btScalar>::min()),
                btVector3(inf, -inf, btScalar(1)),
                btVector3(nan, btScalar(3), -nan),
        };
        for (const btVector3 &value: cases) {
            dampingCase(value, value, btScalar(0), btScalar(1), btScalar(1));
            predictionCase(value, value, btVector3(0, 0, 0), btScalar(0));
        }
        btVector3 paddedLinear(1, -2, 3), paddedAngular(-4, 5, -6), paddedOrigin(7, 8, 9);
        paddedLinear[3] = btScalar(-13.25);
        paddedAngular[3] = btScalar(6.5);
        paddedOrigin[3] = btScalar(0.125);
        dampingCase(paddedLinear, paddedAngular, btScalar(0.25), btScalar(0.75), btScalar(0.5));
        predictionCase(paddedOrigin, paddedLinear, paddedAngular, btScalar(0.125));
        dampingCase(btVector3(1, -1, 0.5), btVector3(-0.25, 0.75, 2), 0, 1, 0.5);
        predictionCase(btVector3(1, 2, 3), btVector3(-4, 5, -6), btVector3(0.001, 0, 0), -0.25);
    }

    void benchmark() {
        constexpr int count = 512;
        constexpr int iterations = 20000;
        std::vector<std::unique_ptr<BodyFixture>> bodies;
        bodies.reserve(count);
        for (int i = 0; i < count; ++i) {
            bodies.emplace_back(new BodyFixture);
            bodies.back()->body.setDamping(btScalar(0.01), btScalar(0.02));
            bodies.back()->body.setLinearVelocity(btVector3(1 + i, 2 - i, 0.5));
            bodies.back()->body.setAngularVelocity(btVector3(0.25, 0.5, -0.75));
        }
        const auto begin = Clock::now();
        for (int iter = 0; iter < iterations; ++iter)
            for (auto &fixture: bodies) fixture->body.applyDamping(btScalar(1.0 / 60.0));
        const double elapsed = std::chrono::duration<double, std::milli>(Clock::now() - begin).count();
        std::printf("neon_motion bench: %d bodies x %d damping calls: %.3f ms\n", count, iterations, elapsed);
    }
}// namespace

int main(int argc, char **argv) {
    bool stress = false;
    bool bench = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--stress") == 0) stress = true;
        else if (std::strcmp(argv[i], "--bench") == 0)
            bench = true;
        else {
            std::fprintf(stderr, "usage: %s [--stress] [--bench]\n", argv[0]);
            return 2;
        }
    }
    hitAndRandomDifferential();
    adversarialInputs();
    if (stress) {
        for (int i = 0; i < 8; ++i) hitAndRandomDifferential(0x60b222u + i);
    }
    if (bench) benchmark();
    return 0;
}
