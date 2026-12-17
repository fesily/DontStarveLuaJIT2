#include "BulletDynamics/Dynamics/btRigidBody.h"
#include "LinearMath/btTransformUtil.h"

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <random>

#ifdef BULLET282_DAMPING_CACHE
extern unsigned bt282DampingCacheHits();
#endif
#ifdef BULLET282_ZERO_ANGULAR
extern unsigned bt282ZeroAngularHits();
#endif

namespace {

    void require(bool condition, const char *message) {
        if (!condition) {
            std::cerr << message << '\n';
            std::exit(1);
        }
    }

    bool sameBytes(const btScalar *left, const btScalar *right, std::size_t count) {
        return std::memcmp(left, right, count * sizeof(btScalar)) == 0;
    }

    bool sameBasisBytes(const btMatrix3x3 &left, const btMatrix3x3 &right) {
        for (int row = 0; row != 3; ++row) {
            if (!sameBytes(&left[row][0], &right[row][0], 3)) return false;
        }
        return true;
    }

    btRigidBody makeBody(const btTransform &transform, btScalar linearDamping,
                         btScalar angularDamping, bool additionalDamping = false) {
        btRigidBody::btRigidBodyConstructionInfo info(
                btScalar(1), nullptr, nullptr, btVector3(1, 1, 1));
        info.m_startWorldTransform = transform;
        info.m_linearDamping = linearDamping;
        info.m_angularDamping = angularDamping;
        info.m_additionalDamping = additionalDamping;
        return btRigidBody(info);
    }

    void checkTransform(const btTransform &actual, const btTransform &expected) {
        require(sameBytes(&actual.getOrigin()[0], &expected.getOrigin()[0], 3),
                "origin differs byte-for-byte from integrateTransform");
        require(sameBasisBytes(actual.getBasis(), expected.getBasis()),
                "stored rotation matrix differs byte-for-byte from integrateTransform");
    }

    void referenceDamping(btVector3 &linear, btVector3 &angular, btScalar linearDamping,
                          btScalar angularDamping, btScalar step, bool additional) {
        linear *= btPow(btScalar(1) - linearDamping, step);
        angular *= btPow(btScalar(1) - angularDamping, step);
        if (!additional) return;

        constexpr btScalar linearThresholdSqr = btScalar(0.01);
        constexpr btScalar angularThresholdSqr = btScalar(0.01);
        constexpr btScalar additionalFactor = btScalar(0.005);
        if (angular.length2() < angularThresholdSqr && linear.length2() < linearThresholdSqr) {
            angular *= additionalFactor;
            linear *= additionalFactor;
        }
        const btScalar speed = linear.length();
        if (speed < linearDamping) {
            constexpr btScalar dampVelocity = btScalar(0.005);
            if (speed > dampVelocity) linear -= linear.normalized() * dampVelocity;
            else
                linear.setValue(0, 0, 0);
        }
        const btScalar angularSpeed = angular.length();
        if (angularSpeed < angularDamping) {
            constexpr btScalar dampVelocity = btScalar(0.005);
            if (angularSpeed > dampVelocity) angular -= angular.normalized() * dampVelocity;
            else
                angular.setValue(0, 0, 0);
        }
    }

    void checkDamping(const btVector3 &linear, const btVector3 &angular,
                      btScalar linearDamping, btScalar angularDamping,
                      btScalar step, bool additional) {
        btTransform identity;
        identity.setIdentity();
        btRigidBody body = makeBody(identity, linearDamping, angularDamping, additional);
        body.setLinearVelocity(linear);
        body.setAngularVelocity(angular);
        body.applyDamping(step);

        btVector3 expectedLinear = linear;
        btVector3 expectedAngular = angular;
        referenceDamping(expectedLinear, expectedAngular, linearDamping, angularDamping,
                         step, additional);
        require(sameBytes(&body.getLinearVelocity()[0], &expectedLinear[0], 3),
                "linear velocity scalar bytes differ from btPow reference");
        require(sameBytes(&body.getAngularVelocity()[0], &expectedAngular[0], 3),
                "angular velocity scalar bytes differ from btPow reference");
    }

    void checkPrediction(const btTransform &start, const btVector3 &linear,
                         const btVector3 &angular, btScalar step) {
        btRigidBody body = makeBody(start, 0, 0);
        body.setLinearVelocity(linear);
        body.setAngularVelocity(angular);
        btTransform actual;
        btTransform expected;
        body.predictIntegratedTransform(step, actual);
        btTransformUtil::integrateTransform(start, linear, angular, step, expected);
        checkTransform(actual, expected);
    }

    btQuaternion axisAngle(const btVector3 &axis, btScalar angle) {
        btVector3 normalized = axis;
        normalized.normalize();
        btQuaternion result(normalized, angle);
        result.normalize();
        return result;
    }

}// namespace

int main() {
    const btScalar steps[] = {btScalar(1.0 / 240.0), btScalar(1.0 / 60.0),
                              btScalar(0.25), btScalar(1.0)};
    const btScalar dampings[] = {btScalar(0), btScalar(0.025), btScalar(0.2),
                                 btScalar(0.75), btScalar(1)};
    for (btScalar step: steps) {
        for (btScalar damping: dampings) {
            checkDamping(btVector3(1.25, -0.75, 0.125),
                         btVector3(-0.5, 2.0, 0.25), damping,
                         btScalar(1) - damping, step, false);
        }
    }
    checkDamping(btVector3(1, 2, 3), btVector3(-1, 0.5, 2),
                 btScalar(0), btScalar(0), btScalar(1.0 / 60.0), false);
    // Repeated identical nonzero parameters must exercise the cached damping factor.
#ifdef BULLET282_DAMPING_CACHE
    const unsigned dampingHitsBefore = bt282DampingCacheHits();
#endif
    for (int repeat = 0; repeat != 2; ++repeat) {
        checkDamping(btVector3(1.25, -0.75, 0.125), btVector3(-0.5, 2.0, 0.25),
                     btScalar(0.2), btScalar(0.35), btScalar(1.0 / 60.0), false);
    }
#ifdef BULLET282_DAMPING_CACHE
    require(bt282DampingCacheHits() == dampingHitsBefore + 2,
            "expected one hit per channel for repeated nonzero parameters");
#endif
    checkDamping(btVector3(1, 2, 3), btVector3(-1, 0.5, 2),
                 btScalar(0.2), btScalar(0.35), btScalar(1.0 / 30.0), false);
    checkDamping(btVector3(0.001, -0.002, 0.003), btVector3(0.002, 0.001, -0.001),
                 btScalar(0.1), btScalar(0.2), btScalar(1.0 / 60.0), true);

    btTransform identity;
    identity.setIdentity();
    const btVector3 zero(0, 0, 0);
    const btVector3 negativeZero(-btScalar(0), btScalar(0), -btScalar(0));
    const btVector3 tiny(btScalar(1e-12), btScalar(-2e-12), btScalar(3e-12));
    checkPrediction(identity, btVector3(1, 2, -3), zero, btScalar(1.0 / 60.0));
    checkPrediction(identity, zero, zero, btScalar(0));
    checkPrediction(identity, zero, zero, btScalar(2));
    checkPrediction(identity, zero, negativeZero, btScalar(1.0 / 60.0));
    checkPrediction(identity, zero, tiny, btScalar(1.0 / 60.0));
    checkPrediction(identity, zero, btVector3(-btScalar(0), -btScalar(0), -btScalar(0)),
                    btScalar(1.0 / 60.0));
    checkPrediction(identity, btVector3(1, 2, -3), btVector3(0.1, 0.2, 0.3),
                    btScalar(0.25));

    // Deliberately non-unit input quaternion exercises the transform's stored basis.
    btTransform nonUnit(btQuaternion(btScalar(0.2), btScalar(-0.3), btScalar(0.1),
                                     btScalar(0.8)),
                        btVector3(3, -2, 1));
    checkPrediction(nonUnit, btVector3(-0.25, 1.5, 0.75),
                    btVector3(0.001, -0.002, 0.0005), btScalar(0.125));

    std::mt19937 rng(0x282u);
    std::uniform_real_distribution<float> unit(-1.0f, 1.0f);
    for (int i = 0; i != 256; ++i) {
        btVector3 axis(unit(rng), unit(rng), unit(rng));
        if (axis.length2() < btScalar(0.01)) axis.setValue(1, 0, 0);
        const btTransform pose(axisAngle(axis, btScalar(unit(rng) * 3.0f)),
                               btVector3(unit(rng) * 10, unit(rng) * 10,
                                         unit(rng) * 10));
        const btVector3 linear(unit(rng) * 8, unit(rng) * 8, unit(rng) * 8);
        const btVector3 angular(unit(rng) * 2, unit(rng) * 2, unit(rng) * 2);
        checkPrediction(pose, linear, angular, steps[i % 4]);
        checkPrediction(pose, linear, zero, steps[i % 4]);
    }

#ifdef BULLET282_ZERO_ANGULAR
    require(bt282ZeroAngularHits() == 1, "only the canonical identity case should skip rotation");
#endif
    return 0;
}
