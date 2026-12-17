#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>

#include "BulletCollision/CollisionShapes/btBoxShape.h"
#include "BulletCollision/CollisionShapes/btCompoundShape.h"

extern "C" void bt282ResetCompoundInertiaFastPathHits();
extern "C" unsigned long long bt282GetCompoundInertiaFastPathHits();

namespace {

    using Clock = std::chrono::steady_clock;

    btVector3 referenceInertia(const btCompoundShape &shape, btScalar mass) {
        btTransform identity;
        identity.setIdentity();
        btVector3 aabbMin, aabbMax;
        shape.getAabb(identity, aabbMin, aabbMax);
        const btVector3 halfExtents = (aabbMax - aabbMin) * btScalar(0.5);
        const btScalar lx = btScalar(2.) * halfExtents.x();
        const btScalar ly = btScalar(2.) * halfExtents.y();
        const btScalar lz = btScalar(2.) * halfExtents.z();
        btVector3 inertia;
        inertia[0] = mass / btScalar(12.0) * (ly * ly + lz * lz);
        inertia[1] = mass / btScalar(12.0) * (lx * lx + lz * lz);
        inertia[2] = mass / btScalar(12.0) * (lx * lx + ly * ly);
        return inertia;
    }

    bool equal(const btVector3 &a, const btVector3 &b) {
        return a.x() == b.x() && a.y() == b.y() && a.z() == b.z();
    }

    bool check(btCompoundShape &shape, btScalar mass, const char *label) {
        const btVector3 expected = referenceInertia(shape, mass);
        btVector3 actual;
        shape.calculateLocalInertia(mass, actual);
        if (!equal(expected, actual)) {
            std::fprintf(stderr, "%s inertia mismatch: expected (%g,%g,%g), got (%g,%g,%g)\n", label,
                         double(expected.x()), double(expected.y()), double(expected.z()),
                         double(actual.x()), double(actual.y()), double(actual.z()));
            return false;
        }
        return true;
    }

    class DerivedCompound : public btCompoundShape {
    public:
        mutable int aabbCalls = 0;

        void getAabb(const btTransform &, btVector3 &minimum, btVector3 &maximum) const override {
            ++aabbCalls;
            minimum.setValue(-2, -3, -4);
            maximum.setValue(2, 3, 4);
        }
    };

    unsigned int next(unsigned int &state) {
        state = state * 1664525u + 1013904223u;
        return state;
    }

    bool runDifferential(bool stress) {
        const int count = stress ? 20000 : 512;
        unsigned int state = 0x68c282u;
        btBoxShape boxA(btVector3(btScalar(0.125), btScalar(0.75), btScalar(1.5)));
        btBoxShape boxB(btVector3(btScalar(2.25), btScalar(0.375), btScalar(0.875)));

        btCompoundShape empty(false);
        empty.setMargin(btScalar(0.125));
        if (!check(empty, btScalar(3.75), "empty-with-margin")) return false;

        for (int i = 0; i < count; ++i) {
            btCompoundShape compound(false);
            compound.setMargin(btScalar(int(next(state) % 31) - 8) / btScalar(64));
            const int children = stress ? int(next(state) % 9) : i % 9;
            for (int child = 0; child < children; ++child) {
                const btScalar x = btScalar(int(next(state) % 257) - 128) / btScalar(16);
                const btScalar y = btScalar(int(next(state) % 257) - 128) / btScalar(16);
                const btScalar z = btScalar(int(next(state) % 257) - 128) / btScalar(16);
                btTransform transform;
                transform.setIdentity();
                transform.setOrigin(btVector3(x, y, z));
                compound.addChildShape(transform, (child & 1) ? &boxA : &boxB);
            }
            if (!check(compound, btScalar(0.25) + btScalar(i % 23), "compound")) return false;
        }

        DerivedCompound derived;
        derived.setMargin(btScalar(0.375));
        if (!check(derived, btScalar(2.5), "derived-override") || derived.aabbCalls != 2) {
            std::fprintf(stderr, "derived getAabb override was not preserved (calls=%d)\n", derived.aabbCalls);
            return false;
        }

        btCompoundShape hit(false);
        hit.addChildShape(btTransform::getIdentity(), &boxA);
        bt282ResetCompoundInertiaFastPathHits();
        btVector3 inertia;
        hit.calculateLocalInertia(btScalar(1), inertia);
        if (!bt282GetCompoundInertiaFastPathHits()) {
            std::fprintf(stderr, "identity inertia fast path was not hit\n");
            return false;
        }
        std::printf("differential cases: %d; fast-path hits: %llu\n", count + 1,
                    bt282GetCompoundInertiaFastPathHits());
        return true;
    }

    void runBench() {
        btBoxShape box(btVector3(btScalar(0.5), btScalar(1.25), btScalar(0.75)));
        btCompoundShape compound(false);
        for (int i = 0; i < 8; ++i) {
            btTransform transform;
            transform.setIdentity();
            transform.setOrigin(btVector3(btScalar(i) / btScalar(3), btScalar(i % 3), -btScalar(i)));
            compound.addChildShape(transform, &box);
        }

        const int iterations = 2000000;
        volatile btScalar sink = 0;
        btVector3 inertia;
        const auto referenceStart = Clock::now();
        for (int i = 0; i < iterations; ++i) {
            inertia = referenceInertia(compound, btScalar(i % 17 + 1));
            sink = sink + inertia.x();
        }
        const auto referenceEnd = Clock::now();
        const auto optimizedStart = Clock::now();
        for (int i = 0; i < iterations; ++i) {
            compound.calculateLocalInertia(btScalar(i % 17 + 1), inertia);
            sink = sink + inertia.x();
        }
        const auto optimizedEnd = Clock::now();
        const double referenceNs = double(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                  referenceEnd - referenceStart)
                                                  .count()) /
                                   iterations;
        const double optimizedNs = double(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                                  optimizedEnd - optimizedStart)
                                                  .count()) /
                                   iterations;
        std::printf("reference_ns=%.2f optimized_ns=%.2f speedup=%.3fx sink=%g\n", referenceNs,
                    optimizedNs, referenceNs / optimizedNs, double(sink));
    }

}// namespace

int main(int argc, char **argv) {
    const bool stress = argc == 2 && std::strcmp(argv[1], "--stress") == 0;
    const bool bench = argc == 2 && std::strcmp(argv[1], "--bench") == 0;
    if (argc > 2 || (argc == 2 && !stress && !bench)) {
        std::fprintf(stderr, "usage: compound_inertia [--stress|--bench]\n");
        return 2;
    }
    if (bench) {
        runBench();
        return 0;
    }
    return runDifferential(stress) ? 0 : 1;
}
