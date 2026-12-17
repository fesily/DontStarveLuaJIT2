#include "BulletDynamics/ConstraintSolver/btSequentialImpulseConstraintSolver.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <random>

#ifdef BULLET282_TEST_NEON_ROWS
extern unsigned long long bt282NeonRows();
#endif
#ifdef BULLET282_TEST_NEON_PACKETS
extern bool bt282TestPacket(btSolverConstraint *, btSolverBody *, bool, bool);
#endif

namespace {

    void require(bool condition, const char *message);

    enum class RowKind { Generic,
                         Lower,
                         Split };

    struct TestSolver : btSequentialImpulseConstraintSolver {
        std::array<unsigned long long, 3> neonCalls{};

        void verifyNeonCalls() const {
#ifdef BULLET282_TEST_NEON_ROWS
            static const char *names[] = {"generic", "lower", "split"};
            for (unsigned i = 0; i != neonCalls.size(); ++i) {
                if (neonCalls[i] == 0) {
                    std::cerr << "NEON counter did not advance for " << names[i] << " rows\n";
                    std::exit(1);
                }
            }
#endif
        }

        void run(RowKind kind, bool simd, btSolverBody &a, btSolverBody &b,
                 const btSolverConstraint &row) {
#ifdef BULLET282_TEST_NEON_ROWS
            const unsigned long long before = bt282NeonRows();
#endif
            if (kind == RowKind::Generic) {
                if (simd) resolveSingleConstraintRowGenericSIMD(a, b, row);
                else
                    resolveSingleConstraintRowGeneric(a, b, row);
            } else if (kind == RowKind::Lower) {
                if (simd) resolveSingleConstraintRowLowerLimitSIMD(a, b, row);
                else
                    resolveSingleConstraintRowLowerLimit(a, b, row);
            } else {
                if (simd) resolveSplitPenetrationSIMD(a, b, row);
                else
                    resolveSplitPenetrationImpulseCacheFriendly(a, b, row);
            }
#ifdef BULLET282_TEST_NEON_ROWS
            const unsigned long long after = bt282NeonRows();
            if (simd) {
                require(after > before, "NEON row counter did not advance for a SIMD call");
                neonCalls[static_cast<unsigned>(kind)] += after - before;
            } else {
                require(after == before, "NEON row counter advanced for a scalar call");
            }
#endif
        }
    };

    struct BodyState {
        btVector3 deltaLinear;
        btVector3 deltaAngular;
        btVector3 push;
        btVector3 turn;
    };

    struct Case {
        BodyState a;
        BodyState b;
        btSolverConstraint row;
        bool aliasBodies;
    };

    void require(bool condition, const char *message) {
        if (!condition) {
            std::cerr << message << '\n';
            std::exit(1);
        }
    }

    bool sameVector(const btVector3 &a, const btVector3 &b) {
        return std::memcmp(&a[0], &b[0], 4 * sizeof(btScalar)) == 0;
    }

    struct BodyBacking {
        btRigidBody rigidBody;

        BodyBacking()
            : rigidBody(btRigidBody::btRigidBodyConstructionInfo(
                      btScalar(1), nullptr, nullptr, btVector3(1, 1, 1))) {}
    };

    btSolverBody makeBody(const BodyState &state, BodyBacking &backing, bool fixed = false) {
        btSolverBody body;
        body.m_originalBody = fixed ? nullptr : &backing.rigidBody;
        body.m_invMass.setValue(fixed ? 0 : btScalar(0.7),
                                fixed ? 0 : btScalar(1.3),
                                fixed ? 0 : btScalar(0.4));
        body.m_linearFactor.setValue(btScalar(0.8), btScalar(1.1), btScalar(0.6));
        body.m_angularFactor.setValue(btScalar(1.2), btScalar(0.5), btScalar(0.9));
        body.internalGetDeltaLinearVelocity() = state.deltaLinear;
        body.internalGetDeltaAngularVelocity() = state.deltaAngular;
        body.internalGetPushVelocity() = state.push;
        body.internalGetTurnVelocity() = state.turn;
        return body;
    }

    BodyState snapshot(const btSolverBody &body) {
        return {body.getDeltaLinearVelocity(), body.getDeltaAngularVelocity(),
                body.getPushVelocity(), body.getTurnVelocity()};
    }

    template<typename T>
    unsigned long long bitsOf(T value) {
        static_assert(sizeof(T) <= sizeof(unsigned long long));
        unsigned long long bits = 0;
        std::memcpy(&bits, &value, sizeof(value));
        return bits;
    }

    void reportVectorMismatch(const char *context, const char *field, const btVector3 &simd,
                              const btVector3 &scalar) {
        std::cerr << context << ": " << field << " differs\n"
                  << std::setprecision(
                             std::numeric_limits<btScalar>::max_digits10);
        for (int lane = 0; lane != 4; ++lane) {
            const btScalar a = simd[lane];
            const btScalar b = scalar[lane];
            if (std::memcmp(&a, &b, sizeof(btScalar)) == 0) continue;
            std::cerr << "  lane " << lane << ": SIMD=" << a << " (0x" << std::hex
                      << bitsOf(a) << ") scalar=" << std::dec << b << " (0x" << std::hex
                      << bitsOf(b) << ") finite=" << std::dec << std::isfinite(double(a)) << '/'
                      << std::isfinite(double(b)) << '\n';
        }
    }

    void compareBodies(const btSolverBody &simd, const btSolverBody &scalar,
                       const char *context = "row comparison") {
        const BodyState a = snapshot(simd);
        const BodyState b = snapshot(scalar);
        if (!sameVector(a.deltaLinear, b.deltaLinear)) {
            reportVectorMismatch(context, "delta linear velocity", a.deltaLinear, b.deltaLinear);
            require(false, "delta linear velocity differs");
        }
        if (!sameVector(a.deltaAngular, b.deltaAngular)) {
            reportVectorMismatch(context, "delta angular velocity", a.deltaAngular, b.deltaAngular);
            require(false, "delta angular velocity differs");
        }
        if (!sameVector(a.push, b.push)) {
            reportVectorMismatch(context, "push velocity", a.push, b.push);
            require(false, "push velocity differs");
        }
        if (!sameVector(a.turn, b.turn)) {
            reportVectorMismatch(context, "turn velocity", a.turn, b.turn);
            require(false, "turn velocity differs");
        }
    }

    void runPair(TestSolver &solver, RowKind kind, const Case &testCase) {
        BodyBacking simdABacking, scalarABacking, simdBBacking, scalarBBacking;
        btSolverBody simdA = makeBody(testCase.a, simdABacking);
        btSolverBody scalarA = makeBody(testCase.a, scalarABacking);
        btSolverBody simdB = makeBody(testCase.b, simdBBacking);
        btSolverBody scalarB = makeBody(testCase.b, scalarBBacking);
        btSolverConstraint simdRow = testCase.row;
        btSolverConstraint scalarRow = testCase.row;

        if (testCase.aliasBodies) {
            solver.run(kind, true, simdA, simdA, simdRow);
            solver.run(kind, false, scalarA, scalarA, scalarRow);
        } else {
            solver.run(kind, true, simdA, simdB, simdRow);
            solver.run(kind, false, scalarA, scalarB, scalarRow);
        }

        compareBodies(simdA, scalarA, "fixed row, body A");
        if (!testCase.aliasBodies) compareBodies(simdB, scalarB, "fixed row, body B");
        require(std::memcmp(&simdRow.m_appliedImpulse, &scalarRow.m_appliedImpulse,
                            sizeof(btScalar)) == 0,
                "applied impulse differs");
        require(std::memcmp(&simdRow.m_appliedPushImpulse, &scalarRow.m_appliedPushImpulse,
                            sizeof(btScalar)) == 0,
                "push impulse differs");
    }

    btSolverConstraint makeRow(RowKind kind, std::mt19937 &rng) {
        std::uniform_real_distribution<float> unit(-1.0f, 1.0f);
        auto scalar = [&]() { return btScalar(unit(rng)); };
        btSolverConstraint row;
        std::memset(&row, 0, sizeof(row));
        row.m_contactNormal1.setValue(scalar(), scalar(), scalar());
        row.m_contactNormal2.setValue(scalar(), scalar(), scalar());
        row.m_relpos1CrossNormal.setValue(scalar(), scalar(), scalar());
        row.m_relpos2CrossNormal.setValue(scalar(), scalar(), scalar());
        row.m_angularComponentA.setValue(scalar(), scalar(), scalar());
        row.m_angularComponentB.setValue(scalar(), scalar(), scalar());
        row.m_appliedImpulse = btScalar(unit(rng) * 0.4f);
        row.m_appliedPushImpulse = btScalar(unit(rng) * 0.4f);
        row.m_friction = btScalar(0.65);
        row.m_jacDiagABInv = btScalar(0.2 + (unit(rng) + 1.0f) * 0.9f);
        row.m_rhs = scalar();
        row.m_cfm = btScalar(0.03);
        row.m_lowerLimit = btScalar(-0.35);
        row.m_upperLimit = btScalar(0.45);
        row.m_rhsPenetration = kind == RowKind::Split ? btScalar(0.6) : btScalar(0);
        row.m_solverBodyIdA = 0;
        row.m_solverBodyIdB = 1;
        return row;
    }

    BodyState randomBody(std::mt19937 &rng) {
        std::uniform_real_distribution<float> unit(-1.0f, 1.0f);
        auto vector = [&]() {
            return btVector3(btScalar(unit(rng)), btScalar(unit(rng)), btScalar(unit(rng)));
        };
        return {vector(), vector(), vector(), vector()};
    }

    Case makeCase(RowKind kind, std::mt19937 &rng, bool alias = false) {
        return {randomBody(rng), randomBody(rng), makeRow(kind, rng), alias};
    }

#ifdef BULLET282_TEST_NEON_PACKETS
    void runPackets(TestSolver &solver, unsigned long long count) {
        std::mt19937 rng(0x4a282);
        BodyBacking backing[8];
        for (unsigned long long n = 0; n < count; ++n) {
            const RowKind kind = static_cast<RowKind>(n % 3);
            const bool split = kind == RowKind::Split;
            btSolverBody bodies[8], reference[8];
            btSolverConstraint rows[4], scalar[4];
            for (int i = 0; i < 8; ++i) {
                auto state = randomBody(rng);
                state.deltaLinear[3] = i + 7;
                state.turn[3] = -i - 1;
                bodies[i] = reference[i] = makeBody(state, backing[i], (n + i) % 11 == 0);
            }
            for (int i = 0; i < 4; ++i) {
                rows[i] = makeRow(kind, rng);
                rows[i].m_solverBodyIdA = i;
                rows[i].m_solverBodyIdB = i + 4;
                scalar[i] = rows[i];
            }
            const int lane = int(n % 4);
            const bool alias = n % 13 == 0, invalid = n % 17 == 0, inactive = split && n % 7 == 0;
            if (alias) rows[lane].m_solverBodyIdB = lane;
            if (invalid) rows[lane].m_cfm = std::numeric_limits<float>::quiet_NaN();
            if (inactive) rows[lane].m_rhsPenetration = 0;
            const bool expected = !alias && !invalid && !inactive;
            require(bt282TestPacket(rows, bodies, split, kind == RowKind::Generic) == expected,
                    "unexpected packet acceptance");
            for (int i = 0; i < 4; ++i) {
                if (expected) solver.run(kind, false, reference[i], reference[i + 4], scalar[i]);
                require(bitsOf(rows[i].m_appliedImpulse) == bitsOf(scalar[i].m_appliedImpulse) &&
                                bitsOf(rows[i].m_appliedPushImpulse) == bitsOf(scalar[i].m_appliedPushImpulse),
                        "packet impulse mismatch");
                compareBodies(bodies[i], reference[i], "packet A");
                compareBodies(bodies[i + 4], reference[i + 4], "packet B");
            }
        }
    }
#endif

    void runFixedCases(TestSolver &solver) {
        std::mt19937 rng(0x282a64u);
        for (RowKind kind: {RowKind::Generic, RowKind::Lower, RowKind::Split}) {
            for (int i = 0; i != 192; ++i) {
                Case testCase = makeCase(kind, rng, i % 11 == 0);
                if (i % 13 == 0) {
                    testCase.a.deltaLinear.setValue(0, 0, 0);
                    testCase.a.deltaAngular.setValue(0, 0, 0);
                    testCase.a.push.setValue(0, 0, 0);
                    testCase.a.turn.setValue(0, 0, 0);
                }
                if (i % 7 == 0) {
                    testCase.row.m_lowerLimit = btScalar(-0.02);
                    testCase.row.m_upperLimit = btScalar(0.02);
                    testCase.row.m_appliedImpulse = i % 2 ? btScalar(-0.4) : btScalar(0.4);
                    testCase.row.m_appliedPushImpulse = i % 2 ? btScalar(-0.4) : btScalar(0.4);
                }
                runPair(solver, kind, testCase);
            }
        }

        // Fixed and dynamic solver bodies, plus distinct fourth lanes for bit checks.
        for (RowKind kind: {RowKind::Generic, RowKind::Lower, RowKind::Split}) {
            Case testCase = makeCase(kind, rng);
            testCase.a.deltaLinear[3] = btScalar(17);
            testCase.a.deltaAngular[3] = btScalar(-19);
            testCase.a.push[3] = btScalar(23);
            testCase.a.turn[3] = btScalar(-29);
            testCase.b = randomBody(rng);
            testCase.b.deltaLinear[3] = btScalar(-31);
            testCase.b.deltaAngular[3] = btScalar(37);
            testCase.b.push[3] = btScalar(-41);
            testCase.b.turn[3] = btScalar(43);
            runPair(solver, kind, testCase);

            BodyBacking simdFixedBacking, scalarFixedBacking, simdDynamicBacking,
                    scalarDynamicBacking;
            btSolverBody simdFixed = makeBody(testCase.b, simdFixedBacking, true);
            btSolverBody scalarFixed = makeBody(testCase.b, scalarFixedBacking, true);
            btSolverBody simdDynamic = makeBody(testCase.a, simdDynamicBacking);
            btSolverBody scalarDynamic = makeBody(testCase.a, scalarDynamicBacking);
            btSolverConstraint simdRow = testCase.row;
            btSolverConstraint scalarRow = testCase.row;
            simdRow.m_angularComponentB.setZero();
            scalarRow.m_angularComponentB.setZero();
            solver.run(kind, true, simdDynamic, simdFixed, simdRow);
            solver.run(kind, false, scalarDynamic, scalarFixed, scalarRow);
            compareBodies(simdDynamic, scalarDynamic);
            compareBodies(simdFixed, scalarFixed);
        }
    }

    void runClampCases(TestSolver &solver) {
        std::mt19937 rng(0x282c1a0u);
        for (RowKind kind: {RowKind::Generic, RowKind::Lower, RowKind::Split}) {
            for (int sign: {-1, 1}) {
                Case testCase = makeCase(kind, rng);
                testCase.a = {btVector3(0, 0, 0), btVector3(0, 0, 0),
                              btVector3(0, 0, 0), btVector3(0, 0, 0)};
                testCase.b = testCase.a;
                testCase.row.m_contactNormal1.setZero();
                testCase.row.m_contactNormal2.setZero();
                testCase.row.m_relpos1CrossNormal.setZero();
                testCase.row.m_relpos2CrossNormal.setZero();
                testCase.row.m_angularComponentA.setZero();
                testCase.row.m_angularComponentB.setZero();
                testCase.row.m_appliedImpulse = 0;
                testCase.row.m_appliedPushImpulse = 0;
                testCase.row.m_jacDiagABInv = 1;
                testCase.row.m_rhs = btScalar(sign);
                testCase.row.m_rhsPenetration = kind == RowKind::Split ? btScalar(sign) : 0;
                testCase.row.m_cfm = 0;
                testCase.row.m_lowerLimit = btScalar(-0.25);
                testCase.row.m_upperLimit = btScalar(0.25);
                runPair(solver, kind, testCase);
            }
        }
    }

    void runStressAccumulating(TestSolver &solver, unsigned long long iterations) {
        std::mt19937 rng(0x2825eedu);
        std::array<BodyBacking, 2> simdBacking, scalarBacking;
        std::array<BodyState, 2> initial{randomBody(rng), randomBody(rng)};
        std::array<btSolverBody, 2> simdBodies{makeBody(initial[0], simdBacking[0]),
                                               makeBody(initial[1], simdBacking[1])};
        std::array<btSolverBody, 2> scalarBodies{makeBody(initial[0], scalarBacking[0]),
                                                 makeBody(initial[1], scalarBacking[1])};
        std::array<btSolverConstraint, 3> simdRows;
        std::array<btSolverConstraint, 3> scalarRows;
        for (int i = 0; i != 3; ++i) {
            simdRows[i] = makeRow(static_cast<RowKind>(i), rng);
            scalarRows[i] = simdRows[i];
        }

        for (unsigned long long i = 0; i != iterations; ++i) {
            const RowKind kind = static_cast<RowKind>(i % 3);
            btSolverConstraint &simdRow = simdRows[static_cast<unsigned>(kind)];
            btSolverConstraint &scalarRow = scalarRows[static_cast<unsigned>(kind)];
            solver.run(kind, true, simdBodies[0], simdBodies[1], simdRow);
            solver.run(kind, false, scalarBodies[0], scalarBodies[1], scalarRow);
            char context[128];
            std::snprintf(context, sizeof(context),
                          "accumulating stress iteration=%llu kind=%u body=A",
                          i, static_cast<unsigned>(kind));
            compareBodies(simdBodies[0], scalarBodies[0], context);
            std::snprintf(context, sizeof(context),
                          "accumulating stress iteration=%llu kind=%u body=B",
                          i, static_cast<unsigned>(kind));
            compareBodies(simdBodies[1], scalarBodies[1], context);
            require(std::memcmp(&simdRow.m_appliedImpulse, &scalarRow.m_appliedImpulse,
                                sizeof(btScalar)) == 0,
                    "stress applied impulse differs");
            require(std::memcmp(&simdRow.m_appliedPushImpulse, &scalarRow.m_appliedPushImpulse,
                                sizeof(btScalar)) == 0,
                    "stress push impulse differs");
            if ((i & 255u) == 255u) {
                const RowKind next = static_cast<RowKind>(rng() % 3);
                simdRows[static_cast<unsigned>(next)] = makeRow(next, rng);
                scalarRows[static_cast<unsigned>(next)] = simdRows[static_cast<unsigned>(next)];
            }
        }
    }

    void runStress(TestSolver &solver, unsigned long long iterations) {
        std::mt19937 rng(0x2825eedu);
        std::array<BodyBacking, 2> simdBacking, scalarBacking;
        std::array<btSolverBody, 2> simdBodies, scalarBodies;
        std::array<btSolverConstraint, 3> simdRows, scalarRows;

        auto refresh = [&]() {
            for (int body = 0; body != 2; ++body) {
                const BodyState state = randomBody(rng);
                simdBodies[body] = makeBody(state, simdBacking[body]);
                scalarBodies[body] = makeBody(state, scalarBacking[body]);
            }
            for (unsigned kind = 0; kind != 3; ++kind) {
                const RowKind rowKind = static_cast<RowKind>(kind);
                simdRows[kind] = makeRow(rowKind, rng);
                scalarRows[kind] = simdRows[kind];
            }
        };
        refresh();

        for (unsigned long long i = 0; i != iterations; ++i) {
            if (i != 0 && (i & 15u) == 0) refresh();
            const RowKind kind = static_cast<RowKind>(i % 3);
            btSolverConstraint &simdRow = simdRows[static_cast<unsigned>(kind)];
            btSolverConstraint &scalarRow = scalarRows[static_cast<unsigned>(kind)];
            solver.run(kind, true, simdBodies[0], simdBodies[1], simdRow);
            solver.run(kind, false, scalarBodies[0], scalarBodies[1], scalarRow);
            char context[128];
            std::snprintf(context, sizeof(context), "randomized stress iteration=%llu kind=%u body=A",
                          i, static_cast<unsigned>(kind));
            compareBodies(simdBodies[0], scalarBodies[0], context);
            std::snprintf(context, sizeof(context), "randomized stress iteration=%llu kind=%u body=B",
                          i, static_cast<unsigned>(kind));
            compareBodies(simdBodies[1], scalarBodies[1], context);
            require(std::memcmp(&simdRow.m_appliedImpulse, &scalarRow.m_appliedImpulse,
                                sizeof(btScalar)) == 0,
                    "randomized stress applied impulse differs");
            require(std::memcmp(&simdRow.m_appliedPushImpulse, &scalarRow.m_appliedPushImpulse,
                                sizeof(btScalar)) == 0,
                    "randomized stress push impulse differs");
        }
    }

    void runBench(TestSolver &solver, unsigned long long iterations) {
        std::mt19937 rng(0x282beefu);
        auto measure = [&](RowKind kind, const Case &testCase, bool simd) {
            BodyBacking backingA, backingB;
            const auto start = std::chrono::steady_clock::now();
            for (unsigned long long i = 0; i != iterations; ++i) {
                btSolverBody a = makeBody(testCase.a, backingA);
                btSolverBody b = makeBody(testCase.b, backingB);
                btSolverConstraint row = testCase.row;
                solver.run(kind, simd, a, b, row);
            }
            return std::chrono::duration<double, std::nano>(
                           std::chrono::steady_clock::now() - start)
                           .count() /
                   static_cast<double>(iterations);
        };
        for (RowKind kind: {RowKind::Generic, RowKind::Lower, RowKind::Split}) {
            const Case testCase = makeCase(kind, rng);
            const char *name = kind == RowKind::Generic ? "generic" : kind == RowKind::Lower ? "lower"
                                                                                             : "split";
            std::array<double, 9> simdSamples{}, scalarSamples{};
            for (unsigned round = 0; round != simdSamples.size(); ++round) {
                const bool simdFirst = (round & 1u) == 0;
                const double first = measure(kind, testCase, simdFirst);
                const double second = measure(kind, testCase, !simdFirst);
                simdSamples[round] = simdFirst ? first : second;
                scalarSamples[round] = simdFirst ? second : first;
            }
            std::sort(simdSamples.begin(), simdSamples.end());
            std::sort(scalarSamples.begin(), scalarSamples.end());
            std::cout << name << " row ns/call: SIMD=" << simdSamples[4]
                      << " scalar=" << scalarSamples[4] << '\n';
        }
    }

}// namespace

int main(int argc, char **argv) {
    bool stress = false;
    bool stressAccumulate = false;
    bool bench = false;
    unsigned long long iterations = 1000000;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--stress") == 0) stress = true;
        else if (std::strcmp(argv[i], "--stress-accumulate") == 0)
            stressAccumulate = true;
        else if (std::strcmp(argv[i], "--bench") == 0)
            bench = true;
        else if (std::strcmp(argv[i], "--iterations") == 0 && i + 1 < argc)
            iterations = std::strtoull(argv[++i], nullptr, 10);
        else {
            std::cerr << "usage: bullet282_simd_rows_test [--stress] [--stress-accumulate] "
                         "[--bench] [--iterations N]\n";
            return 2;
        }
    }
    require(iterations != 0, "iteration count must be nonzero");

    TestSolver solver;
#ifdef BULLET282_TEST_NEON_PACKETS
    runPackets(solver, stress ? iterations / 4 + 1 : 4096);
#endif
    runFixedCases(solver);
    runClampCases(solver);
    if (stress) runStress(solver, iterations);
    if (stressAccumulate) runStressAccumulating(solver, iterations);
    if (bench) runBench(solver, iterations);
    solver.verifyNeonCalls();
    return 0;
}
