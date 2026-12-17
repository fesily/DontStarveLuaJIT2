#include "LinearMath/btVector3.h"
#include "LinearMath/btX86Probe282.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>

namespace {
    struct Data {
        std::vector<float> ax, ay, az, bx, by, bz, scalar, simd;
        explicit Data(std::size_t n)
            : ax(n), ay(n), az(n), bx(n), by(n), bz(n), scalar(n), simd(n) {}
    };

    bool closeEnough(float a, float b) {
        const float scale = std::max(1.0f, std::max(std::fabs(a), std::fabs(b)));
        return std::fabs(a - b) <= 2.0e-6f * scale;
    }

    void fill(Data &d, std::mt19937 &rng) {
        std::uniform_real_distribution<float> values(-100.0f, 100.0f);
        for (std::size_t i = 0; i < d.ax.size(); ++i) {
            d.ax[i] = values(rng);
            d.ay[i] = values(rng);
            d.az[i] = values(rng);
            d.bx[i] = values(rng);
            d.by[i] = values(rng);
            d.bz[i] = values(rng);
        }
    }

    void scalar(const Data &d, float *out) {
        btX86Probe282::dot3Scalar(d.ax.data(), d.ay.data(), d.az.data(), d.bx.data(),
                                  d.by.data(), d.bz.data(), out, d.ax.size());
    }

    bool compareBullet(const Data &d, const float *out) {
        for (std::size_t i = 0; i < d.ax.size(); ++i) {
            const btVector3 a(d.ax[i], d.ay[i], d.az[i]);
            const btVector3 b(d.bx[i], d.by[i], d.bz[i]);
            if (!closeEnough(static_cast<float>(a.dot(b)), out[i])) {
                std::fprintf(stderr, "dot mismatch at %zu: Bullet=%.9g kernel=%.9g\n",
                             i, static_cast<double>(a.dot(b)), static_cast<double>(out[i]));
                return false;
            }
        }
        return true;
    }

    bool differential(bool stress) {
        std::mt19937 rng(0x2825e2u);
        const std::size_t count = stress ? 1u << 20 : 10003;
        Data d(count);
        const int rounds = stress ? 80 : 8;
        for (int round = 0; round < rounds; ++round) {
            fill(d, rng);
            scalar(d, d.scalar.data());
            if (!compareBullet(d, d.scalar.data())) return false;
            if (btX86Probe282::sse2Available()) {
                btX86Probe282::dot3SSE2(d.ax.data(), d.ay.data(), d.az.data(), d.bx.data(),
                                        d.by.data(), d.bz.data(), d.simd.data(), count);
                for (std::size_t i = 0; i < count; ++i)
                    if (!closeEnough(d.scalar[i], d.simd[i])) {
                        std::fprintf(stderr, "SSE2 mismatch at round %d index %zu\n", round, i);
                        return false;
                    }
                if (!compareBullet(d, d.simd.data())) return false;
            }
#if BT282_HAS_AVX2_KERNEL
            if (btX86Probe282::avx2Available()) {
                btX86Probe282::dot3AVX2(d.ax.data(), d.ay.data(), d.az.data(), d.bx.data(),
                                        d.by.data(), d.bz.data(), d.simd.data(), count);
                for (std::size_t i = 0; i < count; ++i)
                    if (!closeEnough(d.scalar[i], d.simd[i])) {
                        std::fprintf(stderr, "AVX2 mismatch at round %d index %zu\n", round, i);
                        return false;
                    }
                if (!compareBullet(d, d.simd.data())) return false;
            }
#endif
        }
        return true;
    }

    template<class Kernel>
    double timeKernel(Data &d, Kernel kernel, int iterations) {
        volatile double checksum = 0;
        const auto start = std::chrono::steady_clock::now();
        for (int it = 0; it < iterations; ++it) {
            kernel(d, d.simd.data());
            checksum += d.simd[std::size_t(it) % d.simd.size()];
        }
        const auto elapsed = std::chrono::duration<double, std::nano>(
                                     std::chrono::steady_clock::now() - start)
                                     .count();
        if (checksum == 123456789.0) std::fprintf(stderr, "checksum=%f\n", double(checksum));
        return elapsed / (double(d.ax.size()) * iterations);
    }

    void bench() {
        constexpr std::size_t count = 1u << 18;
        constexpr int iterations = 300;
        Data d(count);
        std::mt19937 rng(282);
        fill(d, rng);
        auto scalarKernel = [](const Data &v, float *out) { scalar(v, out); };
        auto sseKernel = [](const Data &v, float *out) {
            btX86Probe282::dot3SSE2(v.ax.data(), v.ay.data(), v.az.data(), v.bx.data(),
                                    v.by.data(), v.bz.data(), out, v.ax.size());
        };
        const double base = timeKernel(d, scalarKernel, iterations);
        std::printf("kernel,count,ns_per_dot,speedup\nscalar,%zu,%.4f,1.000\n", count, base);
        if (btX86Probe282::sse2Available()) {
            const double sse = timeKernel(d, sseKernel, iterations);
            std::printf("SSE2,%zu,%.4f,%.3f\n", count, sse, base / sse);
        }
#if BT282_HAS_AVX2_KERNEL
        if (btX86Probe282::avx2Available()) {
            const double avx = timeKernel(d, [](const Data &v, float *out) { btX86Probe282::dot3AVX2(v.ax.data(), v.ay.data(), v.az.data(), v.bx.data(),
                                                                                                     v.by.data(), v.bz.data(), out, v.ax.size()); }, iterations);
            std::printf("AVX2,%zu,%.4f,%.3f\n", count, avx, base / avx);
        }
#endif
    }
}// namespace

int main(int argc, char **argv) {
    bool stress = false, runBench = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--stress") == 0) stress = true;
        else if (std::strcmp(argv[i], "--bench") == 0)
            runBench = true;
        else {
            std::fprintf(stderr, "usage: %s [--stress] [--bench]\n", argv[0]);
            return 2;
        }
    }

    if (sizeof(btScalar) != sizeof(float)) {
        std::fprintf(stderr, "probe requires single-precision btScalar\n");
        return 2;
    }
    if (!btX86Probe282::sse2Available()) {
        std::puts("SKIP: x86 SSE2 probe is unavailable on this target");
        return 77;
    }
    std::printf("x86 SSE2 probe: running; AVX2=%s\n",
                btX86Probe282::avx2Available() ? "available" : "unavailable");
    if (!differential(stress)) return 1;
    if (runBench) bench();
    std::puts(stress ? "x86 SIMD stress differential passed" : "x86 SIMD differential passed");
    return 0;
}
