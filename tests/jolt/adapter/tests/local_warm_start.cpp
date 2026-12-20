#include "integration/flight.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <thread>

namespace {
void check(bool value, const char *what, int line) {
    if (!value) {
        std::fprintf(stderr, "line %d: %s\n", line, what);
        std::abort();
    }
}
#define CHECK(x) check(bool(x), #x, __LINE__)

constexpr uint64_t key(unsigned slot, unsigned gen = 1) { return (uint64_t(slot) << 32) | gen; }
constexpr uint64_t target = key(2);

void policy() {
    DJWarmStats stats;
    auto select = [&](DJTrial mode, float history, float ratio, float inv_a, float inv_b,
                      uint64_t a = target, uint64_t b = key(1)) {
        return dj_local_ratio(mode, target, a, b, history, ratio, inv_a, inv_b, stats);
    };
    CHECK(select(DJTrial::Baseline, 1000, 1, 1, 2) == 1);
    CHECK(!stats.points);
    // Use the larger effective inverse mass and the original inheritance ratio.
    CHECK(select(DJTrial::WarmClear100, 50, .5f, 4, 1) == .5f); // exactly 100
    CHECK(select(DJTrial::WarmClear100, 50.1f, .5f, 4, 1) == 0);
    CHECK(select(DJTrial::WarmClear50, 50, .5f, 2, 1) == .5f); // exactly 50
    CHECK(select(DJTrial::WarmClear50, -51, .5f, 2, 1) == 0);
    CHECK(select(DJTrial::WarmClear50, 1000, 1, 0, 0) == 1);
    CHECK(select(DJTrial::WarmClear50, 1000, 0, 1, 2) == 0);
    CHECK(select(DJTrial::WarmCap50, 800, .5f, 0, .5f) == .125f);
    CHECK(select(DJTrial::WarmCap50, 20, .5f, 1, 4) == .5f);
    CHECK(select(DJTrial::WarmTarget, 1, 1, 1, 0) == 0);
    CHECK(select(DJTrial::WarmTarget, 1, .5f, 1, 0, key(1), target) == 0);
    CHECK(select(DJTrial::WarmTarget, 1, 1, 1, 0, key(2, 2), key(1)) == 1);
    CHECK(stats.points == 11 && stats.target_points == 10 && stats.changed == 5 &&
          stats.target_changed == 5 && stats.workers == 1);
    DJWarmStats merged;
    merged.merge(stats);
    merged.merge(stats);
    CHECK(merged.points == 22 && merged.changed == 10 && merged.workers == 2);
    DJWarmStats capped;
    auto ratio = dj_local_ratio(DJTrial::WarmCap50, target, key(5), key(8),
                               1234.25f, .7f, .2f, 3.1f, capped);
    CHECK(ratio > 0 && ratio < .7f && capped.max_retained <= 50);
    CHECK(capped.changed == 1 && capped.target_changed == 0);
}

const auto *api = dj_get_api(DJ_ABI_VERSION);
using World = std::unique_ptr<void, void (*)(void *)>;
constexpr unsigned balls = 16, capacity = 32;
constexpr float dt = 1.f / 60;

struct Fixture {
    DJConfig config{capacity, 4, {0, -40, 0}};
    World world{api->create(&config), api->destroy};
    flight::Trial *trial = flight::attach(world.get());
    std::array<DJCommand, balls + 1> commands{};
    std::array<uint32_t, capacity> listeners{};

    Fixture(DJTrial mode) {
        CHECK(world && trial);
        trial->target = target;
        trial->mode = mode;
        auto &floor = commands[0].body;
        floor.motion.handle = {1, 1};
        floor.motion.rotation.w = 1;
        floor.shape = DJ_PLANE;
        floor.group = floor.mask = 1;
        floor.friction = 1;
        for (unsigned i = 1; i <= balls; ++i) {
            auto &b = commands[i].body;
            b.motion.handle = {i + 1, 1};
            b.motion.rotation.w = 1;
            b.motion.active = 1;
            b.motion.position = {float(i) * 3, .49f, 0};
            b.motion.linear = {3, -250, 0};
            b.shape = DJ_SPHERE;
            b.radius = .5f;
            b.mass = 1;
            b.lock_rotation = 1;
            b.friction = 1;
            b.group = b.mask = 1;
        }
    }

    uint32_t step(bool create = false) {
        DJOutput out{};
        uint32_t points = 0;
        CHECK(api->step_sparse(world.get(), create ? commands.data() : nullptr,
                               create ? unsigned(commands.size()) : 0, dt, 1, &out,
                               nullptr, 0, listeners.data(), capacity, &points) == DJ_OK);
        CHECK(points >= balls && out.motion_count == balls + 1 && !out.contact_count);
        const auto crc = flight::checksum(out);
        api->release(world.get());
        return crc;
    }

    double targetLambda() const {
        double sum = 0;
        for (const auto &p : trial->probes)
            if (p.b && (p.a == target || p.b == target)) sum += p.normal;
        return sum;
    }
};

void actual() {
    // All fixtures use the same initial commands. First solve must generate
    // unrestricted new impulses; no collision subscriptions are installed.
    Fixture reference(DJTrial::Baseline), capped(DJTrial::WarmCap50),
            clear100(DJTrial::WarmClear100), clear50(DJTrial::WarmClear50),
            targeted(DJTrial::WarmTarget);
    auto crc = reference.step(true);
    CHECK(reference.targetLambda() > 100);
    CHECK(!reference.trial->warm.points);
    for (auto *f : {&capped, &clear100, &clear50, &targeted}) {
        CHECK(f->step(true) == crc);
        CHECK(f->targetLambda() > 100);
        CHECK(f->trial->warm.points >= balls && !f->trial->warm.changed);
    }

    // Interleave independent worlds, including concurrent callers and fixed-4
    // Jolt job pools. Local policies and counters cannot leak into other worlds.
    std::thread a([&] { capped.step(); });
    std::thread b([&] { targeted.step(); });
    reference.step();
    clear100.step();
    clear50.step();
    a.join();
    b.join();
    CHECK(!reference.trial->warm.points);
    for (auto *f : {&capped, &clear100, &clear50}) {
        const auto &w = f->trial->warm;
        CHECK(w.points >= balls && w.changed >= balls && w.max_risk > 100);
        CHECK(w.target_changed && w.workers >= 1 && w.workers <= 4);
        CHECK(w.max_retained <= (f == &clear100 ? 100 : 50));
    }
    const auto &w = targeted.trial->warm;
    CHECK(w.points >= balls && w.target_points >= 1 && w.changed == w.target_points);
    CHECK(w.target_changed == w.changed && w.changed < w.points && w.max_retained > 100);
    CHECK(w.workers >= 1 && w.workers <= 4);
    std::puts("local warm start: real solve, unrestricted new impulse, sparse-only output and world isolation passed");
}
}

int main() {
    policy();
    actual();
}
