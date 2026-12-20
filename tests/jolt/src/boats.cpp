#include "run.hpp"
#include "jolt_backend.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <initializer_list>
#include <numbers>
#include <stdexcept>

namespace jolt_proto {
namespace {

void check(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

BodyCommand command(CommandType type, EntityHandle handle, EntityHandle partner = {}) {
    BodyCommand c;
    c.type = type;
    c.handle = handle;
    c.partner = partner;
    return c;
}

BodyCommand create(EntityHandle h, ShapeKind kind, float radius, float mass, uint32_t group, uint32_t mask) {
    auto c = command(CommandType::Create, h);
    auto &b = c.body;
    b.shape.kind = kind;
    b.shape.radius = radius;
    b.shape.halfHeight = 1.5f;
    b.shape.localOffset.y = kind == ShapeKind::Sphere ? radius : 1.5f;
    b.mass = mass;
    b.filter = group;
    b.mask = mask;
    b.lockRotation = true;
    b.friction = kind == ShapeKind::Sphere ? .1f : 0;
    b.linearDamping = kind == ShapeKind::Cylinder ? 1 : 0;
    b.restitution = .5f;
    return c;
}

void run(uint32_t budget, bool ccd, float speed) {
    BackendConfig config;
    config.gravity.y = -40;
    config.max_entities = 16;
    config.productFriction = config.productRestitution = true;
    config.thread_budget = budget;
    JoltBackend backend(config);
    std::array<Vec3, 5> pos{};
    uint32_t generation = 0, steps = 0, hits = 0;
    float maxGap = 0, maxTravel = 0, maxOvershoot = 0;
    bool hit = false;
    auto step = [&](std::initializer_list<BodyCommand> commands, unsigned expected, unsigned invalid = 0) {
        StepOutput out;
        StepStats stats;
        StepTiming timing;
        std::string error;
        auto status = backend.step({commands, 1.f / 60, 1}, out, timing, stats, error);
        if (status != StepStatus::Ok) throw std::runtime_error(error);
        ++steps;
        check(stats.invalid_commands == invalid && out.motions.size() == expected, "command/lifetime");
        for (auto &m : out.motions) {
            auto id = m.entity.slot;
            check(id < expected && m.entity.generation == (id ? generation : 1), "stale motion");
            auto p = pos[id] = m.worldTransform.position;
            check(std::hypot(p.x, p.z) < 100 && p.y > -.1f && p.y < .1f, "unstable position");
        }
        for (auto &c : out.contacts) {
            for (auto h : {c.a, c.b})
                check(h.slot < expected && h.generation == (h.slot ? generation : 1), "stale contact");
            if (!c.a.slot || !c.b.slot) continue;
            check(std::min(c.a.slot, c.b.slot) == 2 && std::max(c.a.slot, c.b.slot) == 3,
                  "unexpected collision pair");
            check(std::hypot(c.normal.x, c.normal.z) > .99f, "non-lateral rim contact");
            hit = true;
        }
        backend.releaseOutput();
    };
    BodyCommand ground;
    ground.handle = {0, 1};
    ground.body.motion = MotionType::Static;
    ground.body.shape.kind = ShapeKind::GroundPlane;
    ground.body.filter = 32;
    ground.body.friction = 1;
    ground.body.restitution = .5f;
    step({ground}, 1);
    for (float radius : {4.f, 3.75f}) {
        // Alternate face centers and vertices. Drive only the hull, away from the launch.
        for (int i = 0; i < 40; ++i) {
            ++generation;
            hit = false;
            const float angle = i * std::numbers::pi_v<float> / 20;
            const Vec3 direction{std::cos(angle), 0, std::sin(angle)};
            const EntityHandle hull{1, generation}, rim{2, generation};
            auto ship = create(hull, ShapeKind::Cylinder, radius, 500, 512, 736);
            auto edge = create(rim, ShapeKind::BoatRim, radius + .2f, 1000, 64, 2528);
            step({ship, edge}, 3);
            step({}, 3);
            auto bind = command(CommandType::BindFixed, rim, hull);
            auto unbind = command(CommandType::UnbindFixed, rim, hull);
            step({bind}, 3);
            auto remove = command(CommandType::Destroy, hull);
            step({bind, remove, command(CommandType::UnbindFixed, {2, generation - 1}, hull)}, 3, 3);
            auto item = create({3, generation}, ShapeKind::Sphere, .5f, 1, 256, 8928);
            item.body.ccd = ccd;
            auto through = create({4, generation}, ShapeKind::Sphere, .5f, 1, 256, 32);
            item.body.linearVelocity = through.body.linearVelocity = direction * speed;
            auto drive = command(CommandType::SetVelocity, hull);
            drive.linearVelocity = direction * -3;
            step({drive, item, through}, 5);
            float farthest = 0, penetration = 0;
            constexpr float halfAngle = std::numbers::pi_v<float> / 20;
            const float wall = (radius + .2f) * std::cos(halfAngle);
            for (int frame = 0; frame < 90; ++frame) {
                auto gap = pos[2] - pos[1];
                maxGap = std::max(maxGap, std::hypot(gap.x, gap.y, gap.z));
                auto relative = pos[3] - pos[1];
                farthest = std::max(farthest, std::hypot(relative.x, relative.z));
                for (int face = 0; face < 20; ++face) {
                    const float theta = 2 * face * halfAngle;
                    const float distance = relative.x * std::cos(theta) + relative.z * std::sin(theta);
                    penetration = std::max(penetration, distance + .5f - wall);
                }
                if (frame < 89) step({}, 5);
            }
            const float travel = std::hypot(pos[1].x, pos[1].z);
            maxTravel = std::max(maxTravel, travel);
            maxOvershoot = std::max(maxOvershoot, penetration);
            check(maxGap < .02f && travel > .5f, "rim did not follow moving hull");
            const float finalDistance = std::hypot(pos[3].x - pos[1].x, pos[3].z - pos[1].z);
            // Below Jolt's linear cast threshold even a CCD body takes a discrete step.
            const bool swept = ccd && speed / 60 > .75f * item.body.shape.radius;
            if (!hit || farthest <= radius - .6f || finalDistance >= wall - .5f ||
                penetration >= (swept ? .08f : std::min(.5f, (speed + 1) / 60))) {
                std::fprintf(stderr, "radius=%g direction=%d hit=%d farthest=%g final=%g overshoot=%g\n",
                             radius, i, hit, farthest, finalDistance, penetration);
                throw std::runtime_error("item failed containment");
            }
            check(std::hypot(pos[4].x, pos[4].z) > radius + 1, "control did not pass through");
            ++hits;
            step({unbind, command(CommandType::Destroy, rim), remove,
                  command(CommandType::Destroy, item.handle), command(CommandType::Destroy, through.handle)}, 1);
        }
    }
    std::printf("budget=%u ccd=%d speed=%g steps=%u cycles=%u contained=%u max_gap=%.7g max_travel=%.7g max_penetration=%.7g\n",
                budget, ccd, speed, steps, generation, hits, maxGap, maxTravel, maxOvershoot);
}
}  // namespace

int runBoats() {
    try {
        for (unsigned budget : {1u, 4u}) {
            run(budget, false, 10);
            run(budget, true, 10);
            run(budget, false, 30);
            run(budget, true, 30);
        }
        return 0;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "boat probe failed: %s\n", e.what());
        return 1;
    }
}
}  // namespace jolt_proto
