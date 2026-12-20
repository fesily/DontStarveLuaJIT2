#include "driver.hpp"
#include "run.hpp"

#include <cmath>
#include <iostream>
#include <iomanip>
#include <unordered_set>
#include <unordered_map>

namespace jolt_proto {
namespace {
bool vector(std::istream &in, Vec3 &v) {
    return bool(in >> v.x >> v.y >> v.z);
}

// The Python adapter validates fixture-specific invariants before projection.
bool readBody(std::istream &in, BodyDesc &body) {
    std::string kind;
    float inverseMass;
    auto &shape = body.shape;
    if (!(in >> kind >> body.initiallySleeping >> body.filter >> body.mask >> inverseMass
             >> shape.radius >> shape.halfHeight >> shape.localOffset.y
             >> body.friction >> body.restitution >> body.linearDamping >> body.angularDamping) ||
        !vector(in, body.transform.position) || !vector(in, body.linearVelocity)) return false;
    if (kind == "plane") shape.kind = ShapeKind::GroundPlane;
    else if (kind == "sphere") shape.kind = ShapeKind::Sphere;
    else if (kind == "capsule") shape.kind = ShapeKind::Capsule;
    else return false;
    if (inverseMass < 0 || (kind == "plane" && inverseMass != 0) ||
        (kind != "plane" && shape.radius <= 0) || (kind == "capsule" && shape.halfHeight <= 0))
        return false;
    body.motion = inverseMass == 0 ? MotionType::Static : MotionType::Dynamic;
    body.mass = inverseMass == 0 ? 0 : 1 / inverseMass;
    body.lockRotation = inverseMass != 0;
    return std::isfinite(body.mass);
}
} // namespace

int replayWorlds() {
    unsigned id, count, budget;
    float dt;
    while (std::cin >> id) {
        BackendConfig cfg;
        if (!(std::cin >> count >> budget >> dt) || !vector(std::cin, cfg.gravity) ||
            !count || count > 8192 || (budget != 1 && budget != 4) || !(dt > 0)) return 2;
        cfg.thread_budget = budget;
        cfg.max_entities = count + 16;
        cfg.max_body_pairs = cfg.max_contact_constraints = 65536;
        WorldDriver driver(cfg, cfg.max_entities);
        for (unsigned i = 0; i < count; ++i) {
            BodyDesc body;
            if (!readBody(std::cin, body) || !driver.create(body).valid()) return 3;
        }
        const auto init = driver.step(0, 1, dt);
        if (init.status != StepStatus::Ok || init.stats.invalid_commands ||
            init.stats.alive_bodies != count || init.consumer.motions_committed != count) return 4;
        const auto step = driver.step(dt, 1, dt);
        if (step.status != StepStatus::Ok || step.actual_substeps != 1 || step.stats.pending_tasks ||
            step.consumer.motions_committed != count || step.consumer.contacts_processed != step.stats.physical_points ||
            !step.consumer.caller_thread_only) return 5;
        std::cout << id << ' ' << budget << ' ' << init.stats.alive_bodies << ' ' << init.stats.active_bodies
                  << ' ' << step.stats.active_bodies << ' ' << step.stats.physical_points
                  << ' ' << step.motion_hash << ' ' << step.contact_hash << '\n';
    }
    return std::cin.eof() ? 0 : 2;
}

int replayTrace(bool drops, bool productRestitution, bool productFriction) {
    unsigned frames, budget;
    float dt;
    if (!(std::cin >> frames >> budget >> dt) || !(dt > 0) || !frames || frames > 10000 ||
        (budget != 1 && budget != 4)) return 2;
    BackendConfig config;
    config.gravity = {0, -40, 0};
    config.thread_budget = budget;
    config.pipeline = Pipeline::Consume;
    config.observeBehavior = true;
    config.productRestitution = productRestitution;
    config.productFriction = productFriction;
    config.max_body_pairs = config.max_contact_constraints = 65536;
    JoltBackend backend(config);
    std::unordered_map<unsigned, EntityHandle> handles;
    std::unordered_set<unsigned> watched;
    std::cout << std::setprecision(9);
    std::vector<unsigned> freeSlots;
    for (unsigned i = config.max_entities; i; --i) freeSlots.push_back(i - 1);
    std::vector<BodyCommand> commands;
    for (unsigned f = 0; f < frames; ++f) {
        unsigned count;
        if (!(std::cin >> count) || count > 65536) return 3;
        commands.clear();
        for (unsigned i = 0; i < count; ++i) {
            std::string op;
            unsigned id;
            if (!(std::cin >> op >> id) || !id) return 3;
            auto &cmd = commands.emplace_back();
            if (op == "NEW") {
                if (handles.contains(id) || freeSlots.empty() || !readBody(std::cin, cmd.body)) return 4;
                cmd.type = CommandType::Create;
                cmd.handle = {freeSlots.back(), id};
                freeSlots.pop_back();
                handles.emplace(id, cmd.handle);
                if (cmd.body.shape.kind == ShapeKind::Capsule && cmd.body.motion == MotionType::Dynamic &&
                    cmd.body.filter == 1024 && cmd.body.mask == 32 &&
                    std::abs(cmd.body.shape.radius - 0.2f) < 1e-5f)
                    watched.insert(id);
                continue;
            }
            auto entry = handles.find(id);
            if (entry == handles.end()) return 4;
            cmd.handle = entry->second;
            if (op == "DROP") {
                cmd.type = CommandType::Destroy;
                freeSlots.push_back(cmd.handle.slot);
                handles.erase(entry);
                watched.erase(id);
            } else if (op == "VEL") {
                unsigned axes;
                if (!(std::cin >> axes) || !axes || axes > 7 || !vector(std::cin, cmd.linearVelocity)) return 4;
                cmd.type = CommandType::SetVelocity;
                cmd.velocityAxes = uint8_t(axes);
            } else if (op == "POS") {
                cmd.type = CommandType::Teleport;
                if (!vector(std::cin, cmd.transform.position)) return 4;
            } else if (op == "MASK") {
                cmd.type = CommandType::SetFilter;
                if (!(std::cin >> cmd.filter >> cmd.mask)) return 4;
            } else if (op == "DAMP") {
                cmd.type = CommandType::SetDamping;
                if (!(std::cin >> cmd.body.linearDamping) || cmd.body.linearDamping < 0 ||
                    cmd.body.linearDamping > 1) return 4;
            } else return 4;
        }
        StepTiming timing;
        StepStats stats;
        StepOutput output;
        std::string error;
        if (backend.step({commands, dt, 1}, output, timing, stats, error) != StepStatus::Ok ||
            stats.invalid_commands || stats.pending_tasks || output.motions.size() != handles.size() ||
            output.contacts.size() != stats.physical_points) {
            std::cerr << "Trace failed at " << f << ": " << error << '\n';
            return 5;
        }
        std::cout << "STEP " << f << ' ' << stats.alive_bodies << ' ' << stats.peak_speed << ' '
                  << stats.peak_position << ' ' << stats.below_floor << '\n';
        for (const auto &motion : output.motions) {
            const auto id = motion.entity.generation;
            if (!watched.contains(id)) continue;
            const auto &p = motion.worldTransform.position;
            std::cout << "OBS " << f + 1 << ' ' << id << ' ' << p.x << ' ' << p.y << ' ' << p.z << '\n';
        }
        if (drops) {
            for (const auto &event : output.contacts)
                for (const auto id : {event.a.generation, event.b.generation})
                    if (watched.contains(id)) std::cout << "HIT " << f + 1 << ' ' << id << '\n';
        }
        backend.releaseOutput();
    }
    std::cin >> std::ws;
    return std::cin.eof() ? 0 : 6;
}
} // namespace jolt_proto
