#include "integration/flight.hpp"
#include <charconv>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <memory>
#include <random>
#include <stdexcept>

namespace {
const auto *api = dj_get_api(DJ_ABI_VERSION);
using World = std::unique_ptr<void, void (*)(void *)>;

void require(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}

unsigned number(std::string_view text) {
    unsigned value{};
    auto end = text.data() + text.size();
    auto result = std::from_chars(text.data(), end, value);
    require(result.ec == std::errc{} && result.ptr == end && value, "expected positive integer");
    return value;
}

DJTrial mode(std::string_view name) {
    if (name == "baseline") return DJTrial::Baseline;
    if (name == "cold") return DJTrial::Cold;
    if (name == "v20") return DJTrial::Velocity20;
    if (name == "p4") return DJTrial::Position4;
    if (name == "no-cache") return DJTrial::NoPairCache;
    if (name == "skip-velocity") return DJTrial::SkipVelocity;
    if (name == "C") return DJTrial::WarmClear100;
    if (name == "D") return DJTrial::WarmClear50;
    if (name == "E") return DJTrial::WarmCap50;
    if (name == "F") return DJTrial::WarmTarget;
    if (name == "invalidate-ring") return DJTrial::InvalidateRing;
    if (name == "filter-control") return DJTrial::FilterControl;
    if (name == "filter-target") return DJTrial::FilterTarget;
    if (name == "filter-ring") return DJTrial::FilterRing;
    if (name == "retry-control") return DJTrial::RetryControl;
    if (name == "retry-ring") return DJTrial::RetryRing;
    throw std::runtime_error("unknown trial");
}

struct PeakSpeed {
    double speed = 0;
    DJHandle handle{};
    void observe(double value, DJHandle id) {
        if (value > speed || (value == speed &&
            (!handle.generation || id.slot < handle.slot ||
             (id.slot == handle.slot && id.generation < handle.generation)))) {
            speed = value;
            handle = id;
        }
    }
};

double speed(float x, float y, float z) {
    return std::sqrt(double(x)*x + double(y)*y + double(z)*z);
}

void printWarm(const DJWarmStats &warm) {
    std::printf(" warm_points=%llu warm_changed=%llu target_points=%llu target_changed=%llu"
                " warm_workers=%u risk_max=%.9g retained_max=%.9g",
                static_cast<unsigned long long>(warm.points), static_cast<unsigned long long>(warm.changed),
                static_cast<unsigned long long>(warm.target_points),
                static_cast<unsigned long long>(warm.target_changed), warm.workers,
                warm.max_risk, warm.max_retained);
}

void replay(const char *path, unsigned start = 0, DJTrial selected = DJTrial::Baseline, DJHandle target = {}) {
    std::unique_ptr<gzFile_s, decltype(&gzclose)> file(gzopen(path, "rb"), gzclose);
    require(bool(file), "open");
    auto read = [&]<class T>(T *p, size_t count = 1) {
        int bytes = int(sizeof(T) * count);
        if (bytes) require(gzread(file.get(), p, bytes) == bytes, "short record");
    };
    flight::Header header{};
    read(&header);
    require(header.version == flight::magic && header.adaptive <= 1, "header");
    World world((header.adaptive ? api->create_adaptive : api->create)(&header.config), api->destroy);
    require(bool(world), "create");
    auto *trial = start ? flight::attach(world.get()) : nullptr;
    require(!start || trial, "trial requires recording disabled");
    if (trial) trial->target = (uint64_t(target.slot) << 32) | target.generation;
    auto matches = [&](DJHandle h) { return h.slot == target.slot && h.generation == target.generation; };
    unsigned divergence = 0, hits = 0, skipped = 0;
    PeakSpeed peak, rawPeak;
    DJWarmStats totalWarm;
    unsigned postViolations = 0, rawViolations = 0, rawFrames = 0;
    std::vector<DJCommand> commands;
    std::vector<DJMesh> meshes;
    std::vector<std::vector<DJVec3>> vertices;
    std::vector<uint32_t> listeners;
    for (unsigned epoch = 1; ; ++epoch) {
        flight::Frame f{};
        read(&f);
        require(f.count <= 65536 && f.meshes <= f.count && f.listeners <= 8192, "frame");
        commands.resize(f.count);
        listeners.resize(f.listeners);
        meshes.resize(f.meshes);
        vertices.resize(f.meshes);
        read(commands.data(), commands.size());
        read(listeners.data(), listeners.size());
        unsigned remaining = 262144;
        for (unsigned i = 0; i < meshes.size(); ++i) {
            auto &m = meshes[i];
            read(&m.command_index);
            read(&m.triangle_count);
            require(m.triangle_count && m.triangle_count <= remaining, "mesh");
            remaining -= m.triangle_count;
            vertices[i].resize(3 * m.triangle_count);
            read(vertices[i].data(), vertices[i].size());
            m.vertices = vertices[i].data();
        }
        if (trial && epoch >= start) {
            trial->mode = selected;
            if (selected == DJTrial::SkipVelocity) {
                require(!f.meshes, "cannot reindex mesh commands");
                skipped += std::erase_if(commands, [&](const auto &c) {
                    return c.op == DJ_VELOCITY && matches(c.body.motion.handle);
                });
                f.count = commands.size();
            }
        }
        DJOutput out{};
        unsigned points = 0;
        int status = f.listeners
            ? api->step_sparse(world.get(), commands.data(), f.count, f.dt, f.steps, &out,
                               meshes.data(), f.meshes, listeners.data(), f.listeners, &points)
            : api->step_mesh(world.get(), commands.data(), f.count, f.dt, f.steps, &out, meshes.data(), f.meshes);
        require(status == DJ_OK, "step");
        auto hit = flight::trigger(out);
        if (flight::checksum(out) != f.crc || hit.slot != f.trigger.slot || hit.generation != f.trigger.generation) {
            if (!trial || epoch < start || selected == DJTrial::Baseline || selected == DJTrial::FilterControl)
                throw std::runtime_error("motion divergence at epoch " + std::to_string(epoch));
            if (!divergence) divergence = epoch;
        }
        if (trial) {
            double targetSpeed = -1, neighborSpeed = -1, lambda = 0;
            PeakSpeed framePeak, frameRaw;
            unsigned framePost = 0, framePre = 0;
            const bool report = epoch >= start || selected == DJTrial::Baseline;
            for (const auto &m : std::span(out.motions, out.motion_count)) {
                auto v = m.linear;
                double s = speed(v.x, v.y, v.z);
                require(std::isfinite(s), "nonfinite speed");
                if (matches(m.handle)) targetSpeed = s;
                if (m.handle.slot == 618 && m.handle.generation == 1) neighborSpeed = s;
                framePeak.observe(s, m.handle);
                // Keep the same float comparison as flight::trigger.
                if (!(v.x*v.x + v.y*v.y + v.z*v.z < 40000)) {
                    ++framePost;
                    if (report)
                        std::printf("POST_HIT epoch=%u handle=%u:%u speed=%.9g\n",
                                    epoch, m.handle.slot, m.handle.generation, s);
                }
            }
            for (const auto &p : trial->probes) {
                if (p.b) {
                    if (p.a == trial->target || p.b == trial->target) lambda += p.normal;
                } else {
                    ++framePre;
                    DJHandle h{unsigned(p.a >> 32), unsigned(p.a)};
                    double s = speed(p.vector[0], p.vector[1], p.vector[2]);
                    frameRaw.observe(std::isfinite(s) ? s : HUGE_VAL, h);
                    if (report)
                        std::printf("PRECLAMP epoch=%u handle=%u:%u speed=%.9g vel=(%.9g,%.9g,%.9g)\n",
                                    epoch, h.slot, h.generation, s, p.vector[0], p.vector[1], p.vector[2]);
                }
            }
            hits += bool(hit.generation);
            if (epoch >= start) {
                peak.observe(framePeak.speed, framePeak.handle);
                if (framePre) rawPeak.observe(frameRaw.speed, frameRaw.handle);
                totalWarm.merge(trial->warm);
                postViolations += framePost;
                rawViolations += framePre;
                rawFrames += framePre != 0;
            }
            if (report) {
                std::printf("epoch=%u speed=%.6f lambda=%.3f hit=%u:%u\n",
                            epoch, targetSpeed, lambda, hit.slot, hit.generation);
                std::printf("DETAIL epoch=%u neighbor618=%.6f frame_peak=%.6f peak_handle=%u:%u"
                            " post_violations=%u preclamp_violations=%u preclamp_peak=%.6f preclamp_handle=%u:%u",
                            epoch, neighborSpeed, framePeak.speed, framePeak.handle.slot,
                            framePeak.handle.generation, framePost, framePre, frameRaw.speed,
                            frameRaw.handle.slot, frameRaw.handle.generation);
                printWarm(trial->warm);
                std::printf("\n");
            }
        }
        api->release(world.get());
        if (f.trigger.generation) {
            require(gzgetc(file.get()) == -1 && gzeof(file.get()) && gzclose(file.release()) == Z_OK, "trailer");
            if (trial) {
                require(epoch >= start && matches(f.trigger), "check start and original trigger handle");
                std::printf("first_diff=%u peak=%.6f hit_frames=%u skipped=%u\n", divergence, peak.speed, hits, skipped);
                std::printf("TOTAL peak_handle=%u:%u post_violations=%u preclamp_frames=%u"
                            " preclamp_violations=%u preclamp_peak=%.6f preclamp_handle=%u:%u",
                            peak.handle.slot, peak.handle.generation, postViolations, rawFrames,
                            rawViolations, rawPeak.speed, rawPeak.handle.slot, rawPeak.handle.generation);
                printWarm(totalWarm);
                std::printf("\n");
                return;
            }
            std::printf("matched epoch=%u slot=%u generation=%u\n", epoch, hit.slot, hit.generation);
            return;
        }
    }
}

void fixture() {
    auto prefix = (std::filesystem::temp_directory_path() / ("dj-test-" + std::to_string(std::random_device{}()))).string();
    require(setenv("DJ_FLIGHT_PREFIX", prefix.c_str(), 1) == 0, "env");
    DJConfig config{16, 4, {0,-40,0}};
    World world(api->create_adaptive(&config), api->destroy);
    require(bool(world), "fixture create");
    unsetenv("DJ_FLIGHT_PREFIX");
    DJCommand cmd[2]{};
    for (unsigned i = 0; i < 2; ++i) {
        auto &b = cmd[i].body;
        b.motion.handle = {i+1, 1};
        b.motion.rotation.w = 1;
        b.group = b.mask = 1;
        b.shape = DJ_SPHERE;
        b.radius = .5f;
    }
    auto &ball = cmd[1].body;
    ball.motion.position.y = 1;
    ball.mass = ball.lock_rotation = ball.motion.active = 1;
    uint32_t listeners[16]{}, points;
    for (int i = 0; i < 10; ++i) {
        DJOutput out{};
        if (i == 9) {
            cmd[0].op = DJ_VELOCITY;
            cmd[0].velocity_axes = 7;
            cmd[0].body.motion.handle = {2, 1};
            cmd[0].body.motion.linear.x = 300;
        }
        require(api->step_sparse(world.get(), cmd, !i ? 2 : i == 9, 1.f/60, 1, &out,
                                 nullptr, 0, listeners, 16, &points) == DJ_OK && !out.contact_count, "fixture step");
        api->release(world.get());
    }
    std::ifstream log(prefix + "-1.log");
    std::string text((std::istreambuf_iterator<char>(log)), {});
    require(text.find("V 10 2:1 ") != text.npos && text.find("C 9 ") != text.npos &&
            text.find("M 2 ") == text.npos && text.find("M 3 ") != text.npos, "missing probes or bad ring");
    replay((prefix + "-1.gz").c_str());
    replay((prefix + "-1.gz").c_str(), 10, DJTrial::SkipVelocity, {2, 1});
    for (auto mode : {DJTrial::FilterControl, DJTrial::FilterRing, DJTrial::RetryControl, DJTrial::RetryRing})
        replay((prefix + "-1.gz").c_str(), 10, mode, {2, 1});
    std::filesystem::remove(prefix + "-1.gz");
    std::filesystem::remove(prefix + "-1.log");
}
} // namespace

int main(int argc, char **argv) try {
    if (argc == 7 && std::string_view(argv[2]) == "--trial") {
        replay(argv[1], number(argv[3]), mode(argv[4]), {number(argv[5]), number(argv[6])});
        return 0;
    }
    require(argc == 2, "usage: dj_replay capture.gz [--trial epoch mode slot generation] | --fixture");
    if (std::string(argv[1]) == "--fixture") fixture();
    else replay(argv[1]);
    return 0;
} catch (const std::exception &e) {
    std::fprintf(stderr, "dj_replay: %s\n", e.what());
    return 1;
}
