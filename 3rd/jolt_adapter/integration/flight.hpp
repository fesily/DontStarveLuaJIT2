#pragma once
#include "backend_api.h"
#include "../src/flight_probe.hpp"
#include <zlib.h>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string>
#include <vector>

namespace flight {
// One replay world, one permanent switch after a CRC-checked prefix.
struct Trial {
    DJTrial mode = DJTrial::Baseline;
    uint64_t target = 0;
    DJWarmStats warm;
    std::vector<DJProbe> probes;
};
Trial *attach(void *world);
// Same-build diagnostic stream. Never serialize a borrowed mesh pointer.
constexpr uint32_t magic = 0x444a4601;
struct Header {
    uint32_t version, adaptive;
    DJConfig config;
};
struct Frame {
    uint32_t count, meshes, listeners, steps, crc;
    float dt;
    DJHandle trigger;
};
inline uint32_t checksum(const DJOutput &out) {
    return crc32(0, reinterpret_cast<const Bytef *>(out.motions), out.motion_count * sizeof(DJMotion));
}
inline DJHandle trigger(const DJOutput &out) {
    for (const auto &m : std::span(out.motions, out.motion_count)) {
        auto v = m.linear;
        if (!(v.x*v.x + v.y*v.y + v.z*v.z < 40000)) return m.handle;
    }
    return {};
}

struct Recorder {
    struct History {
        std::vector<DJProbe> probes;
        std::vector<DJMotion> motions;
    };
    std::array<History, 8> history;
    unsigned epoch = 0;
    std::string path;
    gzFile stream = nullptr;

    void close() {
        if (stream && gzclose(stream) != Z_OK) std::fprintf(stderr, "JFLIGHT_ERROR closing %s\n", path.c_str());
        stream = nullptr;
    }
    ~Recorder() { close(); }

    template<class T>
    void write(const T *data, unsigned count = 1) {
        const unsigned bytes = sizeof(T) * count;
        if (stream && bytes && gzwrite(stream, data, bytes) != int(bytes)) {
            std::fprintf(stderr, "JFLIGHT_ERROR writing %s\n", path.c_str());
            close();
        }
    }
    void open(DJConfig cfg, bool adaptive) {
        const char *prefix = std::getenv("DJ_FLIGHT_PREFIX");
        if (!prefix || !*prefix) return;
        static std::atomic<unsigned> serial{};
        path = std::string(prefix) + "-" + std::to_string(++serial);
        stream = gzopen((path + ".gz").c_str(), "wb1x");
        if (!stream) {
            std::fprintf(stderr, "JFLIGHT_ERROR opening %s\n", path.c_str());
            return;
        }
        Header header{magic, adaptive, cfg};
        write(&header);
        std::fprintf(stderr, "JFLIGHT_OPEN %s\n", path.c_str());
    }
    History &next() {
        auto &item = history[epoch++ % history.size()];
        item.probes.clear();
        return item;
    }
    void finish(const DJCommand *commands, unsigned count, const DJMesh *meshes, unsigned meshCount,
                std::span<const uint32_t> listeners, float dt, unsigned steps, const DJOutput &out) {
        auto &item = history[(epoch - 1) % history.size()];
        if (out.motion_count) item.motions.assign(out.motions, out.motions + out.motion_count);
        else item.motions.clear();
        Frame f{count, meshCount, unsigned(listeners.size()), steps, checksum(out), dt, trigger(out)};
        write(&f);
        write(commands, count);
        write(listeners.data(), f.listeners);
        for (auto &mesh : std::span(meshes, meshCount)) {
            write(&mesh.command_index);
            write(&mesh.triangle_count);
            write(mesh.vertices, mesh.triangle_count * 3);
        }
        if (!f.trigger.generation) return;
        close(); // The guest traps immediately upon return from this call.
        std::fprintf(stderr, "JFLIGHT_SPEED %s epoch=%u slot=%u gen=%u\n", path.c_str(), epoch,
                     f.trigger.slot, f.trigger.generation);
        FILE *file = std::fopen((path + ".log").c_str(), "wx");
        if (!file) {
            std::fprintf(stderr, "JFLIGHT_ERROR log %s\n", path.c_str());
            return;
        }
        for (unsigned i = epoch > history.size() ? epoch - history.size() : 0; i < epoch; ++i) {
            auto &h = history[i % history.size()];
            for (auto &m : h.motions)
                std::fprintf(file, "M %u %u:%u %.9g %.9g %.9g %.9g %.9g %.9g\n", i+1,
                             m.handle.slot, m.handle.generation, m.position.x, m.position.y, m.position.z,
                             m.linear.x, m.linear.y, m.linear.z);
            for (auto &p : h.probes)
                std::fprintf(file, "%c %u %u:%u %u:%u %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g %.9g\n",
                             p.b ? 'C' : 'V', i+1, unsigned(p.a >> 32), unsigned(p.a),
                             unsigned(p.b >> 32), unsigned(p.b), p.vector[0], p.vector[1], p.vector[2],
                             p.point[0], p.point[1], p.point[2], p.depth, p.normal, p.friction1, p.friction2);
        }
        if (std::fclose(file)) std::fprintf(stderr, "JFLIGHT_ERROR log close %s\n", path.c_str());
    }
};
} // namespace flight
