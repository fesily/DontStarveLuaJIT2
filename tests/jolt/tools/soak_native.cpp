#include "backend_api.h"

#include <array>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <libproc.h>
#include <unistd.h>

namespace {
constexpr unsigned capacity = 8192, balls = 64, worlds = 64, generations = 24, slices = 12;
constexpr float dt = 1.f / 60;
unsigned world_index, generation, slice;

#define REQUIRE(expr)                                                                  \
    do {                                                                               \
        if (!(expr)) {                                                                 \
            std::fprintf(stderr, "world=%u gen=%u slice=%u line=%d: %s\n", world_index, \
                         generation, slice, __LINE__, #expr);                           \
            std::exit(1);                                                              \
        }                                                                              \
    } while (false)

proc_taskinfo info() {
    proc_taskinfo data{};
    REQUIRE(proc_pidinfo(getpid(), PROC_PIDTASKINFO, 0, &data, sizeof(data)) == sizeof(data));
    return data;
}

bool current(DJHandle h) {
    return h.slot <= balls && h.generation == (h.slot ? generation : 1);
}
}

int main(int argc, char **argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: soak_native /absolute/path/to/libdj_backend.dylib\n");
        return 2;
    }
    auto *library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        std::fprintf(stderr, "%s\n", dlerror());
        return 2;
    }
    auto getter = reinterpret_cast<decltype(&dj_get_api)>(dlsym(library, "dj_get_api"));
    REQUIRE(getter);
    const auto *api = getter(DJ_ABI_VERSION);
    REQUIRE(api && api->version == DJ_ABI_VERSION && api->size == sizeof(DJApi));
    REQUIRE(api->create_adaptive && api->update_budget && api->step_sparse && api->supports_force);

    const auto began = std::chrono::steady_clock::now();
    const auto initial = info();
    std::printf("pid=%d initial_rss=%llu initial_threads=%d\n", getpid(),
                initial.pti_resident_size, initial.pti_threadnum);
    unsigned creates = 0, deletes = 0, steps = 0, single = 0, multi = 0, releases = 0;
    unsigned peak_threads = initial.pti_threadnum;
    uint64_t contacts = 0, points_seen = 0;
    for (world_index = 1; world_index <= worlds; ++world_index) {
        const bool adaptive = world_index % 2 == 1;
        const DJConfig config{capacity, 4, {0, -40, 0}};
        void *world = adaptive ? api->create_adaptive(&config) : api->create(&config);
        REQUIRE(world);
        std::array<DJCommand, balls + 1> commands{};
        std::array<uint32_t, capacity> listener{};
        DJOutput output{};
        auto call = [&](const DJCommand *cmd, unsigned count, unsigned substeps) {
            uint32_t physical = 0;
            REQUIRE(api->step_sparse(world, cmd, count, dt, substeps, &output, nullptr,
                                     0, listener.data(), capacity, &physical) == DJ_OK);
            REQUIRE(physical >= output.contact_count);
            if (substeps) {
                points_seen += physical;
                contacts += output.contact_count;
                ++steps;
                const unsigned budget = api->update_budget(world);
                REQUIRE(budget == 1 || budget == 4);
                REQUIRE(adaptive || budget == 4);
                if (budget == 1) ++single; else ++multi;
            }
            return physical;
        };
        auto release = [&] {
            api->release(world);
            ++releases;
        };

        auto &floor = commands[0].body;
        floor.motion.handle = {0, 1};
        floor.motion.rotation.w = 1;
        floor.group = floor.mask = 1;
        floor.shape = DJ_PLANE;
        call(commands.data(), 1, 0);
        REQUIRE(output.motion_count == 1 && !output.contact_count);
        release();

        for (generation = 1; generation <= generations; ++generation) {
            for (unsigned i = 1; i <= balls; ++i) {
                auto &cmd = commands[i];
                cmd = {};
                cmd.op = DJ_CREATE;
                auto &b = cmd.body;
                b.motion.handle = {i, generation};
                b.motion.rotation.w = 1;
                b.motion.active = 1;
                b.motion.position = {float(i % 8) * 2, .49f, float(i / 8) * 2};
                b.group = b.mask = 1;
                b.shape = DJ_SPHERE;
                b.mass = 1;
                b.radius = .5f;
            }
            for (slice = 0; slice < slices; ++slice) {
                const bool subscribed = slice % 2 == 0;
                for (unsigned i = 1; i <= balls; ++i)
                    listener[i] = subscribed ? generation : generation + 1;
                const auto physical = call(slice ? nullptr : commands.data() + 1,
                                           slice ? 0 : balls, 1);
                REQUIRE(output.motion_count == balls + 1 && physical > 0);
                REQUIRE(output.contact_count == (subscribed ? physical : 0));
                std::array<bool, balls + 1> seen{};
                for (unsigned i = 0; i < output.motion_count; ++i) {
                    const auto &m = output.motions[i];
                    REQUIRE(current(m.handle) && !seen[m.handle.slot]);
                    seen[m.handle.slot] = true;
                    REQUIRE(std::isfinite(m.position.y) && (m.handle.slot == 0 || m.position.y > .45f));
                }
                for (unsigned i = 0; i < output.contact_count; ++i) {
                    const auto &c = output.contacts[i];
                    REQUIRE(current(c.a) && current(c.b) && c.a.slot != c.b.slot);
                }
                release();
            }
            creates += balls;
            for (unsigned i = 1; i <= balls; ++i) commands[i].op = DJ_DESTROY;
            call(commands.data() + 1, balls, 0);
            REQUIRE(output.motion_count == 1 && output.motions[0].handle.slot == 0 &&
                    output.contact_count == 0);
            release();
            deletes += balls;
        }
        const auto live = info();
        if (unsigned(live.pti_threadnum) > peak_threads) peak_threads = live.pti_threadnum;
        api->destroy(world);
        const auto ended = info();
        std::printf("world=%u mode=%s creates=%u deletes=%u steps=%u live_rss=%llu "
                    "live_threads=%d post_destroy_rss=%llu post_destroy_threads=%d\n",
                    world_index, adaptive ? "auto" : "fixed4", creates, deletes, steps,
                    live.pti_resident_size, live.pti_threadnum, ended.pti_resident_size,
                    ended.pti_threadnum);
        std::fflush(stdout);
    }
    REQUIRE(creates == deletes && single && multi && contacts && points_seen > contacts);
    REQUIRE(dlclose(library) == 0);
    std::printf("NATIVE_DONE worlds=%u creates=%u deletes=%u substeps=%u serial=%u parallel=%u "
                "output_releases=%u physical=%llu notifications=%llu peak_threads=%u seconds=%.6f\n",
                worlds, creates, deletes, steps, single, multi, releases,
                static_cast<unsigned long long>(points_seen), static_cast<unsigned long long>(contacts),
                peak_threads, std::chrono::duration<double>(std::chrono::steady_clock::now() - began).count());
}
