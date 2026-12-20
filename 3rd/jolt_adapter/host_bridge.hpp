#pragma once

extern "C" void *dlopen(const char *, int);
extern "C" void *dlsym(void *, const char *);

namespace live {
    inline void World::finish() {
        if (host) api->destroy(host);
        host = nullptr;
#ifdef DJ_EXPERIMENTS
        summary();
        created = reused = destroyed = 0;
#endif
        for (auto &v: index) v = 0;
        last = epoch = free_count = retired_count = 0;
        failed = false;
    }

    inline void World::start() {
        static void *library;
        static unsigned loading;
        while (__atomic_exchange_n(&loading, 1, __ATOMIC_ACQUIRE)) {}
        if (!library) library = dlopen(DJ_BACKEND_PATH, 2);
        auto *lib = library;
        __atomic_store_n(&loading, 0, __ATOMIC_RELEASE);
        if (!lib) return fail("load");
        auto get = reinterpret_cast<decltype(&dj_get_api)>(dlsym(lib, "dj_get_api"));
        api = get ? get(DJ_ABI_VERSION) : nullptr;
        if (!api || api->version != DJ_ABI_VERSION || api->size < __builtin_offsetof(DJApi, supports_boats) ||
            !api->create || !api->destroy || !api->step || !api->release || !api->timing)
            return fail("abi");
#ifdef DJ_BOATS
        if (api->size < __builtin_offsetof(DJApi, step_mesh) || !api->supports_boats) return fail("boat abi");
#endif
#ifdef DJ_TERRAIN_MODE
        if (api->size < __builtin_offsetof(DJApi, step_sparse) || !api->step_mesh) return fail("terrain abi");
#if defined(DJ_SPARSE) || defined(DJ_ABLATION)
        if (api->size < __builtin_offsetof(DJApi, profile) || !api->step_sparse) return fail("sparse abi");
#endif
#ifdef DJ_ABLATION
        if (api->size < __builtin_offsetof(DJApi, block_budget) || !api->profile) return fail("profile abi");
#ifdef DJ_BLOCKS
        if (api->size < __builtin_offsetof(DJApi, supports_force) || !api->block_budget || !(fixed_budget = api->block_budget()))
            return fail("block budget");
#endif
#endif
#endif
#ifndef DJ_SCHEDULE
#define DJ_SCHEDULE 4
#endif
        DJConfig cfg{capacity, DJ_SCHEDULE == 1 ? 1u : 4u, {0, -40, 0}};
        if (!api->create_adaptive || !api->update_budget) return fail("scheduler");
        host = DJ_SCHEDULE == 0 ? api->create_adaptive(&cfg) : api->create(&cfg);
        if (!host) fail("create");
    }

    inline int World::simulate(unsigned steps, DJOutput *out) {
#if defined(DJ_SPARSE) || defined(DJ_ABLATION)
#ifdef DJ_ABLATION
        if (mode == 'D')
#endif
        {
            unsigned points = 0;
            int status = api->step_sparse(host, commands, count, 1.f / 60, steps, out, uploads, upload_count,
                                          listeners, capacity, &points);
            physical += points;
            return status;
        }
#endif
#ifdef DJ_TERRAIN_MODE
        if (upload_count)
            return api->step_mesh(host, commands, count, 1.f / 60, steps, out, uploads, upload_count);
#endif
        return api->step(host, commands, count, 1.f / 60, steps, out);
    }

}// namespace live
