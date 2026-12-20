#include "backend_api.h"

extern void *dlopen(const char *, int);
extern void *dlsym(void *, const char *);

static volatile int initialized;

__attribute__((constructor)) static void init(void) {
    initialized = 1;
}

int probe(uint32_t threads, float *heights, int (*thread_count)(void), int *counts) {
    if (!initialized) return 1;
    // Bionic LP64 RTLD_NOW. Keep the library resident for the process lifetime.
    void *lib = dlopen(DJ_BACKEND_PATH, 2);
    if (!lib) return 2;
    const DJApi *(*get_api)(uint32_t) = (const DJApi *(*)(uint32_t))dlsym(lib, "dj_get_api");
    if (!get_api) return 6;
    const DJApi *api = get_api(DJ_ABI_VERSION);
    if (!api || api->version != DJ_ABI_VERSION || api->size < __builtin_offsetof(DJApi, supports_boats) ||
        !api->create || !api->step || !api->release || !api->destroy) return 3;

    DJConfig config = {64, threads, {0, -9.81f, 0}};
    counts[0] = thread_count();
    void *world = api->create(&config);
    if (!world) return 4;
    DJCommand cmd = {.op = DJ_CREATE, .body = {
        .motion = {.handle = {1, 1}, .position = {0, 2, 0}, .rotation = {.w = 1}, .active = 1},
        .shape = DJ_SPHERE, .group = 1, .mask = UINT32_MAX, .radius = 0.5f, .mass = 1}};
    int result = 0;
    for (int i = 0; i < 2; ++i) {
        DJOutput out = {0};
        int status = api->step(world, i ? 0 : &cmd, i ? 0 : 1, 1.0f / 60, 1, &out);
        if (status != DJ_OK) {
            result = 10 * (i + 1) + status;
            break;
        }
        if (out.motion_count != 1 || !out.motions || out.motions->handle.slot != 1 ||
            out.motions->handle.generation != 1) {
            result = 5;
        } else {
            heights[i] = out.motions->position.y;
        }
        api->release(world);
        if (result) break;
    }
    counts[1] = thread_count();
    api->destroy(world);
    counts[2] = thread_count();
    return result;
}
