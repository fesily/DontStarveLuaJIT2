#pragma once

#include <stdint.h>

#if !defined(__ANDROID__) || !defined(__aarch64__)
#error Wrong target
#endif

struct __ret;
struct Entity;
struct Base {};
struct Simulation : Base {
    virtual void Update(float dt);
    __ret Update(double dt);
    auto IsPaused() const;
    static void Inspect(Entity const *);
    int mCount;
    uint8_t data[3];
    void Unsupported(void (*callback)(int));
};

namespace engine {
    struct State {
        Entity *entity;
    };
}// namespace engine
