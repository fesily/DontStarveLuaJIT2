#pragma once

namespace multi {
// Compare stable keys only: another world may be deleted during a lookup.
struct Slot {
    void *key;
    Context *ctx;
#ifdef DJ_RUNTIME_OPTIMIZED
    const void *bp, *cache;
#endif
};
Slot slots[8];
unsigned next;

Context *find(void *world) {
    if (!world) return nullptr;
    for (auto &slot : slots)
        if (__atomic_load_n(&slot.key, __ATOMIC_ACQUIRE) == world) return slot.ctx;
    return nullptr;
}

void attach(void *world) {
    auto *ctx = new Context{};
    ctx->serial = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED);
#ifdef DJ_QUERIES
    query::attach(ctx->serial, static_cast<btDiscreteDynamicsWorld *>(world));
#endif
    for (auto &slot : slots) {
        void *empty = nullptr;
        if (__atomic_compare_exchange_n(&slot.key, &empty, static_cast<void *>(&slot), false,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            slot.ctx = ctx;
#ifdef DJ_RUNTIME_OPTIMIZED
            ctx->scene = static_cast<btDiscreteDynamicsWorld *>(world);
            ctx->broadphase = ctx->scene->getBroadphase();
            ctx->cache = ctx->scene->getPairCache();
            __atomic_store_n(&slot.cache, ctx->cache, __ATOMIC_RELEASE);
            __atomic_store_n(&slot.bp, ctx->broadphase, __ATOMIC_RELEASE);
#endif
            __atomic_store_n(&slot.key, world, __ATOMIC_RELEASE);
#ifdef DJ_EXPERIMENTS
            ctx->emit_model("JNEW %p\n", world);
#endif
            return;
        }
    }
    ctx->fatal("registry full");
}

void detach(void *world) {
    for (auto &slot : slots) {
        if (__atomic_load_n(&slot.key, __ATOMIC_ACQUIRE) != world) continue;
        auto *ctx = slot.ctx;
#ifdef DJ_QUERIES
        query::detach(ctx->serial);
#endif
        if (__atomic_load_n(&ctx->busy, __ATOMIC_ACQUIRE)) ctx->fatal("destroy while stepping");
#ifdef DJ_RUNTIME_OPTIMIZED
        // Bullet's base destructor removes remaining proxies. Do not traverse dying bodies.
        if (ctx->frozen)
            static_cast<btDbvtBroadphase *>(ctx->broadphase)->m_deferedcollide = false;
        __atomic_store_n(&slot.bp, nullptr, __ATOMIC_RELEASE);
        __atomic_store_n(&slot.cache, nullptr, __ATOMIC_RELEASE);
#endif
        __atomic_store_n(&slot.key, static_cast<void *>(nullptr), __ATOMIC_RELEASE);
#ifdef DJ_EVENTS
#ifdef DJ_EXPERIMENTS
        ctx->report();
#endif
        ctx->reset_events();
#endif
        ctx->finish();
#ifdef DJ_EXPERIMENTS
        ctx->emit_model("JDESTROY %p %u %u\n", world, ctx->calls, ctx->steps);
#endif
        delete ctx;
        return;
    }
    emit_model("JWORLD_ERROR missing destructor context %p\n", world);
}
} // namespace multi
