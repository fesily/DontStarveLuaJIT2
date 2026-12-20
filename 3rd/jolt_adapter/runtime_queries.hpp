#pragma once

// A broadphase and its cache belong to exactly one world. Like stepSimulation,
// queries and teardown on the same world must be serialized by the caller.
namespace multi {
void Context::try_freeze() {
    if (disabled || !confirmed) return;
    if (scene->getBroadphase() != broadphase) {
        if (frozen) fatal("changed frozen broadphase");
        disabled = true;
        return;
    }
    auto &bp = *static_cast<btDbvtBroadphase *>(broadphase);
    if (frozen) {
        if (!bp.m_deferedcollide) fatal("changed deferred mode");
        return;
    }
    if (bp.m_deferedcollide || scene->getDispatcher()->getNumManifolds()) {
        disabled = true;
        return;
    }
    dj_dbvt::freeze(bp, frozen);
#ifdef DJ_RUNTIME_TRANSITIONS
    emit_model("JRUNTIME freeze %u %u\n", serial, steps);
#endif
}

void Context::thaw() {
    if (!frozen) return;
    if (scene->getBroadphase() != broadphase) fatal("changed frozen broadphase");
    disabled = true;
#ifdef DJ_RUNTIME_TRANSITIONS
    emit_model("JRUNTIME thaw %u %u\n", serial, steps);
#endif
    // restore clears frozen before it re-enters the guarded DBVT methods.
    dj_dbvt::restore(*scene, *static_cast<btDbvtBroadphase *>(broadphase), frozen);
}

void stage(void *world, unsigned kind) {
    auto *ctx = find(world);
    if (ctx && ctx->busy) ctx->sync_kind = kind + 1;
}
} // namespace multi

bool dj_motion_sync(btDiscreteDynamicsWorld *world, btAlignedObjectArray<btRigidBody *> &bodies,
                    bool all, bool latency, float fixed, float local) {
    auto *ctx = multi::find(world);
    if (!ctx || !ctx->sync_kind) return false;
    const bool middle = ctx->sync_kind == 2;
    ctx->sync_kind = 0;
    if (all) {
        if (ctx->batch.pending) ctx->fatal("changed motion mode");
        return false;
    }
    if (!ctx->batch.pending && (!middle || !ctx->frozen)) return false;
    const auto counts = ctx->batch.sync(world, bodies, middle && ctx->frozen, latency, fixed, local);
#ifdef DJ_RUNTIME_TRANSITIONS
    if (counts.saved && !ctx->merge_seen) {
        ctx->merge_seen = true;
        emit_model("JRUNTIME merge %u %u %u\n", ctx->serial, ctx->steps, counts.saved);
    }
#else
    (void)counts;
#endif
    return true;
}

btOverlappingPairCache *dj_cleanup_cache(btCollisionWorld *world) {
    auto *ctx = multi::find(world);
    if (ctx && ctx->frozen && ctx->broadphase == world->getBroadphase()) return ctx->cache;
    return world->getPairCache();
}

void dj_runtime_query(const void *key, unsigned kind, bool calculate) {
    for (auto &slot : multi::slots) {
        const void *candidate = kind == 0 ? __atomic_load_n(&slot.key, __ATOMIC_ACQUIRE)
            : __atomic_load_n(kind == 1 ? &slot.bp : &slot.cache, __ATOMIC_ACQUIRE);
        if (candidate != key) continue;
        auto *ctx = slot.ctx;
        // Only the concrete DBVT entry during a real Jolt commit proves the cast.
        if (calculate && ctx->busy && ctx->phase_id == 4) ctx->confirmed = true;
        ctx->thaw();
        return;
    }
}
