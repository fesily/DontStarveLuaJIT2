#pragma once

// The caller verifies DBVT identity and guards external queries while frozen.
namespace dj_dbvt {
inline void freeze(btDbvtBroadphase &bp, bool &frozen) {
    __atomic_store_n(&frozen, true, __ATOMIC_RELEASE);
    bp.m_deferedcollide = true;
}

inline unsigned restore(btDiscreteDynamicsWorld &world, btDbvtBroadphase &bp, bool &frozen) {
    // Restore runs exclusively on the world thread. Allow its own DBVT calls.
    __atomic_store_n(&frozen, false, __ATOMIC_RELEASE);
    unsigned refreshed = 0;
    for (int i = 0; i < world.getNumCollisionObjects(); ++i) {
        auto *obj = world.getCollisionObjectArray()[i];
        if (obj->isStaticOrKinematicObject()) continue;
        world.updateSingleAabb(obj);
        ++refreshed;
    }
    // Include proxies created while immediate pair generation was disabled.
    bp.calculateOverlappingPairs(world.getDispatcher());
    bp.m_deferedcollide = false;
    return refreshed;
}
} // namespace dj_dbvt
