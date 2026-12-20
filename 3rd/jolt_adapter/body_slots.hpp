#pragma once

namespace live {
    // At most capacity - 1 slots, including removals pending commit.
    inline unsigned &World::lookup(int id) {
        unsigned bucket = unsigned(id) % capacity;
        while (index[bucket] && entries[index[bucket]].previous.id != id)
            bucket = (bucket + 1) % capacity;
        return index[bucket];
    }

    // slot refers to the UID index bucket. A replacement must not inherit the old handle.
    inline void World::allocate_slot(unsigned &slot, btCollisionObject *obj, BodySnapshot t) {
        if (slot && entries[slot].seen == epoch) return fail("duplicate uid");
        if (!free_count && last + 1 >= capacity) return fail("capacity");
        if (free_count) {
            slot = available[--free_count];
#ifdef DJ_EXPERIMENTS
            ++reused;
#endif
        } else
            slot = ++last;
        unsigned generation = entries[slot].generation + 1;
        if (!generation) return fail("generation overflow");
#ifdef DJ_EXPERIMENTS
        ++created;
#endif
        entries[slot] = {};
        entries[slot].generation = generation;
#ifdef DJ_BOATS
        boats[slot] = {};
#endif
#ifdef DJ_TERRAIN_MODE
        terrain[slot] = nullptr;
#endif
        entries[slot].identity = obj;
        entries[slot].previous = t;
    }

    inline void World::retire_missing() {
        for (unsigned i = 1; i <= last; ++i) {
            auto &e = entries[i];
            if (e.identity && e.seen != epoch) {
                push(i, DJ_DESTROY, {});
                retired[retired_count++] = i;
                e.identity = nullptr;
            }
        }
    }

    inline void World::rebuild_index() {
        for (auto &v: index) v = 0;
        for (unsigned i = 1; i <= last; ++i)
            if (entries[i].identity) lookup(entries[i].previous.id) = i;
    }

    inline bool World::current(DJHandle h) {
        return h.slot && h.slot <= last && entries[h.slot].identity &&
               entries[h.slot].seen == epoch && entries[h.slot].generation == h.generation;
    }

    // Only after the host accepted destroys and no queued contacts remain.
    inline void World::recycle() {
        if (failed) return;
#ifdef DJ_EXPERIMENTS
        destroyed += retired_count;
#endif
        while (retired_count) available[free_count++] = retired[--retired_count];
    }

}// namespace live
