#pragma once

#if defined(DJ_RUNTIME) == defined(DJ_EXPERIMENTS)
#error "Select exactly one guest mode: DJ_RUNTIME or DJ_EXPERIMENTS"
#endif

// One instance per synchronous world. No Bullet addresses cross the ABI.
#include "backend_api.h"
#include "body_snapshot.hpp"
#ifdef DJ_TERRAIN_MODE
#include "terrain.hpp"
#endif

namespace live {
    constexpr unsigned capacity = 8192;
    struct World {
        struct Primitive {
            unsigned shape;
            float radius, half_height, offset, inv_mass, friction, restitution;

            bool differs(const Primitive &p) const {
                return shape != p.shape || radius != p.radius || half_height != p.half_height ||
                       offset != p.offset || inv_mass != p.inv_mass || friction != p.friction ||
                       restitution != p.restitution;
            }
        };
        struct Entry {
            BodySnapshot previous;
            btCollisionObject *identity;
            float angular_damping;
            unsigned seen, generation;
            int array_index;
            bool dynamic, active, primitive;
            Primitive config;
        };
        Entry entries[capacity];
        unsigned index[capacity], last, epoch, count, alive, meshes;
        unsigned available[capacity], retired[capacity], free_count, retired_count;
#ifdef DJ_EXPERIMENTS
        unsigned ops[DJ_FORCE + 1], created, reused, destroyed;
        u64 scan_ns;
#endif
#ifdef DJ_BOATS
        struct Boat {
            float radius;
            bool rim;
            unsigned partner, next;
            DJVec3 position;
        };
        Boat boats[capacity];
        unsigned joints;
#endif
        // Four deltas or one create/destroy per slot, plus old and new disjoint pairs.
        DJCommand commands[capacity * 6];
#ifdef DJ_TERRAIN_MODE
        DJMesh uploads[capacity];
        DJVec3 vertices[3 * 262144];
        btCollisionShape *terrain[capacity];
        unsigned upload_count, triangles;
#ifdef DJ_ABLATION
        int mode;
        u64 dispatch_ns;
#ifdef DJ_BLOCKS
        unsigned fixed_budget;
#endif
#endif
#if defined(DJ_SPARSE) || defined(DJ_ABLATION) || defined(DJ_CONTACT_AUDIT)
        unsigned listeners[capacity];
        u64 physical, window_physical;
#endif
#endif
        const DJApi *api;
        void *host;
        bool failed;
#ifdef DJ_MULTI
        unsigned serial;
        template<class... Args>
        void emit_model(const char *fmt, Args... args) {
            char line[960];
            int n = snprintf(line, sizeof(line), fmt, args...);
            if (n > 0 && n < int(sizeof(line))) ::emit_model("JCTX %u %s", serial, line);
        }
#endif

        void fail(const char *why) {
            if (!failed) emit_model("JLIVE_ERROR %u %s\n", epoch, why);
            failed = true;
        }

#ifdef DJ_EXPERIMENTS
        void summary() {
            if (!failed && epoch) {
                emit_model("JSLOTS %u %u %u %u %u\n", created, destroyed, reused, last, alive);
                emit_model("JLIVE_DONE %u\n", epoch);
            }
        }

        void advance(void *ptr, unsigned base, unsigned end);
#endif
        void finish();
        void start();
        int simulate(unsigned steps, DJOutput *out);

        unsigned &lookup(int id);
        void allocate_slot(unsigned &slot, btCollisionObject *obj, BodySnapshot t);
        void retire_missing();
        void rebuild_index();
        bool current(DJHandle h);
        void recycle();

        btCollisionShape *unwrap(btRigidBody &rb, float &offset);
        Primitive describe(btRigidBody &rb, btCollisionShape *s, float offset);
        void create(unsigned slot, btRigidBody &rb, BodySnapshot t);
        bool mesh(btCollisionObject *obj);

        DJBody &push(unsigned slot, unsigned op, BodySnapshot t);
        void update(unsigned slot, btRigidBody &rb, BodySnapshot t);
        void prepare(void *ptr);
        void save_baseline(void *ptr);
#ifdef DJ_BOATS
        void sync_boats(btDiscreteDynamicsWorld &w);
        void observe_boats(const DJOutput &out);
#endif
    };
}// namespace live

#include "host_bridge.hpp"
#include "body_slots.hpp"
#include "body_shapes.hpp"
#include "body_sync.hpp"
#ifdef DJ_BOATS
#include "boat_sync.hpp"
#endif
#ifdef DJ_EXPERIMENTS
#include "shadow_step.hpp"
#endif
