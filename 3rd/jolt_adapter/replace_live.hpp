// Per-world substep solver. Bullet retains its clock, tick hooks and query proxies.
#ifdef DJ_EVENTS
#include <stdlib.h>
extern "C" unsigned long pthread_self();
extern "C" unsigned char _ZN12cApplication19gUseThreadedPhysicsE;
#endif
#ifdef DJ_PHASES
extern btScalar gContactBreakingThreshold;
#endif
namespace takeover {
using namespace live;
struct Solver : live::World {
#ifdef DJ_MOTION
    u64 motion_writes;
#endif
DJOutput output;
unsigned phase_id, seen[capacity];
#ifdef DJ_FREEZE
bool frozen;
#endif
#ifdef DJ_PHASES
struct {
    DJTiming host_us;
    u64 check, write_aabb, pairs, baseline, enqueue_ns, dispatch_ns, writes, steps, calls;
    u64 body_ns, asleep, equal, equal_asleep, skipped;
} phases;
btRigidBody *pending_aabb[capacity];

bool same_bounds(btDiscreteDynamicsWorld &w, btRigidBody *r);
#endif

[[noreturn]] void stop(const char *reason) {
    emit_model("JTAKE_ERROR %u %s\n", epoch, reason);
    __builtin_trap();
}

void begin(void *ptr, float dt) {
    if (phase_id || dt != 1.f / 60) stop("predict");
    prepare(ptr);
    if (failed) stop("input");
    phase_id = 1;
}

void clear_warmup(void *ptr) {
    if (phase_id != 1) stop("collision");
    auto &w = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    if (epoch == 1) {
        auto *cache = w.getPairCache();
        auto &pairs = cache->getOverlappingPairArray();
        for (int i = 0; i < pairs.size(); ++i)
            cache->cleanOverlappingPair(pairs[i], w.getDispatcher());
    }
    if (w.getDispatcher()->getNumManifolds()) stop("manifolds");
    phase_id = 2;
}

void validate(void *ptr) {
    auto &w = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    int expected = 0;
#ifdef DJ_BOATS
    expected = int(joints);
#endif
    if (phase_id != 2 || w.btDiscreteDynamicsWorld::getNumConstraints() != expected) stop("constraints");
    for (int i = 0; i < w.getNumCollisionObjects(); ++i) {
        auto *r = btRigidBody::upcast(w.getCollisionObjectArray()[i]);
        if (!r || !r->getInvMass()) continue;
        if (r->getCcdMotionThreshold() || !r->getTotalTorque().isZero()) stop("torque/ccd");
        if (!r->isActive()) continue;
        // Bullet retains total force across the outer step. Jolt supplies its
        // own gravity and clears applied forces after each Update.
        auto f = r->getTotalForce() - w.getGravity() * (1.f / r->getInvMass());
        if (f.isZero()) continue;
        if (api->size < sizeof(DJApi) || !api->supports_force) stop("force abi");
        unsigned slot = lookup(r->getBroadphaseHandle()->m_uniqueId);
        if (!slot || entries[slot].identity != r) stop("force identity");
        push(slot, DJ_FORCE, {}).motion.linear = {f.x(), f.y(), f.z()};
    }
    phase_id = 3;
}

bool valid(DJHandle h) {
    return current(h);
}

btVector3 vec(DJVec3 v) { return {v.x, v.y, v.z}; }

#ifdef DJ_EVENTS
unsigned long owner;
bool stepping;
DJContact *pending;
#ifdef DJ_CONTACT_AUDIT
unsigned char *sample;
bool auditing;
unsigned totals[4][4], entered[4][4];
#endif
unsigned reserved, queued;
#ifdef DJ_EXPERIMENTS
unsigned peak, skipped, delivered, serial_steps, parallel_steps;
u64 force_commands;
void report();
#endif

void enqueue();
void enter();
btCollisionObject *resolve(btDiscreteDynamicsWorld &w, DJHandle h);
void dispatch(void *ptr);
void reset_events();
#endif

void solve() {
    if (phase_id != 3 || simulate(1, &output) != DJ_OK ||
        output.motion_count != alive || (alive && !output.motions) || (output.contact_count && !output.contacts))
        stop("backend");
    phase_id = 4;
}

#ifdef DJ_EXPERIMENTS
void bounds_detail(const DJMotion &m, float speed2, btVector3 extent);
#endif

void commit(void *ptr) {
#ifdef DJ_PHASES
    auto stamp = now_ns(kClockMonotonic);
    auto split = [&](u64 &total) {
        auto end = now_ns(kClockMonotonic);
        total += end - stamp;
        stamp = end;
    };
#endif
    if (phase_id != 4) stop("integrate");
#ifdef DJ_BOATS
    observe_boats(output);
    if (failed) stop("boat output");
#endif
    auto &w = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    float speed2 = 0;
    unsigned written = 0;
    for (unsigned i = 0; i < alive; ++i) {
        auto &m = output.motions[i];
        unsigned slot = m.handle.slot;
        if (!valid(m.handle) || seen[slot] == epoch) stop("identity");
        seen[slot] = epoch;
        auto p = vec(m.position);
        auto extent = p.absolute();
        auto q = m.rotation;
        float s = vec(m.linear).length2();
        if (m.active > 1 || !vec(m.angular).isZero() || q.x || q.y || q.z || q.w != 1 ||
            !(s < 40000 && extent.x() < 1024 && extent.y() < 1024 && extent.z() < 1024 &&
              p.y() >= -2)) {
#ifdef DJ_EXPERIMENTS
            bounds_detail(m, s, extent);
#endif
            stop("bounds");
        }
        if (s > speed2) speed2 = s;
    }
    for (unsigned i = 0; i < output.contact_count; ++i) {
        auto &c = output.contacts[i];
        if (!valid(c.a) || !valid(c.b) || c.a.slot == c.b.slot ||
            !__builtin_isfinite(vec(c.point).length2()) ||
            !(btFabs(vec(c.normal).length2() - 1) < .001f)) stop("contact");
    }
#ifdef DJ_PHASES
    split(phases.check);
#endif
    for (unsigned i = 0; i < alive; ++i) {
        auto &m = output.motions[i];
        auto &e = entries[m.handle.slot];
        if (!e.dynamic) continue;
        auto *r = btRigidBody::upcast(e.identity);
        r->setLinearVelocity(vec(m.linear));
        r->setCenterOfMassTransform(btTransform(btQuaternion::getIdentity(), vec(m.position)));
        r->forceActivationState(m.active ? ACTIVE_TAG : ISLAND_SLEEPING);
        r->setDeactivationTime(0);
#ifdef DJ_PHASES
        pending_aabb[written] = r;
        phases.asleep += !m.active;
#elif defined(DJ_FREEZE)
        if (!frozen) w.updateSingleAabb(r);
#else
        w.updateSingleAabb(r);
#endif
        ++written;
    }
#ifdef DJ_MOTION
    motion_writes += written;
#endif
#ifdef DJ_PHASES
    split(phases.body_ns);
    for (unsigned i = 0; i < written; ++i) {
        auto *r = pending_aabb[i];
        if (same_bounds(w, r)) {
            ++phases.equal;
            phases.equal_asleep += !r->isActive();
            if (DJ_SKIP_EQUAL) {
                ++phases.skipped;
                continue;
            }
        }
        w.updateSingleAabb(r);
    }
    split(phases.write_aabb);
    phases.writes += written;
#endif
#ifdef DJ_FREEZE
    if (!frozen)
#endif
        w.getBroadphase()->calculateOverlappingPairs(w.getDispatcher());
#ifdef DJ_PHASES
    split(phases.pairs);
#endif
    save_baseline(ptr);
    if (failed) stop("baseline");
#ifdef DJ_PHASES
    split(phases.baseline);
#endif
#ifdef DJ_EVENTS
    enqueue();
#ifdef DJ_PHASES
    split(phases.enqueue_ns);
    const auto t = api->timing(host);
    phases.host_us.input_us += t.input_us;
    phases.host_us.update_us += t.update_us;
    phases.host_us.output_us += t.output_us;
    ++phases.steps;
#endif
#ifdef DJ_EXPERIMENTS
    force_commands += ops[DJ_FORCE];
    unsigned budget = api->update_budget(host);
    if (budget == 1) ++serial_steps;
    else if (budget == 4) ++parallel_steps;
    else stop("budget");
#endif
#else
    emit_model("JTAKE %u %u %u %u %u %u %u %u %.9g\n", epoch, alive, meshes, written,
               ops[DJ_CREATE], ops[DJ_DESTROY], ops[DJ_VELOCITY], output.contact_count, __builtin_sqrtf(speed2));
#endif
    api->release(host);
#ifndef DJ_EVENTS
    recycle();
#endif
    phase_id = 0;
}
};
} // namespace takeover

#ifdef DJ_EVENTS
#include "contact_dispatch.hpp"
#endif
#ifdef DJ_EXPERIMENTS
#include "solver_diagnostics.hpp"
#endif
