// auto1060 diagnostic: one populated world, plus concurrent plane-only worlds.
extern "C" unsigned long pthread_self();
namespace world_scope {
unsigned long owner;
const World *active;
bool closed;

bool selected(const World *world) {
    return __atomic_load_n(&owner, __ATOMIC_ACQUIRE) == pthread_self() && active == world;
}

void select(const World *world) {
    if (world_body_count(world) <= 0) return;
    unsigned long thread = pthread_self(), expected = 0;
    if (!__atomic_compare_exchange_n(&owner, &expected, thread, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)
        && expected != thread) {
        emit_model("JWORLD_ERROR concurrent populated world %p\n", world);
        return;
    }
    if (closed || active == world) return;
    if (active) {
        emit_model("JWORLD_ERROR changed world %p\n", world);
        return;
    }
    active = world;
#ifdef DJ_EVENTS
    fixture.owner = thread;
#endif
    emit_model("JWORLD_BEGIN %p %d\n", world, world_body_count(world));
}

void boundary() {
    if (__atomic_load_n(&owner, __ATOMIC_ACQUIRE) != pthread_self() || !active || g_metrics.invalid)
        __builtin_trap();
    unsigned notifications = 0;
#ifdef DJ_EVENTS
    notifications = fixture.delivered;
#endif
    emit_model("JWORLD_WINDOW %llu %llu %u %u\n", g_metrics.step_calls, g_metrics.predict_calls,
               fixture.epoch, notifications);
}

void close() {
    active = nullptr;
    closed = true;
}
} // namespace world_scope
