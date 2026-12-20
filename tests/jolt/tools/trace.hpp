// One diagnostic world per process. Never dereference a pointer saved from a previous step.
#include "body_snapshot.hpp"
namespace {
using TraceBody = live::BodySnapshot;
constexpr int trace_size = 8192;
TraceBody trace_previous[trace_size];
bool trace_first;

TraceBody trace_read(btCollisionObject *object) {
    auto snapshot = live::read_body(object);
    if (!snapshot.id) emit_model("JTRACE_ERROR invalid body %d\n", 0);
    return snapshot;
}

void trace_before(void *ptr, float dt, int step) {
    auto &world = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    const int n = world.getNumCollisionObjects();
    int moving = 0;
    emit_model("JTRACE_STEP %d %.9g %d %d %.9g\n", step, dt, n, int(trace_first), world.getGravity().y());
    for (int i = 0; i < n; ++i) {
        auto *obj = world.getCollisionObjectArray()[i];
        const auto current = trace_read(obj);
        moving += !obj->isStaticOrKinematicObject() && current.vx*current.vx + current.vz*current.vz > .0001f;
        if (current.group == 1024 && current.mask == 32 && !obj->isStaticOrKinematicObject())
            emit_model("JTRACE_OBS %d %.9g %.9g %.9g\n", current.id, current.x, current.y, current.z);
        if (!trace_first) continue;
        int slot = current.id % trace_size;
        while (trace_previous[slot].id && trace_previous[slot].id != current.id)
            slot = (slot + 1) % trace_size;
        auto &old = trace_previous[slot];
        if (!old.id) {
            emit_model("JTRACE_NEW %d %d\n", current.id, i);
            capture_input(ptr, dt, step, i);
            continue;
        }
        if (old.x != current.x || old.y != current.y || old.z != current.z)
            emit_model("JTRACE_POS %d %.9g %.9g %.9g\n", current.id, current.x, current.y, current.z);
        int axes = (current.vx != old.vx) | ((current.vy != old.vy) << 1) | ((current.vz != old.vz) << 2);
        if (axes) emit_model("JTRACE_VEL %d %d %.9g %.9g %.9g\n", current.id, axes,
                             current.vx, current.vy, current.vz);
        if (current.damping != old.damping)
            emit_model("JTRACE_DAMP %d %.9g\n", current.id, current.damping);
        if (current.group != old.group || current.mask != old.mask)
            emit_model("JTRACE_MASK %d %d %d\n", current.id, current.group, current.mask);
        old.id = -1; // tombstone preserves probe chains
    }
    if (trace_first)
        for (auto &body : trace_previous)
            if (body.id > 0) emit_model("JTRACE_DROP %d\n", body.id);
    emit_model("JTRACE_END %d %d\n", step, moving);
    trace_first = false;
}

void trace_after(void *ptr) {
    auto &world = *static_cast<btDiscreteDynamicsWorld *>(ptr);
    for (auto &entry : trace_previous) entry.id = 0;
    if (world.getNumCollisionObjects() >= trace_size) {
        emit_model("JTRACE_ERROR capacity %d\n", world.getNumCollisionObjects());
        return;
    }
    for (int i = 0; i < world.getNumCollisionObjects(); ++i) {
        const auto body = trace_read(world.getCollisionObjectArray()[i]);
        int slot = body.id % trace_size;
        while (trace_previous[slot].id) slot = (slot + 1) % trace_size;
        trace_previous[slot] = body;
    }
}
} // namespace
