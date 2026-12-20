#pragma once

namespace multi {
#ifdef DJ_BLOCKS
inline void Context::end_block() {
    DJProfile p{};
    if (!mode || api->profile(host, &p) != mode) fatal("block end");
    emit_model("JBLOCK %llu %llu %u %c %u %u %u %u %u %u %.3f %.3f %.3f %.3f %.3f %.3f %.3f\n",
               g_metrics.step_calls - prior_calls, g_metrics.step_ns_total - prior_ns, delivered - prior_sent,
               mode, p.steps, p.contacts, p.points[0], p.points[1], p.points[2], p.points[3],
               p.update, p.gather, p.extract, p.merge, p.sort, p.pack, dispatch_ns * .001);
    mode = 0;
}

inline void Context::rotate() {
    // Target 16 balanced blocks in 300 ticks. Never split an outer call.
    if (block >= 15 || (steps - origin) * 16 < (block + 1) * 600) return;
    end_block();
    ++block;
    prior_ns = g_metrics.step_ns_total;
    prior_calls = g_metrics.step_calls;
    prior_sent = delivered;
    dispatch_ns = 0;
    if (!(mode = api->profile(host, nullptr))) fatal("next block");
}
#endif

inline void Context::begin_window(void *world) {
#ifdef DJ_MOTION
    motion_writes = 0;
    for (auto &b : motion) b = {};
#endif
#ifdef DJ_FREEZE
    frozen = query::begin(serial, static_cast<btDiscreteDynamicsWorld *>(world));
#ifdef DJ_MOTION_ABBA
    trial.begin(query::records[serial].window);
#endif
#endif
#ifdef DJ_PHASES
    phases = {};
    for (auto &v : outer_ns) v = 0;
#endif
    unsigned notified = 0;
#ifdef DJ_EVENTS
    notified = delivered;
    window_forces = force_commands;
#endif
    emit_model("JWORLD_WINDOW %u %u %u %u\n", calls, steps, epoch, notified);
#ifdef DJ_CONTACT_AUDIT
    auditing = true;
#endif
#ifdef DJ_ABLATION
    if (!host || !(mode = api->profile(host, nullptr))) fatal("profile begin");
    dispatch_ns = 0;
#ifdef DJ_BLOCKS
    origin = steps;
    prior_sent = delivered;
#endif
#endif
#ifdef DJ_SPARSE
    window_physical = physical;
#endif
}

#ifdef DJ_MOTION
void sync(void *world, unsigned kind) {
    auto *ctx = find(world);
    if (!ctx || !ctx->sampling) return;
    ctx->bucket = kind;
    ++ctx->sync_id;
    ++ctx->motion[kind].syncs;
}

void observe(void *world, btRigidBody *body, const btTransform *transform) {
    auto *ctx = find(world);
    if (!ctx || !ctx->sampling) return;
    if (ctx->bucket >= 3) ctx->fatal("motion outside sync");
    auto &b = ctx->motion[ctx->bucket];
    ++b.setters;
    b.active += body->isActive();
    auto *proxy = body->getBroadphaseHandle();
    unsigned slot = proxy ? ctx->lookup(proxy->m_uniqueId) : 0;
    // A zero-substep call may see a body not yet imported into Jolt.
    if (!slot || ctx->entries[slot].identity != body) {
        ++b.cold;
        return;
    }
    auto &last = ctx->history[slot];
    const auto generation = ctx->entries[slot].generation;
    const auto &p = transform->getOrigin();
    if (generation != last.generation || last.state != body->getMotionState() ||
        last.sync + 1 != ctx->sync_id) {
        ++b.cold;
    } else {
        const bool equal = last.x == p.x() && last.y == p.y() && last.z == p.z();
        const bool same = last.call == ctx->calls;
        b.equal += equal;
        b.same_call += same;
        b.equal_in_call += equal && same;
        b.near += !equal && (p - btVector3(last.x, last.y, last.z)).length2() <= 1.e-8f;
    }
    last = {generation, ctx->calls, ctx->sync_id, body->getMotionState(), p.x(), p.y(), p.z()};
}
#endif

#ifdef DJ_PHASES
unsigned long long clock_ns() { return now_ns(kClockMonotonic); }
void account(void *world, unsigned index, unsigned long long start) {
    const auto elapsed = clock_ns() - start;
    if (auto *ctx = find(world)) ctx->outer_ns[index] += elapsed;
}
#endif

void snapshot(void *world) {
    auto *ctx = find(world);
    if (!ctx || ctx->busy) __builtin_trap();
#ifdef DJ_QUERIES
    query::stop(ctx->serial, static_cast<btDiscreteDynamicsWorld *>(world));
#ifdef DJ_FREEZE
    ctx->frozen = __atomic_load_n(&query::records[ctx->serial].frozen, __ATOMIC_ACQUIRE);
#endif
#endif
#ifdef DJ_EVENTS
    ctx->report();
#ifdef DJ_MOTION_ABBA
    auto &t = ctx->trial;
    ctx->emit_model("JMAB %u %llu %llu %llu %llu %llu %llu %llu %llu\n", unsigned(t.merge),
                    t.syncs[0], t.syncs[1], t.syncs[2], t.mid, t.last, t.saved, t.rescued, t.ns);
    t.enabled = false;
#endif
#ifdef DJ_MOTION
    ctx->emit_model("JWRITES %llu\n", ctx->motion_writes);
    for (unsigned i = 0; i < 3; ++i) {
        const auto &b = ctx->motion[i];
        ctx->emit_model("JMOTION %u %llu %llu %llu %llu %llu %llu %llu %llu\n", i,
                        b.syncs, b.setters, b.active, b.cold, b.equal, b.near, b.same_call, b.equal_in_call);
    }
#endif
#ifdef DJ_PHASES
    const auto &p = ctx->phases;
    const auto &ns = ctx->outer_ns;
    ctx->emit_model("JAABB %llu %llu %llu %llu %llu %llu\n",
                    p.body_ns, p.write_aabb, p.asleep, p.equal, p.equal_asleep, p.skipped);
    ctx->emit_model("JOUTER %llu %llu %llu %llu %llu %llu\n",
                    ns[0], ns[1], ns[2], ns[3], ns[4], ns[5]);
    ctx->emit_model("JPHASES %llu %llu %llu %.3f %.3f %.3f %llu %llu %llu %llu %llu %llu\n",
                    p.calls, p.steps, p.writes, p.host_us.input_us, p.host_us.update_us,
                    p.host_us.output_us, p.check, p.body_ns + p.write_aabb, p.pairs, p.baseline, p.enqueue_ns, p.dispatch_ns);
#endif
    ctx->emit_model("JFORCE %llu\n", ctx->force_commands - ctx->window_forces);
#ifdef DJ_BLOCKS
    ctx->end_block();
#elif defined(DJ_ABLATION)
    DJProfile p{};
    if (!ctx->mode || ctx->api->profile(ctx->host, &p) != ctx->mode) ctx->fatal("profile end");
    ctx->emit_model("JABL %c %u %u %u %u %u %u %.3f %.3f %.3f %.3f %.3f %.3f %.3f\n",
                    ctx->mode, p.steps, p.contacts, p.points[0], p.points[1], p.points[2], p.points[3],
                    p.update, p.gather, p.extract, p.merge, p.sort, p.pack, ctx->dispatch_ns * .001);
    ctx->mode = 0;
#endif
#ifdef DJ_SPARSE
    ctx->emit_model("JSPARSE %llu\n", ctx->physical - ctx->window_physical);
#endif
#endif
    ctx->summary();
    ctx->emit_model("JWINDOW_END %u %u\n", ctx->calls, ctx->steps);
}
} // namespace multi
