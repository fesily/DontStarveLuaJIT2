#pragma once

// No measurement window, Lua registration or synthetic scheduling blocks.
#if defined(DJ_EXPERIMENTS) || defined(DJ_ABLATION) || defined(DJ_QUERIES) || defined(DJ_PHASES) || \
    defined(DJ_MOTION_ABBA) || defined(DJ_CONTACT_AUDIT) || defined(DJ_MOTION) || defined(DJ_BLOCKS)
#error "Window experiments must use the diagnostic guest, not runtime_step.hpp"
#endif
#if defined(DJ_RUNTIME_TRANSITIONS) && !defined(DJ_RUNTIME_OPTIMIZED)
#error "Transition tracing requires DJ_RUNTIME_OPTIMIZED"
#endif
#define DJ_RUNTIME
#define DJ_MULTI
#define DJ_EVENTS
#define DJ_BOATS
#define DJ_TERRAIN_MODE
#define DJ_SPARSE
#define DJ_SCHEDULE 0
#ifdef DJ_RUNTIME_OPTIMIZED
#define DJ_FREEZE
#include "dbvt_freeze.hpp"
#include "motion_batch.hpp"
#endif
#include "live.hpp"
#include "replace_live.hpp"
#include "multi.hpp"
#ifdef DJ_RUNTIME_OPTIMIZED
#include "runtime_queries.hpp"
#endif

static int replace_step_probe(World *world, float dt, int limit, float fixed) {
    auto *ctx = multi::find(world);
    if (!ctx) {
        emit_model("JWORLD_ERROR missing constructor %p\n", world);
        __builtin_trap();
    }
    ctx->open(world);
    int result = g_orig_step(world, dt, limit, fixed);
    ctx->complete(world);
    return result;
}

// Outside an outer step, preserve direct Bullet calls (including queries).
static void replace_predict_probe(World *world, float dt) {
    auto *ctx = multi::find(world);
    if (!ctx || !ctx->busy) return g_orig_predict(world, dt);
    ++ctx->steps;
    ctx->begin(world, dt);
}

static void replace_collision_probe(World *world) {
    auto *ctx = multi::find(world);
    if (!ctx || !ctx->busy) return g_orig_collision(world);
    ctx->clear_warmup(world);
}

static void replace_islands_probe(World *world) {
    auto *ctx = multi::find(world);
    if (!ctx || !ctx->busy) return g_orig_islands(world);
    ctx->validate(world);
}

static void replace_solve_probe(World *world, ContactSolverInfo &info) {
    auto *ctx = multi::find(world);
    if (!ctx || !ctx->busy) return g_orig_solve(world, info);
    ctx->solve();
}

static void replace_integrate_probe(World *world, float dt) {
    auto *ctx = multi::find(world);
    if (!ctx || !ctx->busy) return g_orig_integrate(world, dt);
    ctx->commit(world);
}
