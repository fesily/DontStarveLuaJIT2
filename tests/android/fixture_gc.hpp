#pragma once
#include "adaptive_gc.hpp"

namespace adaptive_gc {
    namespace hook = dst::sdk::hook;
    struct Stamp { long sec, ns; };
    extern "C" int clock_gettime(int, Stamp *);
    extern "C" unsigned long pthread_self();
    extern "C" int snprintf(char *, unsigned long, const char *, ...);
    static long now_us() {
        Stamp t{};
        if (clock_gettime(1, &t)) return 0;
        return t.sec * 1000000 + t.ns / 1000;
    }

    using Update = int (*)(void *, float);
    using GC = int (*)(void *, int, int);
    static hook::Patch update_patch, gc_patch;
    static uintptr_t base;

    // Guest plugins cannot assume host TLS. Only the active owner reads the
    // frame fields. Keep each game's debt stable across worker migrations.
    struct Frame {
        unsigned long owner;
        void *game;
        void *state;
        long start;
        bool spent;
        Policy policy;
        unsigned slices, late, cycles, redirects;
        long total_us, max_us;
    };
    static Frame frames[16];

    static int update(void *game, float dt) {
        auto original = reinterpret_cast<Update>(update_patch.previous);
        unsigned long tid = pthread_self();
        for (auto &f : frames) {
            if (__atomic_load_n(&f.owner, __ATOMIC_ACQUIRE) == tid) return original(game, dt);
        }
        for (auto &f : frames) {
            void *key = nullptr;
            if (!__atomic_compare_exchange_n(&f.game, &key, game, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)
                && key != game) continue;
            unsigned long empty = 0;
            if (!__atomic_compare_exchange_n(&f.owner, &empty, tid, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                break;
            f.start = now_us();
            f.spent = false;
            int result = original(game, dt);
            __atomic_store_n(&f.owner, 0ul, __ATOMIC_RELEASE);
            return result;
        }
        return original(game, dt);
    }

    static int collect(void *L, int op, int arg) {
        auto gc = reinterpret_cast<GC>(gc_patch.previous);
        auto lr = reinterpret_cast<uintptr_t>(__builtin_return_address(0)) - base;
        bool forced = lr == 0x7808a4 && op == 2;
        if (!forced && !(lr == 0x780930 && op == 5)) return gc(L, op, arg);
        unsigned long tid = pthread_self();
        for (auto &f : frames) {
            if (__atomic_load_n(&f.owner, __ATOMIC_ACQUIRE) != tid) continue;
            long start = now_us();
            if (!f.start || start < f.start) break;
            if (f.spent) return forced ? 0 : 1;
            f.spent = true;
            int used = gc(L, 3, 0);
            if (f.state != L) {
                f.state = L;
                f.policy = {used, 0};
                f.slices = f.late = f.cycles = f.redirects = 0;
                f.total_us = f.max_us = 0;
            }
            auto &p = f.policy;
            if (!p.begin(used, forced)) return 1;
            long elapsed = start - f.start;
            int budget = p.budget_us(elapsed >= frame_us ? frame_us : int(elapsed), used);
            // Mirror lj_gc_step_timelimit's deadline on the stock VM. STEP's
            // KiB argument is allocation debt, not bytes guaranteed reclaimed.
            int done, steps = 0;
            long end;
            do {
                int chunk = p.pending_kib ? chunk_kib : 0;
                done = gc(L, 5, chunk);
                p.pending_kib -= chunk;
                end = now_us();
                ++steps;
            } while (!done && end >= start && end - start < budget && steps < 65536);
            int after = gc(L, 3, 0);
            if (done == 1) p.finish(after);
            ++f.slices;
            f.late += elapsed >= frame_us;
            f.cycles += done == 1;
            f.redirects += forced;
            f.total_us += end - start;
            if (end - start > f.max_us) f.max_us = end - start;
            if (f.slices == 120) {
                char line[256];
                int n = snprintf(line, sizeof(line),
                    "GC_BATCH L=%p slices=120 late=%u cycles=%u redirects=%u us=%ld max=%ld heap=%d\n",
                    L, f.late, f.cycles, f.redirects, f.total_us, f.max_us, after);
                if (n > 0 && n < int(sizeof(line))) write(2, line, n);
                f.slices = f.late = f.cycles = f.redirects = 0;
                f.total_us = f.max_us = 0;
            }
            if (forced || done || end - start > budget + 5000) {
                char line[256];
                int n = snprintf(line, sizeof(line),
                    "GC_SLICE L=%p forced=%d done=%d elapsed=%ld budget=%d us=%ld steps=%d before=%d after=%d pending=%d start=%ld\n",
                    L, int(forced), done, elapsed, budget, end - start, steps, used, after, p.pending_kib, start);
                if (n > 0 && n < int(sizeof(line))) write(2, line, n);
            }
            // Only this engine loop treats nonzero as "stop stepping now".
            return forced ? 0 : 1;
        }
        return gc(L, op, arg);
    }

    static void remove() {
        if (gc_patch.installed()) hook::restore_slot(gc_patch);
        if (update_patch.installed()) hook::restore_slot(update_patch);
    }

    static bool install(const void *anchor) {
        base = reinterpret_cast<uintptr_t>(hook::image_base(anchor));
        auto game = hook::resolve_image_symbol(anchor, "_ZN5cGame6UpdateEf");
        auto gc = hook::resolve_image_symbol(anchor, "lua_gc");
        auto inc = hook::resolve_image_symbol(anchor, "_ZN11cSimulation25IncrementalGarbageCollectEv");
        if (!base || uintptr_t(game) != base + 0x65710c || uintptr_t(gc) != base + 0xc7b7d8 ||
            uintptr_t(inc) != base + 0x780850) return false;
        if (!hook::patch_plt(game, reinterpret_cast<void *>(update), update_patch) ||
            !hook::patch_plt(gc, reinterpret_cast<void *>(collect), gc_patch)) {
            remove();
            return false;
        }
        return true;
    }
}
