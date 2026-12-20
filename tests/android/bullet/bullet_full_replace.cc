/*
 * DST Android 2.3.1 full Bullet replacement preload.
 *
 * Redirects libDontStarve's Bullet PLT/GOT entries, data relocations and
 * vtable function words to the matching symbols of this module. Generated
 * bullet_symbols.inc maps exported symbol names to this module's ELF offsets.
 */
#ifdef BT_FIXTURE_COLLISION_DIAG
#include "bullet_collision_diag.h"
#endif
#ifdef BT_FIXTURE_DST_BATCH
#include "bullet_dst_batch.h"
#endif
extern "C" {
extern char _ZTV13cConsoleInput[];
extern int mprotect(void *, unsigned long, int);
extern long write(int, const void *, unsigned long);
extern void *malloc(unsigned long);
extern void *calloc(unsigned long, unsigned long);
extern char __ehdr_start[];
extern int clock_gettime(int, void *);
#ifdef BT_FIXTURE_MOTION
extern unsigned long pthread_self();
extern unsigned char _ZN12cApplication19gUseThreadedPhysicsE;
#endif
struct lua_State;
extern void lua_pushcclosure(lua_State *, int (*)(lua_State *), int);
extern void lua_setfield(lua_State *, int, const char *);
extern int lua_toboolean(lua_State *, int);
#ifdef BT_FIXTURE_LUA_CONTACTS
extern const void *lua_topointer(lua_State *, int);
extern int lua_type(lua_State *, int);
#endif
}

#ifdef BULLET282_TEST_SINGLE_CHILD
extern int bt282SingleChildCalls();
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
extern unsigned long long bt282CompoundLeafHits();
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
extern unsigned long long bt282PairCacheHits();
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
extern unsigned long long bt282GetNeonCapsuleTestHits();
#endif

using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned int;
using u64 = unsigned long long;
using i64 = long long;

struct BulletSymbolEntry {
    const char *name;
    u64 offset;
};

#include "bullet_symbols.inc"

static constexpr u64 kConsoleInputVTableVa = 0xec99d8;
static constexpr u64 kPageSize = 0x4000;

struct Elf64Ehdr {
    u8 ident[16];
    u16 type, machine;
    u32 version;
    u64 entry, phoff, shoff;
    u32 flags;
    u16 ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};

struct Elf64Phdr {
    u32 type, flags;
    u64 offset, vaddr, paddr, filesz, memsz, align;
};

struct Elf64Dyn {
    i64 tag;
    u64 val;
};

struct Elf64Sym {
    u32 name;
    u8 info, other;
    u16 shndx;
    u64 value, size;
};

struct Elf64Rela {
    u64 offset;
    u64 info;
    i64 addend;
};

static constexpr u32 kPtLoad = 1;
static constexpr u32 kPtDynamic = 2;
static constexpr i64 kDtNull = 0;
static constexpr i64 kDtPltRelSz = 2;
static constexpr i64 kDtStrTab = 5;
static constexpr i64 kDtSymTab =6;
static constexpr i64 kDtRela = 7;
static constexpr i64 kDtRelaSz = 8;
static constexpr i64 kDtPltRel = 20;
static constexpr i64 kDtJmpRel = 23;
static constexpr i64 kDtGnuHash = 0x6ffffef5;
static constexpr u32 kRelaAbs64 = 257;
static constexpr u32 kRelaGlobDat = 1025;
static constexpr u32 kRelaJumpSlot = 1026;
static constexpr u32 kRelaRelative = 1027;
static constexpr u32 kPfExec = 1;
static constexpr u32 kPfWrite = 2;
static constexpr u32 kPfRead = 4;
static constexpr int kProtRead = 1;
static constexpr int kProtWrite = 2;
static constexpr int kProtExec = 4;

static bool same_str(const char *a, const char *b)
{
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

static u64 own_base();

static bool lookup_our(const char *name, u64 *address)
{
    u32 lo = 0, hi = kBulletSymbolCount;
    while (lo < hi) {
        u32 mid = lo + (hi - lo) / 2;
        int cmp = 0;
        const char *a = kBulletSymbols[mid].name;
        const char *b = name;
        while (*a && *a == *b) {
            ++a;
            ++b;
        }
        cmp = static_cast<int>(*a) - static_cast<int>(*b);
        if (cmp == 0) {
            *address = own_base() + kBulletSymbols[mid].offset;
            return true;
        }
        if (cmp < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return false;
}

static u64 own_base()
{
    return reinterpret_cast<u64>(__ehdr_start);
}

static u64 game_image_base()
{
    return reinterpret_cast<u64>(_ZTV13cConsoleInput) - kConsoleInputVTableVa;
}

#ifdef BT_FIXTURE_DST_BATCH
__attribute__((visibility("hidden"))) const void *btFixtureGameBase()
{
    return reinterpret_cast<const void *>(game_image_base());
}
#endif

static int segment_prot(const Elf64Phdr *phdr, u16 phnum, u64 base, u64 va)
{
    for (u16 i = 0; i < phnum; ++i) {
        if (phdr[i].type != kPtLoad)
            continue;
        if (va >= phdr[i].vaddr && va < phdr[i].vaddr + phdr[i].memsz) {
            int prot = 0;
            if (phdr[i].flags & kPfRead) prot |= kProtRead;
            if (phdr[i].flags & kPfWrite) prot |= kProtWrite;
            if (phdr[i].flags & kPfExec) prot |= kProtExec;
            (void)base;
            return prot;
        }
    }
    return kProtRead;
}

static void patch_word(u64 address, u64 value, const Elf64Phdr *phdr,
                       u16 phnum, u64 base)
{
    u64 page = address & ~(kPageSize - 1);
    int prot = segment_prot(phdr, phnum, base, address - base);
    mprotect(reinterpret_cast<void *>(page), kPageSize, prot | kProtWrite);
    *reinterpret_cast<u64 *>(address) = value;
    mprotect(reinterpret_cast<void *>(page), kPageSize, prot);
}

struct GameSymbol {
    u64 value;
    const char *name;
    u64 size;
};

struct ValueSlot {
    u64 value;
    const char *name;
};

static ValueSlot *g_value_table;
static u32 g_value_capacity;

static u32 hash_value(u64 value)
{
    value ^= value >> 33;
    value *= 0xff51afd7ed558ccdull;
    value ^= value >> 33;
    return static_cast<u32>(value);
}

static void insert_value_symbol(u64 value, const char *name)
{
    u32 mask = g_value_capacity - 1;
    u32 slot = hash_value(value) & mask;
    for (;;) {
        ValueSlot *entry = &g_value_table[slot];
        if (entry->value == 0) {
            entry->value = value;
            entry->name = name;
            return;
        }
        if (entry->value == value) {
            u64 unused;
            if (!lookup_our(entry->name, &unused) && lookup_our(name, &unused))
                entry->name = name;
            return;
        }
        slot = (slot + 1) & mask;
    }
}

static const char *lookup_value_symbol(u64 value)
{
    if (!g_value_table || !g_value_capacity)
        return nullptr;
    u32 mask = g_value_capacity - 1;
    u32 slot = hash_value(value) & mask;
    for (;;) {
        ValueSlot *entry = &g_value_table[slot];
        if (entry->value == 0)
            return nullptr;
        if (entry->value == value)
            return entry->name;
        slot = (slot + 1) & mask;
    }
}

static u64 count_dynsym(const u32 *gnu_hash, u32 *out_symoffset)
{
    if (!gnu_hash) {
        *out_symoffset = 1;
        return 0;
    }
    u32 nbuckets = gnu_hash[0];
    u32 symoffset = gnu_hash[1];
    u32 bloom_size = gnu_hash[2];
    const u8 *p = reinterpret_cast<const u8 *>(gnu_hash + 4);
    p += static_cast<u64>(bloom_size) * 8;
    const u32 *buckets = reinterpret_cast<const u32 *>(p);
    const u32 *chains = buckets + nbuckets;
    *out_symoffset = symoffset;
    u64 max_index = symoffset;
    for (u32 i = 0; i < nbuckets; ++i) {
        u32 index = buckets[i];
        if (index < symoffset)
            continue;
        const u32 *chain = chains + (index - symoffset);
        while ((*chain & 1u) == 0) {
            ++index;
            ++chain;
        }
        if (static_cast<u64>(index) + 1 > max_index)
            max_index = static_cast<u64>(index) + 1;
    }
    return max_index;
}

static char *append_text(char *p, const char *text)
{
    while (*text)
        *p++ = *text++;
    return p;
}

static char *append_u64(char *p, u64 value)
{
    char digits[24];
    int n = 0;
    do {
        digits[n++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    while (n)
        *p++ = digits[--n];
    return p;
}

static char *append_field(char *p, const char *name, u64 value)
{
    p = append_text(p, " ");
    p = append_text(p, name);
    *p++ = '=';
    return append_u64(p, value);
}

struct Timespec {
    long tv_sec;
    long tv_nsec;
};
static constexpr int kClockRealtime = 0;
static constexpr int kClockMonotonic = 1;

static u64 now_ns(int clock_id)
{
    Timespec ts = {0, 0};
    clock_gettime(clock_id, &ts);
    return static_cast<u64>(ts.tv_sec) * 1000000000ull +
           static_cast<u64>(ts.tv_nsec);
}

static int world_body_count(void *world)
{
    if (!world)
        return 0;
    return *reinterpret_cast<int *>(static_cast<char *>(world) + 0x144);
}

struct MetricState {
#ifdef BT_FIXTURE_MOTION
    unsigned long owner;
    void *stepping;
    u64 motion_sync_calls, motion_sync_ns;
    u64 motion_queued, motion_flushed, motion_flushes;
#endif
#ifdef BULLET282_TEST_SINGLE_CHILD
    u64 single_child_hits;
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
    u64 compound_leaf_hits;
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
    u64 pair_cache_hits;
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
    u64 neon_capsule_hits;
#endif
#ifdef BT_FIXTURE_LUA_CONTACTS
    const void *contact_function;
    u64 contact_pcalls, matched_pcalls, matched_callbacks;
#endif
    u64 predict_calls;
    u64 bodies_total;
    u64 predict_ns_total;
    u64 predict_ns_max;
    u64 step_calls;
    u64 step_ns_total;
    u64 step_ns_max;
    u64 collision_ns_total;
    u64 island_ns_total;
    u64 solve_ns_total;
    u64 integrate_ns_total;
    unsigned dynamic_bodies;
    unsigned active_bodies;
    unsigned sleeping_bodies;
    unsigned wants_deactivation;
    unsigned disabled_bodies;
    unsigned ccd_bodies;
    unsigned manifolds;
    unsigned constraints;
    unsigned predictive_manifolds;
    unsigned solver_iterations;
    unsigned solver_mode;
    unsigned min_solver_batch;
    unsigned use_continuous;
    unsigned speculative;
    u64 manifolds_total;
    u64 active_total;
    u64 phase_calls[5];
    u64 submissions[5];
    u64 tasks[5];
    u64 max_bodies;
    u64 started_ns;
    void *world;
    bool invalid;
};

static MetricState g_metrics;
#ifdef BT_FIXTURE_LUA_CONTACTS
static int (*original_pcall)(lua_State *, int, int, int);
static bool pcall_seen;

static int trace_pcall(lua_State *L, int nargs, int nresults, int errfunc)
{
    if (!__atomic_load_n(&pcall_seen, __ATOMIC_RELAXED))
        __atomic_store_n(&pcall_seen, true, __ATOMIC_RELAXED);
    // The game stores a registry reference. Do not replace the global function:
    // match its identity on the stack immediately before the protected call.
    if (nargs == 12 && collision_diag::isSampling() && collision_diag::context.in_processed) {
        ++g_metrics.contact_pcalls;
        if (g_metrics.contact_function && lua_topointer(L, -nargs - 1) == g_metrics.contact_function) {
            ++g_metrics.matched_pcalls;
            if (!collision_diag::context.entered_lua) ++g_metrics.matched_callbacks;
            collision_diag::context.entered_lua = true;
        }
    }
    return original_pcall(L, nargs, nresults, errfunc);
}
#endif
static bool measuring;
static int phase = -1;
enum Phase { Predict, Collision, Islands, Solve, Integrate };

extern "C" void btFixtureSubmitted(int count)
{
    if (!measuring) return;
    if (phase < 0) {
        g_metrics.invalid = true;
        return;
    }
    ++g_metrics.submissions[phase];
    g_metrics.tasks[phase] += count;
}

static bool track_world(void *world)
{
    if (!measuring || world_body_count(world) <= 0) return false;
    if (!g_metrics.world) g_metrics.world = world;
    if (world != g_metrics.world) {
        g_metrics.invalid = true;
        return false;
    }
    return true;
}

#ifdef BT_FIXTURE_MOTION
static bool on_simulation_thread()
{
    return pthread_self() == g_metrics.owner && !_ZN12cApplication19gUseThreadedPhysicsE;
}

__attribute__((visibility("hidden"))) u64 btFixtureMotionBegin(void *world)
{
    if (!measuring || g_metrics.stepping != world) return 0;
    if (!on_simulation_thread()) {
        g_metrics.invalid = true;
        return 0;
    }
    return now_ns(kClockMonotonic);
}

__attribute__((visibility("hidden"))) void btFixtureMotionEnd(u64 started)
{
    g_metrics.motion_sync_ns += now_ns(kClockMonotonic) - started;
    ++g_metrics.motion_sync_calls;
    if (!on_simulation_thread()) g_metrics.invalid = true;
}
#endif

struct PhaseScope {
    int previous;
    explicit PhaseScope(int current) : previous(phase) {
        phase = current;
        ++g_metrics.phase_calls[current];
    }
    ~PhaseScope() { phase = previous; }
};

static void sample_world_state(void *world)
{
    char *w = static_cast<char *>(world);
    void **bodies = *reinterpret_cast<void ***>(w + 0x150);
    int count = *reinterpret_cast<int *>(w + 0x144);
    unsigned dynamic = 0, active = 0, sleeping = 0, wants = 0;
    unsigned disabled = 0, ccd = 0;
    for (int i = 0; i < count; ++i) {
        char *body = static_cast<char *>(bodies[i]);
        int flags = *reinterpret_cast<int *>(body + 0xe0);
        if ((flags & 3) != 0)
            continue;
        ++dynamic;
        int state = *reinterpret_cast<int *>(body + 0xec);
        if (state == 1 || state == 3 || state == 4)
            ++active;
        else if (state == 2)
            ++sleeping;
        else if (state == 5)
            ++disabled;
        if (state == 3)
            ++wants;
        float threshold = *reinterpret_cast<float *>(body + 0x118);
        if (threshold != 0.0f)
            ++ccd;
    }
    void *dispatcher = *reinterpret_cast<void **>(w + 0x28);
    unsigned manifolds = dispatcher
        ? static_cast<unsigned>(*reinterpret_cast<int *>(
              static_cast<char *>(dispatcher) + 0x14))
        : 0;
    g_metrics.dynamic_bodies = dynamic;
    g_metrics.active_bodies = active;
    g_metrics.sleeping_bodies = sleeping;
    g_metrics.wants_deactivation = wants;
    g_metrics.disabled_bodies = disabled;
    g_metrics.ccd_bodies = ccd;
    g_metrics.manifolds = manifolds;
    g_metrics.constraints = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0x124));
    g_metrics.predictive_manifolds = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0x1ac));
    g_metrics.solver_iterations = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0xa4));
    g_metrics.solver_mode = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0xd0));
    g_metrics.min_solver_batch = static_cast<unsigned>(
        *reinterpret_cast<int *>(w + 0xd8));
    g_metrics.use_continuous = *reinterpret_cast<unsigned char *>(w + 0x40);
    g_metrics.speculative = *reinterpret_cast<unsigned char *>(w + 0x17b);
}

static void log_metrics(u64 elapsed)
{
    u64 epoch_ns = now_ns(kClockRealtime);
#ifdef BT_FIXTURE_COLLISION_DIAG
    char buf[4096];
#else
    char buf[2048];
#endif
    char *p = buf;
    p = append_text(p, "[bullet282-metrics]");
    p = append_text(p, " profile=" BT_FIXTURE_PROFILE);
    p = append_field(p, "window_ns", elapsed);
    p = append_field(p, "invalid", g_metrics.invalid);
    p = append_field(p, "manifolds_total", g_metrics.manifolds_total);
    p = append_field(p, "active_total", g_metrics.active_total);
    p = append_field(p, "max_bodies", g_metrics.max_bodies);
    const char *names[] = {"predict", "collision", "islands", "solve", "integrate"};
    for (int i = 0; i < 5; ++i) {
        p = append_text(p, " ");
        p = append_text(p, names[i]);
        p = append_text(p, "_calls=");
        p = append_u64(p, g_metrics.phase_calls[i]);
        p = append_text(p, " ");
        p = append_text(p, names[i]);
        p = append_text(p, "_submissions=");
        p = append_u64(p, g_metrics.submissions[i]);
        p = append_text(p, " ");
        p = append_text(p, names[i]);
        p = append_text(p, "_tasks=");
        p = append_u64(p, g_metrics.tasks[i]);
    }
    p = append_field(p, "t_sec", epoch_ns / 1000000000ull);
    p = append_field(p, "t_nsec", epoch_ns % 1000000000ull);
    p = append_field(p, "calls", g_metrics.predict_calls);
    p = append_field(p, "bodies_total", g_metrics.bodies_total);
    p = append_field(p, "predict_us_total", g_metrics.predict_ns_total / 1000);
    p = append_field(p, "predict_us_max", g_metrics.predict_ns_max / 1000);
    p = append_field(p, "step_calls", g_metrics.step_calls);
    p = append_field(p, "step_us_total", g_metrics.step_ns_total / 1000);
    p = append_field(p, "step_us_max", g_metrics.step_ns_max / 1000);
#ifdef BT_FIXTURE_MOTION
    p = append_field(p, "motion_sync_calls", g_metrics.motion_sync_calls);
    p = append_field(p, "motion_sync_ns", g_metrics.motion_sync_ns);
    p = append_field(p, "motion_queued", g_metrics.motion_queued);
    p = append_field(p, "motion_flushed", g_metrics.motion_flushed);
    p = append_field(p, "motion_flushes", g_metrics.motion_flushes);
#endif
    p = append_field(p, "collision_us_total", g_metrics.collision_ns_total / 1000);
    p = append_field(p, "island_us_total", g_metrics.island_ns_total / 1000);
    p = append_field(p, "solve_us_total", g_metrics.solve_ns_total / 1000);
    p = append_field(p, "integrate_us_total", g_metrics.integrate_ns_total / 1000);
    p = append_field(p, "dynamic", g_metrics.dynamic_bodies);
    p = append_field(p, "active", g_metrics.active_bodies);
    p = append_field(p, "sleeping", g_metrics.sleeping_bodies);
    p = append_field(p, "wants_deact", g_metrics.wants_deactivation);
    p = append_field(p, "disabled", g_metrics.disabled_bodies);
    p = append_field(p, "ccd", g_metrics.ccd_bodies);
    p = append_field(p, "manifolds", g_metrics.manifolds);
    p = append_field(p, "constraints", g_metrics.constraints);
    p = append_field(p, "predictive", g_metrics.predictive_manifolds);
    p = append_field(p, "iterations", g_metrics.solver_iterations);
    p = append_field(p, "solver_mode", g_metrics.solver_mode);
    p = append_field(p, "min_batch", g_metrics.min_solver_batch);
    p = append_field(p, "use_ccd", g_metrics.use_continuous);
    p = append_field(p, "speculative", g_metrics.speculative);
#ifdef BT_FIXTURE_COLLISION_DIAG
    p = append_field(p, "diag_schema", 1);
#define BT_EMIT(name) p = append_field(p, "diag_" #name, collision_diag::stats.name);
    BT_DIAG_FIELDS(BT_EMIT)
#undef BT_EMIT
#ifdef BULLET282_TEST_SINGLE_CHILD
    p = append_field(p, "single_child_hits", g_metrics.single_child_hits);
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
    p = append_field(p, "compound_leaf_hits", g_metrics.compound_leaf_hits);
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
    p = append_field(p, "pair_cache_hits", g_metrics.pair_cache_hits);
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
    p = append_field(p, "neon_capsule_hits", g_metrics.neon_capsule_hits);
#endif
#ifdef BT_FIXTURE_LUA_CONTACTS
    p = append_field(p, "lua_probe_seen", __atomic_load_n(&pcall_seen, __ATOMIC_RELAXED));
    p = append_field(p, "lua_contact_known", g_metrics.contact_function != nullptr);
    p = append_field(p, "lua_contact_pcalls", g_metrics.contact_pcalls);
    p = append_field(p, "lua_contact_matches", g_metrics.matched_pcalls);
    p = append_field(p, "lua_contact_callbacks", g_metrics.matched_callbacks);
#endif
#endif
    *p++ = '\n';
    write(2, buf, static_cast<unsigned long>(p - buf));
}

// Invoked by the hosted world's console scripts, outside stepSimulation.
static int measurement_boundary(lua_State *L)
{
    if (lua_toboolean(L, 1)) {
        g_metrics = {};
#ifdef BT_FIXTURE_MOTION
        g_metrics.owner = pthread_self();
#endif
#ifdef BT_FIXTURE_DST_BATCH
        dst_motion_batch::reset_stats();
#endif
#ifdef BT_FIXTURE_LUA_CONTACTS
        if (lua_type(L, 2) == 6) // LUA_TFUNCTION
            g_metrics.contact_function = lua_topointer(L, 2);
#endif
#ifdef BT_FIXTURE_COLLISION_DIAG
        collision_diag::stats = {};
#endif
        g_metrics.started_ns = now_ns(kClockMonotonic);
        measuring = true;
    } else if (measuring) {
        measuring = false;
#ifdef BT_FIXTURE_MOTION
        if (g_metrics.stepping || !on_simulation_thread()) g_metrics.invalid = true;
#endif
#ifdef BT_FIXTURE_DST_BATCH
        const auto stats = dst_motion_batch::stats();
        g_metrics.motion_queued = stats.queued;
        g_metrics.motion_flushed = stats.flushed;
        g_metrics.motion_flushes = stats.flushes;
        if (stats.faults || stats.scopes_active != g_metrics.motion_sync_calls)
            g_metrics.invalid = true;
#endif
        log_metrics(now_ns(kClockMonotonic) - g_metrics.started_ns);
    }
    return 0;
}

static void (*original_openlibs)(lua_State *);
static void fixture_openlibs(lua_State *L)
{
    original_openlibs(L);
    lua_pushcclosure(L, measurement_boundary, 0);
    lua_setfield(L, -10002, "DST_BULLET_MEASURE"); // LUA_GLOBALSINDEX, Lua 5.1
}

using StepSimulationFn = int (*)(void *, float, int, float);
using PredictFn = void (*)(void *, float);
using NoArgFn = void (*)(void *);
using SolveFn = void (*)(void *, void *);
static StepSimulationFn g_orig_step;
static PredictFn g_orig_predict;
static NoArgFn g_orig_collision;
static NoArgFn g_orig_islands;
static PredictFn g_orig_integrate;
static SolveFn g_orig_solve;
static int g_step_hit_logged;
static int g_predict_hit_logged;

static int replace_step_probe(void *world, float time_step, int max_sub_steps,
                              float fixed_time_step)
{
    if (!g_step_hit_logged) {
        g_step_hit_logged = 1;
        static const char msg[] =
            "[bullet-full-replace] stepSimulation hit (module code active)\n";
        write(2, msg, sizeof(msg) - 1);
    }
    bool track = track_world(world);
    u64 started = track ? now_ns(kClockMonotonic) : 0;
#ifdef BT_FIXTURE_MOTION
    const auto previous_calls = g_metrics.predict_calls;
    const auto previous_syncs = g_metrics.motion_sync_calls;
    if (track) {
        if (g_metrics.stepping || !on_simulation_thread()) g_metrics.invalid = true;
        g_metrics.stepping = world;
    }
#endif
    int result = g_orig_step(world, time_step, max_sub_steps, fixed_time_step);
    if (track) {
#ifdef BT_FIXTURE_MOTION
        g_metrics.stepping = nullptr;
        const auto substeps = g_metrics.predict_calls - previous_calls;
        if (g_metrics.motion_sync_calls - previous_syncs != (substeps ? substeps : 1))
            g_metrics.invalid = true;
#endif
        u64 elapsed = now_ns(kClockMonotonic) - started;
        ++g_metrics.step_calls;
        g_metrics.step_ns_total += elapsed;
        if (elapsed > g_metrics.step_ns_max)
            g_metrics.step_ns_max = elapsed;
    }
    return result;
}

static void replace_predict_probe(void *world, float dt)
{
    if (!g_predict_hit_logged) {
        g_predict_hit_logged = 1;
        static const char msg[] =
            "[bullet-full-replace] predictUnconstraintMotion hit (module code active)\n";
        write(2, msg, sizeof(msg) - 1);
    }
    if (!track_world(world)) return g_orig_predict(world, dt);
    PhaseScope scope(Predict);
    u64 started = now_ns(kClockMonotonic);
    g_orig_predict(world, dt);
    u64 elapsed = now_ns(kClockMonotonic) - started;
    ++g_metrics.predict_calls;
    u64 count = world_body_count(world);
    g_metrics.bodies_total += count;
    if (count > g_metrics.max_bodies) g_metrics.max_bodies = count;
    g_metrics.predict_ns_total += elapsed;
    if (elapsed > g_metrics.predict_ns_max) g_metrics.predict_ns_max = elapsed;
}

static void replace_collision_probe(void *world)
{
    if (!track_world(world)) return g_orig_collision(world);
    PhaseScope scope(Collision);
#ifdef BT_FIXTURE_COLLISION_DIAG
    const auto previous = collision_diag::context;
#ifdef BT_DIAG_THREAD_HITS
    if (previous.active) g_metrics.invalid = true;
#endif
    collision_diag::context = {world, false, false, false};
#endif
#ifdef BULLET282_TEST_SINGLE_CHILD
    const int single_before = bt282SingleChildCalls();
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
    const auto leaf_before = bt282CompoundLeafHits();
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
    const auto cache_before = bt282PairCacheHits();
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
    const auto neon_before = bt282GetNeonCapsuleTestHits();
#endif
    u64 started = now_ns(kClockMonotonic);
    g_orig_collision(world);
    g_metrics.collision_ns_total += now_ns(kClockMonotonic) - started;
#ifdef BULLET282_TEST_SINGLE_CHILD
    g_metrics.single_child_hits += bt282SingleChildCalls() - single_before;
#endif
#ifdef BULLET282_TEST_COMPOUND_LEAF
    g_metrics.compound_leaf_hits += bt282CompoundLeafHits() - leaf_before;
#endif
#ifdef BULLET282_TEST_PAIR_CACHE
    g_metrics.pair_cache_hits += bt282PairCacheHits() - cache_before;
#endif
#ifdef BULLET282_TEST_NEON_CAPSULE
    g_metrics.neon_capsule_hits += bt282GetNeonCapsuleTestHits() - neon_before;
#endif
#ifdef BT_FIXTURE_COLLISION_DIAG
    collision_diag::context = previous;
#ifdef BT_DIAG_THREAD_HITS
    if (collision_diag::stats.nested_world) g_metrics.invalid = true;
#endif
#endif
    sample_world_state(world);
    g_metrics.manifolds_total += g_metrics.manifolds;
    g_metrics.active_total += g_metrics.active_bodies;
}

static void replace_islands_probe(void *world)
{
    if (!track_world(world)) return g_orig_islands(world);
    PhaseScope scope(Islands);
    u64 started = now_ns(kClockMonotonic);
    g_orig_islands(world);
    g_metrics.island_ns_total += now_ns(kClockMonotonic) - started;
}

static void replace_integrate_probe(void *world, float dt)
{
    if (!track_world(world)) return g_orig_integrate(world, dt);
    PhaseScope scope(Integrate);
    u64 started = now_ns(kClockMonotonic);
    g_orig_integrate(world, dt);
    g_metrics.integrate_ns_total += now_ns(kClockMonotonic) - started;
}

static void replace_solve_probe(void *world, void *info)
{
    if (!track_world(world)) return g_orig_solve(world, info);
    PhaseScope scope(Solve);
    u64 started = now_ns(kClockMonotonic);
    g_orig_solve(world, info);
    g_metrics.solve_ns_total += now_ns(kClockMonotonic) - started;
}

__attribute__((constructor)) static void bullet_full_replace_init(void)
{
    u64 base = game_image_base();
    const Elf64Ehdr *ehdr = reinterpret_cast<const Elf64Ehdr *>(base);
    const Elf64Phdr *phdr =
        reinterpret_cast<const Elf64Phdr *>(base + ehdr->phoff);
    const Elf64Dyn *dynamic = nullptr;
    for (u16 i = 0; i < ehdr->phnum; ++i) {
        if (phdr[i].type == kPtDynamic) {
            dynamic = reinterpret_cast<const Elf64Dyn *>(base + phdr[i].vaddr);
            break;
        }
    }
    if (!dynamic) {
        static const char err[] = "[bullet-full-replace] no dynamic segment\n";
        write(2, err, sizeof(err) - 1);
        return;
    }

    u64 symtab = 0, strtab = 0, rela = 0, relasz = 0, jmprel = 0, pltrelsz = 0;
    u64 gnu_hash = 0;
    i64 pltrel = 0;
    for (const Elf64Dyn *d = dynamic; d->tag != kDtNull; ++d) {
        switch (d->tag) {
        case kDtSymTab: symtab = base + d->val; break;
        case kDtStrTab: strtab = base + d->val; break;
        case kDtRela: rela = base + d->val; break;
        case kDtRelaSz: relasz = d->val; break;
        case kDtJmpRel: jmprel = base + d->val; break;
        case kDtPltRelSz: pltrelsz = d->val; break;
        case kDtPltRel: pltrel = static_cast<i64>(d->val); break;
        case kDtGnuHash: gnu_hash = base + d->val; break;
        default: break;
        }
    }
    if (!symtab || !strtab) {
        static const char err[] = "[bullet-full-replace] missing symbol tables\n";
        write(2, err, sizeof(err) - 1);
        return;
    }
    u32 symoffset = 1;
    u64 nsyms = count_dynsym(
        reinterpret_cast<const u32 *>(gnu_hash), &symoffset);
    if (nsyms == 0) {
        static const char err[] = "[bullet-full-replace] empty dynsym\n";
        write(2, err, sizeof(err) - 1);
        return;
    }
    const Elf64Sym *syms = reinterpret_cast<const Elf64Sym *>(symtab);
    const char *names = reinterpret_cast<const char *>(strtab);

    u32 cap = 1;
    while (cap < nsyms * 2)
        cap <<= 1;
    g_value_table = reinterpret_cast<ValueSlot *>(
        calloc(cap, sizeof(ValueSlot)));
    g_value_capacity = g_value_table ? cap : 0;

    for (u64 i = 1; i < nsyms; ++i) {
        if (syms[i].shndx == 0 || syms[i].value == 0)
            continue;
        const char *name = names + syms[i].name;
        if (name[0] == '\0')
            continue;
        u64 unused;
        if (syms[i].name && (name[0] == '_' && name[1] == 'Z' &&
                             name[2] == 'T' && name[3] == 'I'))
            continue;
        if (syms[i].name && (name[0] == '_' && name[1] == 'Z' &&
                             name[2] == 'T' && name[3] == 'S'))
            continue;
        insert_value_symbol(syms[i].value, name);
    }

    u64 patched_vtable = 0;
    u64 patched_jmprel = 0;
    u64 patched_dynrel = 0;

    for (u64 i = 1; i < nsyms; ++i) {
        if (syms[i].value == 0 || syms[i].size == 0)
            continue;
        const char *name = names + syms[i].name;
        if (!(name[0] == '_' && name[1] == 'Z' && name[2] == 'T' &&
              name[3] == 'V'))
            continue;
        u64 vtable = base + syms[i].value;
        u64 words = syms[i].size / 8;
        for (u64 w = 0; w < words; ++w) {
            u64 current = *reinterpret_cast<u64 *>(vtable + w * 8);
            if (!current)
                continue;
            const char *target = lookup_value_symbol(current - base);
            if (!target || target[0] == '\0')
                continue;
            if (target[0] == '_' && target[1] == 'Z' && target[2] == 'T' &&
                (target[3] == 'I' || target[3] == 'S'))
                continue;
            u64 replacement;
            if (!lookup_our(target, &replacement))
                continue;
            patch_word(vtable + w * 8, replacement, phdr, ehdr->phnum, base);
            ++patched_vtable;
        }
    }

    auto patch_rela = [&](u64 table, u64 size, bool plt_only, u64 *counter) {
        if (!table || size == 0)
            return;
        const Elf64Rela *entries = reinterpret_cast<const Elf64Rela *>(table);
        u64 count = size / sizeof(Elf64Rela);
        for (u64 i = 0; i < count; ++i) {
            u32 type = static_cast<u32>(entries[i].info & 0xffffffffu);
            u32 sym_index = static_cast<u32>(entries[i].info >> 32);
            if (sym_index == 0 || sym_index >= nsyms)
                continue;
            bool match = false;
            if (plt_only)
                match = (type == kRelaJumpSlot);
            else
                match = (type == kRelaGlobDat || type == kRelaAbs64);
            if (!match)
                continue;
            const char *name = names + syms[sym_index].name;
#ifdef BT_FIXTURE_LUA_CONTACTS
            if (plt_only && same_str(name, "lua_pcall")) {
                u64 location = base + entries[i].offset;
                original_pcall = *reinterpret_cast<int (**)(lua_State *, int, int, int)>(location);
                patch_word(location, reinterpret_cast<u64>(&trace_pcall), phdr, ehdr->phnum, base);
                continue;
            }
#endif
            if (plt_only && same_str(name, "luaL_openlibs")) {
                u64 location = base + entries[i].offset;
                original_openlibs = *reinterpret_cast<void (**)(lua_State *)>(location);
                patch_word(location, reinterpret_cast<u64>(&fixture_openlibs), phdr, ehdr->phnum, base);
                continue;
            }
            if (name[0] == '\0')
                continue;
            if (name[0] == '_' && name[1] == 'Z' && name[2] == 'T' &&
                (name[3] == 'I' || name[3] == 'S'))
                continue;
            u64 replacement;
            if (!lookup_our(name, &replacement))
                continue;
            u64 location = base + entries[i].offset;
            u64 old = *reinterpret_cast<u64 *>(location);
            if (old == replacement)
                continue;
            patch_word(location, replacement, phdr, ehdr->phnum, base);
            ++(*counter);
        }
    };
    patch_rela(jmprel, pltrelsz, true, &patched_jmprel);
    patch_rela(rela, relasz, false, &patched_dynrel);

    u64 world_vtable = base + 0xed9748;
    const int slot_indices[6] = {11, 13, 35, 36, 37, 38};
    const u64 replacements[6] = {
        reinterpret_cast<u64>(&replace_collision_probe),
        reinterpret_cast<u64>(&replace_step_probe),
        reinterpret_cast<u64>(&replace_predict_probe),
        reinterpret_cast<u64>(&replace_integrate_probe),
        reinterpret_cast<u64>(&replace_islands_probe),
        reinterpret_cast<u64>(&replace_solve_probe),
    };
    u64 module_predict = 0;
    lookup_our("_ZN23btDiscreteDynamicsWorld25predictUnconstraintMotionEf",
               &module_predict);
    u64 own_vtable = 0;
    bool have_own = lookup_our("_ZTV23btDiscreteDynamicsWorld", &own_vtable) != 0;
    u64 source_vtable = have_own ? own_vtable : world_vtable;
    g_orig_collision = reinterpret_cast<NoArgFn>(
        *reinterpret_cast<u64 *>(source_vtable + (2 + 11) * 8));
    g_orig_step = reinterpret_cast<StepSimulationFn>(
        *reinterpret_cast<u64 *>(source_vtable + (2 + 13) * 8));
    g_orig_predict = reinterpret_cast<PredictFn>(
        *reinterpret_cast<u64 *>(source_vtable + (2 + 35) * 8));
    g_orig_integrate = reinterpret_cast<PredictFn>(
        *reinterpret_cast<u64 *>(source_vtable + (2 + 36) * 8));
    g_orig_islands = reinterpret_cast<NoArgFn>(
        *reinterpret_cast<u64 *>(source_vtable + (2 + 37) * 8));
    g_orig_solve = reinterpret_cast<SolveFn>(
        *reinterpret_cast<u64 *>(source_vtable + (2 + 38) * 8));
    if (module_predict &&
        *reinterpret_cast<u64 *>(world_vtable + (2 + 35) * 8) == module_predict) {
        static const char ok[] =
            "[bullet-full-replace] world vtable predict slot is module code\n";
        write(2, ok, sizeof(ok) - 1);
    }
    for (int i = 0; i < 6; ++i)
        patch_word(world_vtable + (2 + slot_indices[i]) * 8,
                   replacements[i], phdr, ehdr->phnum, base);
    if (have_own) {
        u64 own_page = (own_vtable + (2 + 11) * 8) & ~(kPageSize - 1);
        mprotect(reinterpret_cast<void *>(own_page), kPageSize,
                 kProtRead | kProtWrite);
        for (int i = 0; i < 6; ++i)
            *reinterpret_cast<u64 *>(own_vtable + (2 + slot_indices[i]) * 8) =
                replacements[i];
        mprotect(reinterpret_cast<void *>(own_page), kPageSize, kProtRead);
    }

    char buf[256];
    char *p = buf;
    p = append_text(p, "[bullet-full-replace] installed profile=" BT_FIXTURE_PROFILE);
    p = append_field(p, "symbols", kBulletSymbolCount);
    p = append_field(p, "vtable", patched_vtable);
    p = append_field(p, "plt", patched_jmprel);
    p = append_field(p, "dyn", patched_dynrel);
    *p++ = '\n';
    write(2, buf, static_cast<unsigned long>(p - buf));
}
