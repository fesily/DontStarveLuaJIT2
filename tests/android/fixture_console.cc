/*
 * DST Android 2.3.1 fixture preload: keep stdin console input on Client0 only.
 *
 * Why this exists:
 *   libDontStarve.so creates a cConsoleInput (thread "StreamInput") for every
 *   cGame instance. Instance 4 (Overlay) and instance 0 (Client0) are both
 *   created at boot and both call std::getline(std::cin) on the same std::cin;
 *   their shared stream state corrupts stdin lines. Suppressing every reader
 *   except Client0 (GameIndex 0) makes the engine console usable from stdin.
 *
 * Layout comes from 3rd/dst/game_decompiler/types_android_2.3.1.hpp; the
 * static_asserts pin the fields the hook depends on.
 */
#include "../../3rd/dst/game_decompiler/types_android_2.3.1.hpp"
#include <stddef.h>

// Itanium C++ ABI symbol: vtable for ::cConsoleInput (ELF VA 0x0ec99d8).
extern char _ZTV13cConsoleInput[];

extern "C" {
extern int mprotect(void *, unsigned long, int);
extern long write(int, const void *, unsigned long);
}

// Minimal ELF64 definitions for resolving a libDontStarve JUMP_SLOT by name.
// Dynamic pointers (DT_SYMTAB/DT_STRTAB/DT_JMPREL) are link-time VAs relative
// to the image base, matching the guest loader's parsing.
using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned int;
using u64 = unsigned long long;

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
    long long tag;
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
    long long addend;
};

static constexpr u64 kConsoleInputVTableVa = 0xec99d8;
// libDontStarve.so ELF VA of the process-global Lua io.open write-sandbox flag
// (Ghidra: g_bLuaIoOpenWriteSandboxed).
static constexpr u64 kLuaIoOpenWriteSandboxedVa = 0xf47b80;
// WorldSim::SimThread constructor calls RakPeerInterface::Get64BitUniqueRandomNumber
// at 0x78c4d4; its return address is 0x78c4d8.
static constexpr u64 kWorldSeedCallerReturnVa = 0x78c4d8;
#ifndef FIXTURE_WORLD_SEED
#define FIXTURE_WORLD_SEED 0
#endif
static constexpr u64 kFixtureWorldSeed = FIXTURE_WORLD_SEED;
static constexpr u64 kPageSize = 0x4000;
static constexpr u32 kPtDynamic = 2;
static constexpr u32 kProtRead = 1;
static constexpr u32 kProtWrite = 2;
static constexpr long long kDtNull = 0;
static constexpr long long kDtPltRelSz = 2;
static constexpr long long kDtStrTab = 5;
static constexpr long long kDtSymTab = 6;
static constexpr long long kDtRela = 7;
static constexpr long long kDtPltRel = 20;
static constexpr long long kDtJmpRel = 23;

static bool streq(const char *a, const char *b)
{
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

static u64 dst_image_base()
{
    return reinterpret_cast<u64>(_ZTV13cConsoleInput) - kConsoleInputVTableVa;
}

// Direct pointer to a libDontStarve global variable by its ELF VA: read with
// *dst_global<T>(va), write with *dst_global<T>(va) = value. The base is
// derived from the resolved vtable symbol, so no hardcoded runtime address.
template <typename T>
static T *dst_global(u64 elf_va)
{
    return reinterpret_cast<T *>(dst_image_base() + elf_va);
}

// Pin the fields the hook actually dereferences to the 2.3.1 binary layout;
// catches a regenerated/retargeted header silently changing these fields.
static_assert(offsetof(cStreamInput, pNetworkManager) == 0x118, "manager backref offset");
static_assert(offsetof(cGameBase, nGameIndex) == 0x70, "game index offset");
static_assert(offsetof(cNetworkManager, pGame) == 0x2a8, "cGame* offset");

// Itanium ABI prefix of _ZTV13cConsoleInput: offset-to-top, typeinfo, D1, D0,
// then the cStreamInput::Main slot (slot 4, +0x20).
struct ConsoleInputVTable {
    void *offset_to_top;
    void *typeinfo;
    void *destructor_d1;
    void *destructor_d0;
    void (*stream_main)(void *);
};

using StreamMainFn = void (*)(void *);
static StreamMainFn g_orig_stream_main = nullptr;

using ConsoleEnabledFn = bool (*)();
static ConsoleEnabledFn g_orig_console_enabled = nullptr;

using Get64BitRandomFn = unsigned long long (*)();
static Get64BitRandomFn g_orig_get64_random = nullptr;

static u64 dst_image_base();

// Resolve a libDontStarve export's R_AARCH64_JUMP_SLOT and point it at
// replacement. Returns the original target (or null when the symbol has no
// JUMP_SLOT or the GOT page cannot be made writable).
static void *replace_plt_function(const char *symbol, void *replacement)
{
    u64 base = dst_image_base();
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
    if (dynamic == nullptr)
        return nullptr;

    u64 symtab = 0;
    u64 strtab = 0;
    u64 jmprel = 0;
    u64 pltrelsz = 0;
    long long pltrel = kDtRela;
    for (const Elf64Dyn *dyn = dynamic; dyn->tag != kDtNull; ++dyn) {
        switch (dyn->tag) {
        case kDtSymTab: symtab = base + dyn->val; break;
        case kDtStrTab: strtab = base + dyn->val; break;
        case kDtJmpRel: jmprel = base + dyn->val; break;
        case kDtPltRelSz: pltrelsz = dyn->val; break;
        case kDtPltRel: pltrel = static_cast<long long>(dyn->val); break;
        default: break;
        }
    }
    if (symtab == 0 || strtab == 0 || jmprel == 0 || pltrelsz == 0 ||
        pltrel != kDtRela)
        return nullptr;

    const Elf64Rela *rela = reinterpret_cast<const Elf64Rela *>(jmprel);
    const Elf64Sym *syms = reinterpret_cast<const Elf64Sym *>(symtab);
    const char *names = reinterpret_cast<const char *>(strtab);
    u64 count = pltrelsz / sizeof(Elf64Rela);
    for (u64 i = 0; i < count; ++i) {
        u32 sym_index = static_cast<u32>(rela[i].info >> 32);
        const Elf64Sym *sym = &syms[sym_index];
        if (!streq(names + sym->name, symbol))
            continue;
        u64 slot_addr = base + rela[i].offset;
        void *slot = reinterpret_cast<void *>(slot_addr);
        void *old = *reinterpret_cast<void **>(slot_addr);
        u64 page = slot_addr & ~(kPageSize - 1);
        if (mprotect(reinterpret_cast<void *>(page), kPageSize,
                     kProtRead | kProtWrite) != 0)
            return nullptr;
        *reinterpret_cast<void **>(slot_addr) = replacement;
        mprotect(reinterpret_cast<void *>(page), kPageSize, kProtRead);
        return old;
    }
    return nullptr;
}

static unsigned long long fixture_get64_random(unsigned long long time_value)
{
    void *caller = __builtin_return_address(0);
    u64 expected = dst_image_base() + kWorldSeedCallerReturnVa;
    if (reinterpret_cast<u64>(caller) == expected) {
        unsigned int target = static_cast<unsigned int>(kFixtureWorldSeed);
        unsigned int now = static_cast<unsigned int>(time_value);
        return static_cast<unsigned long long>(target - now);
    }
    return g_orig_get64_random ? g_orig_get64_random() : 0;
}

static bool fixture_console_enabled()
{
    static const char msg[] =
        "[android-fixture] PLT hook hit: GetConsoleEnabledConfiguration\n";
    write(2, msg, sizeof(msg) - 1);
    return g_orig_console_enabled ? g_orig_console_enabled() : true;
}

static void fixture_stream_main(void *self)
{
    cConsoleInput *input = static_cast<cConsoleInput *>(self);
    cNetworkManager *manager = input->base.pNetworkManager;
    cGame *game = manager ? manager->pGame : nullptr;

    if (game != nullptr && static_cast<int>(game->nGameIndex) > 0) {
        static const char msg[] = "[android-fixture] suppressed non-Client0 StreamInput\n";
        write(2, msg, sizeof(msg) - 1);
        return;
    }
    if (g_orig_stream_main)
        g_orig_stream_main(self);
}

__attribute__((constructor)) static void fixture_init(void)
{
    ConsoleInputVTable *vtable = reinterpret_cast<ConsoleInputVTable *>(_ZTV13cConsoleInput);
    g_orig_stream_main = vtable->stream_main;
    unsigned long page = reinterpret_cast<unsigned long>(vtable) & ~0x3fffUL;
    if (mprotect((void *)page, 0x4000, 3) != 0) {
        static const char msg[] = "[android-fixture] mprotect failed\n";
        write(2, msg, sizeof(msg) - 1);
        return;
    }
    vtable->stream_main = fixture_stream_main;
    mprotect((void *)page, 0x4000, kProtRead);
    static const char msg[] = "[android-fixture] console vtable hook installed\n";
    write(2, msg, sizeof(msg) - 1);

    if (kFixtureWorldSeed != 0) {
        g_orig_get64_random = reinterpret_cast<Get64BitRandomFn>(
            replace_plt_function(
                "_ZN6RakNet16RakPeerInterface26Get64BitUniqueRandomNumberEv",
                reinterpret_cast<void *>(fixture_get64_random)));
        if (g_orig_get64_random != nullptr) {
            static const char seed_msg[] =
                "[android-fixture] world seed hooked\n";
            write(2, seed_msg, sizeof(seed_msg) - 1);
        } else {
            static const char seed_err[] =
                "[android-fixture] world seed hook failed\n";
            write(2, seed_err, sizeof(seed_err) - 1);
        }
    }

    u8 sandboxed = *dst_global<u8>(kLuaIoOpenWriteSandboxedVa);
    static const char global_ok[] = "[android-fixture] global access ok: lua io write sandbox=";
    static const char zero[] = "0\n";
    static const char one[] = "1\n";
    write(2, global_ok, sizeof(global_ok) - 1);
    write(2, sandboxed ? one : zero, 2);

    g_orig_console_enabled = reinterpret_cast<ConsoleEnabledFn>(
        replace_plt_function(
            "_ZN11cSimulation30GetConsoleEnabledConfigurationEv",
            reinterpret_cast<void *>(fixture_console_enabled)));
    if (g_orig_console_enabled != nullptr) {
        static const char plt_msg[] =
            "[android-fixture] console PLT hook installed\n";
        write(2, plt_msg, sizeof(plt_msg) - 1);
    } else {
        static const char plt_err[] =
            "[android-fixture] console PLT hook failed\n";
        write(2, plt_err, sizeof(plt_err) - 1);
    }
}
