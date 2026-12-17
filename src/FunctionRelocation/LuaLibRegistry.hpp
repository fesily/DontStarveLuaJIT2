#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include "export.hpp"

namespace function_relocation {
    struct ModuleSections;

    // One entry of a static Lua library registration table.
    //
    // PUC Lua 5.1 registers every built-in library through a
    // `static const luaL_Reg` array — 16-byte `{const char *name,
    // lua_CFunction fn}` pairs terminated by `{NULL, NULL}`. The tables live in
    // one contiguous data block per module and are indexed by the library
    // openers, so the NAME side is data the game itself carries: it identifies
    // the static helpers (`insert`, `sort`, `concat`, …) that no symbol table
    // lists on a stripped build.
    struct LuaLibRegEntry {
        std::string name;
        uintptr_t function = 0; // process VA of the helper
        uintptr_t table = 0;    // process VA of the luaL_Reg array
        // Body window to disassemble: the next entry of the same table, clamped
        // to [0x20, 0x300]. Table order is link order, so this is the same
        // over-estimate `function_leaf_size` exists to tolerate; callers that
        // need exact ends should intersect with the discovered function table.
        size_t bound = 0x100;
    };

    // Scan a loaded module for luaL_Reg tables. Reads live memory, so pointer
    // entries are already relocated on every platform (Mach-O rebases, PE base
    // relocations, ELF R_X86_64_RELATIVE). Returns entries in table order;
    // empty when the module carries no such tables.
    //
    // Detection: a slot is a candidate entry when the first word points into the
    // module's cstring section and reads as an identifier, and the second word
    // points into its text section. A run of `kMinTableEntries` consecutive
    // candidates is a table. Reads stay inside enumerated sections, so no
    // unmapped page is touched.
    FUNCTION_RELOCATION_API std::vector<LuaLibRegEntry> scan_lua_lib_registry(const ModuleSections &module);
} // namespace function_relocation
