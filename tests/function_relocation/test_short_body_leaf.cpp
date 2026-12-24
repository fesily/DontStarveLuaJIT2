// Regression: scan_by_short_body's unique-needle loop used to start at len=12
// even when the original leaf was shorter. `off = n - len + 1` then wrapped as
// size_t and `bytes[off + k]` read below the module image (crash dump:
// lua_status, leaf=5, read at lua51.dll - 1). A leaf shorter than the shortest
// needle must simply skip the needle scan.

#include "ModuleSections.hpp"
#include "support/fr_context_env.hpp"

#include <doctest/doctest.h>

#include <cstdint>
#include <cstring>
#include <vector>

TEST_CASE("test_short_body_leaf/short_leaf_skips_unique_needle_underflow") {
    REQUIRE(ensure_reloc_context());

    // lua_status body: movzx eax, byte ptr [rcx+0xa]; ret (5 bytes).
    std::vector<uint8_t> original_body(32, 0);
    const uint8_t code[] = {0x0f, 0xb6, 0x41, 0x0a, 0xc3};
    std::memcpy(original_body.data(), code, sizeof(code));
    // Target has no matching bytes and no matching function candidate.
    std::vector<uint8_t> target_body(32, 0);

    function_relocation::ModuleSections train{};
    train.details = {.name = "train",
                     .range = {reinterpret_cast<uintptr_t>(original_body.data()), original_body.size()},
                     .path = "train"};
    train.text = {reinterpret_cast<uintptr_t>(original_body.data()), original_body.size()};

    function_relocation::ModuleSections target{};
    target.details = {.name = "target",
                      .range = {reinterpret_cast<uintptr_t>(target_body.data()), target_body.size()},
                      .path = "target"};
    target.text = {reinterpret_cast<uintptr_t>(target_body.data()), target_body.size()};
    target.function_table.add({reinterpret_cast<uintptr_t>(target_body.data()),
                               reinterpret_cast<uintptr_t>(target_body.data()) + target_body.size()});

    function_relocation::Function original{};
    original.address = reinterpret_cast<uintptr_t>(original_body.data());
    original.size = sizeof(code);
    original.name = "tiny_leaf";
    original.module = &train;

    const uintptr_t hit =
            target.try_fix_func_address(original, nullptr, target.text.base_address + 1);
    REQUIRE_EQ(hit, uintptr_t{0});
}
