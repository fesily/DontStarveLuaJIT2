#include "util/platform.hpp"

#include <algorithm>
#include <string>
#include <doctest/doctest.h>

// Every -key=value the injector honours (force_enable_mods, lua_vm_type,
// -DST_Master, -enable_lua_debugger, -ugc_directory, ...) is read from this list.
// macOS has no /proc, so before util/DarwinCmdline.hpp the list was empty and each
// such option silently fell back to its default: the harness passed
// -force_enable_mods=... and the game never loaded the mod, with no error anywhere.
// CTest passes the marker below as a real argument.
TEST_CASE("host_cmdline/argv_tokens_are_visible") {
    const auto tokens = get_cmds();
    REQUIRE_FALSE(tokens.empty());
    const auto has_marker = std::ranges::any_of(tokens, [](const std::string &token) {
        return token == "--ds-cmdline-probe=ok";
    });
    CHECK(has_marker);
    CHECK(get_cmd().find("--ds-cmdline-probe=ok") != std::string::npos);
    // argv[0] names this executable, not something reconstructed from the cwd.
    CHECK(tokens.front().find("test_host_cmdline") != std::string::npos);
}
