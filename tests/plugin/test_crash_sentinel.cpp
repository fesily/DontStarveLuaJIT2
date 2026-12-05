// Crash sentinel state machine (util/Unsafedata.hpp).
//
// A failed boot blocks repeated attempts until the record is cleared.
#include "util/Unsafedata.hpp"

#include <filesystem>
#include <fstream>
#include <string>
#include <doctest/doctest.h>

namespace fs = std::filesystem;
using namespace ds::unsafedata;

static fs::path make_temp(const char *name) {
    auto dir = fs::temp_directory_path() / name;
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir);
    return dir / "unsafedata" / "luajit_crash.json";
}

static void put(const fs::path &p, const char *content) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary | std::ios::trunc) << content;
}

TEST_CASE("test_crash_sentinel/all") {
    // Missing record: inject and arm (directories created on demand).
    {
        auto p = make_temp("ds_crash_absent");
        REQUIRE(allow_inject(p));
        REQUIRE_EQ(read_sentinel(p), std::string{kArmed});
    }

    // An unresolvable root (dedicated server, no save dir) must not block boot.
    {
        REQUIRE(allow_inject(fs::path{}));
    }

    // Current and legacy crash records survive repeated stock boots.
    {
        auto p = make_temp("ds_crash_skip_until_confirmed");
        for (const auto *record : {kArmed, "{2}", "{crash}"}) {
            put(p, record);
            REQUIRE_FALSE(allow_inject(p));
            REQUIRE_FALSE(allow_inject(p));
            REQUIRE_EQ(read_sentinel(p), record);
        }
    }

    // A confirmed retry clears the contents through DST file IO.
    {
        auto p = make_temp("ds_crash_cleared");
        put(p, "");
        REQUIRE(allow_inject(p));
        REQUIRE_EQ(read_sentinel(p), std::string{kArmed});
    }

    // Native post-init removes an armed record, leaving legacy records alone.
    {
        auto p = make_temp("ds_crash_completed");
        put(p, "{2}");
        REQUIRE_FALSE(clear_armed_sentinel(p));
        REQUIRE_EQ(read_sentinel(p), "{2}");
        put(p, "");
        REQUIRE(allow_inject(p));
        REQUIRE_FALSE(clear_armed_sentinel(p));
        REQUIRE_FALSE(fs::exists(p));
        REQUIRE(allow_inject(p));
    }
}
