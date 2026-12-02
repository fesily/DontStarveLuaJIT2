#include "core/ExternalPackFs.hpp"

#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <doctest/doctest.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;
using namespace ds::plugin;

namespace {

fs::path make_temp_dir(const char *name) {
    auto d = fs::temp_directory_path() / name;
    std::error_code ec;
    fs::remove_all(d, ec);
    fs::create_directories(d);
    return d;
}

void touch(const fs::path &p) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << "x";
}

#if !defined(_WIN32)
TEST_CASE("test_external_plugin_discovery/strict_reader_rejects_links_and_escapes") {
    auto root = make_temp_dir("ds_ext_disc_strict");
    touch(root / "scripts" / "ok.lua");
    const auto inside = external_pack_read_file(root, "scripts/ok.lua", 1024);
    REQUIRE(inside.status == PackFileStatus::Ok);

    REQUIRE_EQ(external_pack_read_file(root, "../escape.lua", 1024).reason, "rejected_path");
    REQUIRE_EQ(external_pack_read_file(root, "/abs.lua", 1024).reason, "rejected_path");
    REQUIRE_EQ(external_pack_read_file(root, "C:drive.lua", 1024).reason, "rejected_path");
    REQUIRE_EQ(external_pack_read_file(root, "scripts\\ok.lua", 1024).reason, "rejected_path");
    REQUIRE_EQ(external_pack_read_file(root, "scripts//ok.lua", 1024).reason, "rejected_path");

    auto outside = root.parent_path() / "ds_ext_disc_strict_outside.lua";
    touch(outside);
    std::error_code ec;
    fs::create_symlink(outside, root / "link.lua", ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    REQUIRE_EQ(external_pack_read_file(root, "link.lua", 1024).reason, "symlink_rejected");

    fs::create_directory_symlink(root / "scripts", root / "scripts_link", ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    REQUIRE_EQ(external_pack_read_file(root, "scripts_link/ok.lua", 1024).reason,
               "symlink_rejected");

    // A link at the final component of a deeper path is rejected as a link, not
    // as "not found", and the walk never follows it.
    fs::create_directory(root / "sub", ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    touch(root / "sub" / "real.lua");
    fs::create_symlink(root / "sub" / "real.lua", root / "sub" / "link.lua", ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    REQUIRE_EQ(external_pack_read_file(root, "sub/link.lua", 1024).reason, "symlink_rejected");

    // A FIFO named like a manifest must be rejected as non-regular without
    // blocking the open/read (O_NONBLOCK + fstat type check).
    REQUIRE_EQ(::mkfifo((root / "fifo.lua").c_str(), 0600), 0);
    REQUIRE_EQ(external_pack_read_file(root, "fifo.lua", 1024).reason, "not_regular");
}
#endif

} // namespace
