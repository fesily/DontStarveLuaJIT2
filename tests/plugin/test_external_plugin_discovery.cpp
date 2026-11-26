#include "core/ExternalPackFs.hpp"
#include "core/ExternalPluginAdmission.hpp"
#include "core/ExternalPluginDiscovery.hpp"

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

#if defined(_WIN32)
constexpr const char *kPlatformExt = ".dll";
#elif defined(__APPLE__)
constexpr const char *kPlatformExt = ".dylib";
#else
constexpr const char *kPlatformExt = ".so";
#endif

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

TEST_CASE("test_external_plugin_discovery/path_under_root_accepts_child") {
    auto root = make_temp_dir("ds_ext_disc_root_ok");
    auto child = root / "plugin_x" / "plugin_x.so";
    touch(child);
    REQUIRE(path_under_root(root, child));
}

TEST_CASE("test_external_plugin_discovery/path_under_root_rejects_escape") {
    auto root = make_temp_dir("ds_ext_disc_root_esc");
    auto outside = root.parent_path() / "ds_ext_disc_evil" / "evil.so";
    touch(outside);
    REQUIRE_FALSE(path_under_root(root, outside));
}

TEST_CASE("test_external_plugin_discovery/list_at_root_finds_platform_module") {
    auto root = make_temp_dir("ds_ext_disc_list_ok");
    touch(root / (std::string("plugin_x") + kPlatformExt));
    touch(root / "plugin_y.txt");
    touch(root / "readme.so");
    touch(root / (std::string("other_module") + kPlatformExt));
    auto scan = list_pack_modules_at_root(root);
    REQUIRE(scan.count == ExternalModuleCount::One);
    REQUIRE_EQ(scan.modules.size(), 1);
    REQUIRE_EQ(scan.modules[0].filename().string(), std::string("plugin_x") + kPlatformExt);
}

TEST_CASE("test_external_plugin_discovery/list_at_root_ignores_legacy_container") {
    auto root = make_temp_dir("ds_ext_disc_list_legacy");
    touch(root / "plugins" / "plugin_x" / (std::string("plugin_x") + kPlatformExt));
    auto scan = list_pack_modules_at_root(root);
    REQUIRE(scan.count == ExternalModuleCount::None);
    REQUIRE(scan.modules.empty());
}

TEST_CASE("test_external_plugin_discovery/list_at_root_ambiguous") {
    auto root = make_temp_dir("ds_ext_disc_list_amb");
    touch(root / (std::string("plugin_a") + kPlatformExt));
    touch(root / (std::string("plugin_b") + kPlatformExt));
    auto scan = list_pack_modules_at_root(root);
    REQUIRE(scan.count == ExternalModuleCount::Ambiguous);
    REQUIRE_EQ(scan.modules.size(), 2);
}

#if defined(__APPLE__)
TEST_CASE("test_external_plugin_discovery/macos_dylib_and_so_are_ambiguous") {
    auto root = make_temp_dir("ds_ext_disc_list_mac");
    touch(root / "plugin_a.dylib");
    touch(root / "plugin_a.so");
    auto scan = list_pack_modules_at_root(root);
    REQUIRE(scan.count == ExternalModuleCount::Ambiguous);
}
#endif

#if !defined(_WIN32)
TEST_CASE("test_external_plugin_discovery/symlinked_module_rejected") {
    auto root = make_temp_dir("ds_ext_disc_list_link");
    auto outside = root.parent_path() / "ds_ext_disc_link_target" / "plugin_x.so";
    touch(outside);
    std::error_code ec;
    fs::create_symlink(outside, root / "plugin_x.so", ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    auto scan = list_pack_modules_at_root(root);
    REQUIRE(scan.count == ExternalModuleCount::None);
    REQUIRE_FALSE(scan.rejected.empty());
}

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
