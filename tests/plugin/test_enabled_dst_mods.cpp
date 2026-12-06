#include "core/EnabledDstMods.hpp"
#include "config/path/ConfigPaths.hpp"
#include "config/sources/ConfigSources.hpp"
#include "util/PersistentString.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>
#include <doctest/doctest.h>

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

void write_file(const fs::path &p, const std::string &body) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary);
    out << body;
}

// Real DST accounts store modindex as a Klei persistent string (zlib+base64).
void write_persistent_string(const fs::path &p, const std::string &body) {
    fs::create_directories(p.parent_path());
    REQUIRE(SetPersistentString(p, body, /*encode=*/true));
}

void set_env(const char *k, const char *v) {
#if defined(_WIN32)
    _putenv_s(k, v ? v : "");
#else
    if (v) {
        setenv(k, v, 1);
    } else {
        unsetenv(k);
    }
#endif
}

class EnvGuard {
public:
    explicit EnvGuard(std::initializer_list<const char *> names) {
        for (const char *n : names) {
            Entry e;
            e.name = n;
            if (const char *prev = std::getenv(n)) {
                e.had = true;
                e.value = prev;
            }
            saved_.push_back(std::move(e));
        }
    }
    ~EnvGuard() {
        for (const auto &e : saved_) {
            set_env(e.name.c_str(), e.had ? e.value.c_str() : nullptr);
        }
    }
    EnvGuard(const EnvGuard &) = delete;
    EnvGuard &operator=(const EnvGuard &) = delete;

private:
    struct Entry {
        std::string name;
        bool had = false;
        std::string value;
    };
    std::vector<Entry> saved_;
};

const char *kEnvNames[] = {
    "persistent_storage_root", "conf_dir", "config_dir", "cluster", "shard", "ownerdir",
    "AppVersionDevPatch",      "DS_LUAJIT_TEST_ENGINE_DEV_BUILD",
    "DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", "DS_LUAJIT_TEST_CLIENT_MODINDEX_PATH",
    "DS_LUAJIT_TEST_MODOVERRIDES_PATH", "DS_LUAJIT_TEST_GAME_INSTALL",
    "DS_LUAJIT_TEST_WORKSHOP_CONTENT",
};

EnvGuard guard_env() {
    return EnvGuard({kEnvNames[0],  kEnvNames[1],  kEnvNames[2],  kEnvNames[3],  kEnvNames[4],
                     kEnvNames[5],  kEnvNames[6],  kEnvNames[7],  kEnvNames[8],  kEnvNames[9],
                     kEnvNames[10], kEnvNames[11], kEnvNames[12]});
}

bool has_name(const std::vector<EnabledDstMod> &mods, const std::string &name) {
    return std::any_of(mods.begin(), mods.end(),
                       [&](const EnabledDstMod &m) { return m.name == name; });
}

void clear_seams() {
    for (const char *name : kEnvNames) {
        set_env(name, nullptr);
    }
}

} // namespace

TEST_CASE("test_enabled_dst_mods/client_save_requires_explicit_account") {
    auto guard = guard_env();
    clear_seams();
    const auto persist = make_temp_dir("ds_client_save_path");
    const auto save = persist / "other-conf" / "12345" / "client_save";
    fs::create_directories(save);
    set_env("persistent_storage_root", persist.string().c_str());
    set_env("conf_dir", "other-conf");

    using namespace ds::config::path;
    CHECK(GetClientSaveDirForAccount(12345) == save);
    CHECK(GetClientSaveDirForAccount(0).empty());
    CHECK(GetClientSaveDirForOwner("12345") == save);
    for (const auto owner : {"", "0", "012345", "12345x", "../12345", "4294967296"}) {
        CHECK(GetClientSaveDirForOwner(owner).empty());
    }
}

TEST_CASE("test_enabled_dst_mods/parse_modoverrides_enabled_only") {
    auto dir = make_temp_dir("ds_enabled_mods_ov");
    auto path = dir / "modoverrides.lua";
    write_file(path, R"lua(
return {
  ["workshop-111"] = { enabled = true, configuration_options = {} },
  ["localmod"] = { enabled = false },
  ["plain"] = { enabled = true },
  ["missing_flag"] = { configuration_options = {} },
}
)lua");
    auto names = parse_modoverrides_enabled_names(path);
    REQUIRE_EQ(names.size(), 2);
    REQUIRE(std::find(names.begin(), names.end(), "workshop-111") != names.end());
    REQUIRE(std::find(names.begin(), names.end(), "plain") != names.end());
    REQUIRE(std::find(names.begin(), names.end(), "localmod") == names.end());
}

TEST_CASE("test_enabled_dst_mods/parse_missing_file") {
    auto names = parse_modoverrides_enabled_names(
        fs::temp_directory_path() / "ds_enabled_mods_missing" / "nope.lua");
    REQUIRE(names.empty());
}

TEST_CASE("test_enabled_dst_mods/client_modindex_real_profile") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_client");
    auto install = sandbox / "game";
    for (const char *name : {"local_mod", "shared", "off", "temp", "bad", "incompat"}) {
        fs::create_directories(install / "mods" / name);
    }
    auto workshop = sandbox / "workshop" / "content" / "322330";
    fs::create_directories(workshop / "222");
    auto persist = sandbox / "persist";
    const auto modindex = persist / "DoNotStarveTogether" / "12345" / "client_save" / "modindex";
    write_persistent_string(modindex, R"lua(
return {
  ["local_mod"] = { enabled = true, configuration_options = { temp_config_options = { { a = 1 } } } },
  ["shared"] = { enabled = true },
  ["off"] = { enabled = false },
  ["temp"] = { enabled = true, temp_disabled = true },
  ["bad"] = { enabled = true, disabled_bad = true },
  ["incompat"] = { enabled = true, disabled_incompatible_with_mode = true },
  ["workshop-222"] = { enabled = true },
}
)lua");
    // Another account's profile must never be read.
    write_persistent_string(persist / "DoNotStarveTogether" / "999" / "client_save" / "modindex",
                            R"lua(return { ["shared"] = { enabled = false } })lua");

    set_env("persistent_storage_root", persist.string().c_str());
    set_env("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", "12345");
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());
    set_env("DS_LUAJIT_TEST_WORKSHOP_CONTENT", workshop.string().c_str());

    const auto mods = enumerate_enabled_dst_mods(/*is_client=*/true);
    REQUIRE_EQ(mods.size(), 3);
    REQUIRE(has_name(mods, "local_mod"));
    REQUIRE(has_name(mods, "shared"));
    REQUIRE(has_name(mods, "workshop-222"));
    REQUIRE_FALSE(has_name(mods, "off"));
    REQUIRE_FALSE(has_name(mods, "temp"));
    REQUIRE_FALSE(has_name(mods, "bad"));
    REQUIRE_FALSE(has_name(mods, "incompat"));
    for (const auto &mod : mods) {
        if (mod.name == "workshop-222") {
            REQUIRE_EQ(fs::weakly_canonical(mod.root),
                       fs::weakly_canonical(workshop / "222"));
        }
    }
}

TEST_CASE("test_enabled_dst_mods/client_conf_dir_without_explicit_root") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_conf_dir");
    auto install = sandbox / "game";
    fs::create_directories(install / "mods" / "conf_mod");
    auto conf = sandbox / "alt_conf";
    write_persistent_string(conf / "777" / "client_save" / "modindex",
                            R"lua(return { ["conf_mod"] = { enabled = true } })lua");
    // conf_dir alone must move the client profile: no explicit
    // persistent_storage_root is set (the default root still applies).
    set_env("conf_dir", conf.string().c_str());
    set_env("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", "777");
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());
    REQUIRE(has_name(enumerate_enabled_dst_mods(/*is_client=*/true), "conf_mod"));
}

TEST_CASE("test_enabled_dst_mods/modindex_dev_effective_branch") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_dev");
    auto install = sandbox / "game";
    fs::create_directories(install / "mods" / "release_mod");
    fs::create_directories(install / "mods" / "dev_mod");
    auto persist = sandbox / "persist";
    const auto save = persist / "DoNotStarveTogether" / "42" / "client_save";
    write_persistent_string(save / "modindex", R"lua(return { ["release_mod"] = { enabled = true } })lua");
    write_persistent_string(save / "modindex_dev", R"lua(return { ["dev_mod"] = { enabled = true } })lua");

    set_env("persistent_storage_root", persist.string().c_str());
    set_env("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", "42");
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());

    auto release = enumerate_enabled_dst_mods(true);
    REQUIRE(has_name(release, "release_mod"));
    REQUIRE_FALSE(has_name(release, "dev_mod"));

    // AppVersionDevPatch forces the effective branch to dev.
    set_env("AppVersionDevPatch", "1");
    auto patched = enumerate_enabled_dst_mods(true);
    REQUIRE(has_name(patched, "dev_mod"));
    REQUIRE_FALSE(has_name(patched, "release_mod"));
    set_env("AppVersionDevPatch", nullptr);

    // The engine accessor reports "dev" on a dev build without the patch.
    set_env("DS_LUAJIT_TEST_ENGINE_DEV_BUILD", "1");
    auto engine_dev = enumerate_enabled_dst_mods(true);
    REQUIRE(has_name(engine_dev, "dev_mod"));
    REQUIRE_FALSE(has_name(engine_dev, "release_mod"));
}

TEST_CASE("test_enabled_dst_mods/no_steam_identity_grants_nothing") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_noacct");
    auto install = sandbox / "game";
    fs::create_directories(install / "mods" / "local_mod");
    auto persist = sandbox / "persist";
    write_persistent_string(persist / "DoNotStarveTogether" / "12345" / "client_save" / "modindex",
                            R"lua(return { ["local_mod"] = { enabled = true } })lua");
    set_env("persistent_storage_root", persist.string().c_str());
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());
    // No DS_LUAJIT_TEST_STEAM_ACCOUNT_ID: the test build has no InjectorCtx.
    REQUIRE(enumerate_enabled_dst_mods(true).empty());
}

TEST_CASE("test_enabled_dst_mods/force_enable_and_modsettings_do_not_grant") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_force");
    auto install = sandbox / "game";
    fs::create_directories(install / "mods" / "forced_mod");
    write_file(install / "mods" / "modsettings.lua",
               "ForceEnableMod(\"forced_mod\")\n");
    auto persist = sandbox / "persist";
    write_persistent_string(persist / "DoNotStarveTogether" / "7" / "client_save" / "modindex",
                            "return {}\n");
    set_env("persistent_storage_root", persist.string().c_str());
    set_env("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", "7");
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());
    set_env("force_enable_mods", "1");
    REQUIRE(enumerate_enabled_dst_mods(true).empty());
}

TEST_CASE("test_enabled_dst_mods/server_standard_path_beats_account_dir") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_server_std");
    auto install = sandbox / "game";
    fs::create_directories(install / "mods" / "std_mod");
    fs::create_directories(install / "mods" / "acct_mod");
    auto persist = sandbox / "persist";
    const auto cluster = persist / "DoNotStarveTogether" / "Cluster_1";
    write_file(cluster / "Master" / "modoverrides.lua",
               R"lua(return { ["std_mod"] = { enabled = true } })lua");
    write_file(persist / "DoNotStarveTogether" / "12345" / "Cluster_1" / "Master" / "modoverrides.lua",
               R"lua(return { ["acct_mod"] = { enabled = true } })lua");

    set_env("persistent_storage_root", persist.string().c_str());
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());

    const auto mods = enumerate_enabled_dst_mods(/*is_client=*/false);
    REQUIRE(has_name(mods, "std_mod"));
    REQUIRE_FALSE(has_name(mods, "acct_mod"));
}

TEST_CASE("test_enabled_dst_mods/server_options_use_the_selected_shard") {
    auto guard = guard_env();
    clear_seams();
    auto persist = make_temp_dir("ds_server_mod_options");
    const auto root = persist / "DoNotStarveTogether";
    const auto shard = fs::path{"Cluster_9"} / "Caves" / "modoverrides.lua";
    const auto canonical = root / shard;
    const auto account = root / "12345" / shard;
    const auto off = R"lua(return {
        ["workshop-3444078585"] = { enabled = true, configuration_options = { EnableForkSave = false } },
    })lua";
    const auto on = R"lua(return {
        ["workshop-3444078585"] = { enabled = true, configuration_options = { EnableForkSave = true } },
    })lua";
    write_file(canonical, off);
    write_file(account, on);
    set_env("persistent_storage_root", persist.string().c_str());
    set_env("cluster", "Cluster_9");
    set_env("shard", "Caves");

    ConfigSchemaRegistry schema;
    REQUIRE(schema.add({"EnableForkSave", ConfigValueType::Bool, ConfigValue::boolean(true)}));
    ds::config::ModOverridesSource source{schema};
    ds::config::CascadeContext ctx;
    ctx.steam_account_id = 12345;
    ctx.aliases = {"workshop-3444078585"};

    CHECK_FALSE(source.read(ctx).values.at("EnableForkSave").b);

    ctx.ownerdir_hint = "12345";
    set_env("ownerdir", "12345");
    CHECK(source.read(ctx).values.at("EnableForkSave").b);
    CHECK_EQ(enabled_mod_profile_path(false), account);

    fs::remove(account);
    CHECK(source.read(ctx).values.empty());
    CHECK(enabled_mod_profile_path(false).empty());

    ctx.ownerdir_hint.reset();
    set_env("ownerdir", nullptr);
    write_file(account, on);
    write_file(canonical, "return {}");
    CHECK(source.read(ctx).values.empty());
    fs::remove(canonical);
    CHECK(source.read(ctx).values.empty());
}

TEST_CASE("test_enabled_dst_mods/server_single_owner_dir_used") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_server_owner");
    auto install = sandbox / "game";
    fs::create_directories(install / "mods" / "owner_mod");
    auto persist = sandbox / "persist";
    const auto cluster = persist / "DoNotStarveTogether" / "Cluster_1";
    write_file(persist / "DoNotStarveTogether" / "steam_owner" / "Cluster_1" / "Master" / "modoverrides.lua",
               R"lua(return { ["owner_mod"] = { enabled = true } })lua");
    set_env("persistent_storage_root", persist.string().c_str());
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());
    REQUIRE(has_name(enumerate_enabled_dst_mods(false), "owner_mod"));
}

TEST_CASE("test_enabled_dst_mods/server_ambiguous_owner_dirs_skipped") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_server_amb");
    auto install = sandbox / "game";
    fs::create_directories(install / "mods" / "owner_mod");
    auto persist = sandbox / "persist";
    const auto cluster = persist / "DoNotStarveTogether" / "Cluster_1";
    for (const char *owner : {"owner_a", "owner_b"}) {
        write_file(persist / "DoNotStarveTogether" / owner / "Cluster_1" / "Master" / "modoverrides.lua",
                   R"lua(return { ["owner_mod"] = { enabled = true } })lua");
    }
    set_env("persistent_storage_root", persist.string().c_str());
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());
    REQUIRE(enumerate_enabled_dst_mods(false).empty());
}

TEST_CASE("test_enabled_dst_mods/workshop_root_follows_engine_precedence") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_ws_amb");
    auto install = sandbox / "game";
    fs::create_directories(install / "mods");
    auto ws_a = sandbox / "ws_a";
    auto ws_b = sandbox / "ws_b";
    fs::create_directories(ws_a / "333");
    fs::create_directories(ws_b / "333");
    auto persist = sandbox / "persist";
    const auto cluster = persist / "DoNotStarveTogether" / "Cluster_1";
    write_file(cluster / "Master" / "modoverrides.lua",
               R"lua(return { ["workshop-333"] = { enabled = true } })lua");
    set_env("persistent_storage_root", persist.string().c_str());
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());
    const std::string seams = ws_a.string() + ";" + ws_b.string();
    set_env("DS_LUAJIT_TEST_WORKSHOP_CONTENT", seams.c_str());
    auto mods = enumerate_enabled_dst_mods(false);
    REQUIRE_EQ(mods.size(), 1);
    CHECK_EQ(mods.front().root, fs::weakly_canonical(ws_a / "333"));

    const auto local = install / "mods" / "workshop-333";
    fs::create_directories(local);
    mods = enumerate_enabled_dst_mods(false);
    REQUIRE_EQ(mods.size(), 1);
    CHECK_EQ(mods.front().root, fs::weakly_canonical(local));
}

#if !defined(_WIN32)
TEST_CASE("test_enabled_dst_mods/duplicate_canonical_root_one_admission") {
    auto guard = guard_env();
    clear_seams();
    auto sandbox = make_temp_dir("ds_enabled_mods_dup");
    auto install = sandbox / "game";
    auto real = install / "mods" / "real_mod";
    fs::create_directories(real);
    std::error_code ec;
    fs::create_directory_symlink(real, install / "mods" / "alias_mod", ec);
    REQUIRE_FALSE(static_cast<bool>(ec));
    auto persist = sandbox / "persist";
    write_persistent_string(persist / "DoNotStarveTogether" / "5" / "client_save" / "modindex",
                            R"lua(return { ["alias_mod"] = { enabled = true }, ["real_mod"] = { enabled = true } })lua");
    set_env("persistent_storage_root", persist.string().c_str());
    set_env("DS_LUAJIT_TEST_STEAM_ACCOUNT_ID", "5");
    set_env("DS_LUAJIT_TEST_GAME_INSTALL", install.string().c_str());
    const auto mods = enumerate_enabled_dst_mods(true);
    REQUIRE_EQ(mods.size(), 1);
}
#endif
